from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import secrets
from urllib.parse import urlencode, urlsplit

import httpx
from fastapi import APIRouter, Cookie, Depends, HTTPException, Query, status
from fastapi.responses import RedirectResponse
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2 import id_token as google_id_token
from jose import JWTError, jwt
from sqlalchemy import func
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.api.deps import get_current_user
from app.database.database import get_db
from app.config import settings
from app.models.google_account import GoogleAccount
from app.models.user import User
from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserOut
from app.services.auth_service import create_access_token, hash_password, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])

GOOGLE_AUTHORIZATION_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_STATE_COOKIE = "google_oauth"
GOOGLE_STATE_TTL_SECONDS = 600


def _google_redirect_uri() -> str:
    redirect_uri = settings.GOOGLE_REDIRECT_URI
    parsed = urlsplit(redirect_uri)
    local_http = settings.ENV == "development" and parsed.hostname in {"localhost", "127.0.0.1"}
    allowed_schemes = {"https", "http"} if local_http else {"https"}
    if (
        not settings.GOOGLE_CLIENT_ID
        or not settings.GOOGLE_CLIENT_SECRET
        or not redirect_uri
        or parsed.scheme not in allowed_schemes
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise HTTPException(status_code=503, detail="Google sign-in is not configured.")
    return redirect_uri


def _frontend_origin() -> str:
    for origin in settings.cors_origins_list:
        parsed = urlsplit(origin)
        local_http = settings.ENV == "development" and parsed.hostname in {"localhost", "127.0.0.1"}
        allowed_scheme = parsed.scheme == "https" or (local_http and parsed.scheme == "http")
        if (
            allowed_scheme
            and parsed.hostname
            and not parsed.username
            and not parsed.password
            and parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment
        ):
            return origin.rstrip("/")
    raise HTTPException(status_code=503, detail="Google sign-in redirect is not configured.")


def _oauth_cookie_secure() -> bool:
    return settings.ENV.lower() not in {"development", "test"}


def _google_state_token(state: str, nonce: str, verifier: str) -> str:
    return jwt.encode(
        {
            "typ": "google_oauth_state",
            "state": state,
            "nonce": nonce,
            "verifier": verifier,
            "exp": dt.datetime.utcnow() + dt.timedelta(seconds=GOOGLE_STATE_TTL_SECONDS),
        },
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )


def _google_login_redirect(error: str | None = None, token: str | None = None) -> RedirectResponse:
    url = f"{_frontend_origin()}/oauth/callback"
    if error:
        url += f"?google_error={error}"
    elif token:
        url += f"#access_token={token}"
    response = RedirectResponse(url=url, status_code=status.HTTP_302_FOUND)
    response.delete_cookie(
        GOOGLE_STATE_COOKIE,
        path="/api/auth/google",
        secure=_oauth_cookie_secure(),
        httponly=True,
        samesite="lax",
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _exchange_google_code(code: str, verifier: str) -> str:
    try:
        response = httpx.post(
            GOOGLE_TOKEN_ENDPOINT,
            data={
                "code": code,
                "client_id": settings.GOOGLE_CLIENT_ID,
                "client_secret": settings.GOOGLE_CLIENT_SECRET,
                "redirect_uri": _google_redirect_uri(),
                "grant_type": "authorization_code",
                "code_verifier": verifier,
            },
            timeout=10,
        )
    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail="Could not reach Google's token service.") from exc
    if not response.is_success:
        raise HTTPException(status_code=401, detail="Google authorization code was rejected.")
    try:
        response_data = response.json()
    except ValueError as exc:
        raise HTTPException(status_code=502, detail="Google returned an invalid token response.") from exc
    if not isinstance(response_data, dict) or not isinstance(response_data.get("id_token"), str):
        raise HTTPException(status_code=401, detail="Google did not return a valid identity token.")
    return response_data["id_token"]


def _verify_google_identity(identity_token: str) -> dict:
    try:
        return google_id_token.verify_oauth2_token(
            identity_token,
            GoogleRequest(),
            audience=settings.GOOGLE_CLIENT_ID,
        )
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Google identity token is invalid or expired.") from exc


def _get_or_create_google_user(claims: dict, db: Session) -> User:
    email = claims["email"].strip().lower()
    google_sub = claims["sub"]
    if email == settings.ADMIN_EMAIL.lower():
        raise HTTPException(status_code=403, detail="Administrator accounts cannot use Google sign-in.")

    identity = db.query(GoogleAccount).filter_by(google_sub=google_sub).first()
    if identity:
        user = db.get(User, identity.user_id)
        if not user or user.role != "user":
            raise HTTPException(status_code=403, detail="Administrator accounts cannot use Google sign-in.")
        if not user.is_active:
            raise HTTPException(status_code=403, detail="This account is inactive.")
        return user

    user = db.query(User).filter(func.lower(User.email) == email).first()
    if user:
        if user.role != "user":
            raise HTTPException(status_code=403, detail="Administrator accounts cannot use Google sign-in.")
        if not user.is_active:
            raise HTTPException(status_code=403, detail="This account is inactive.")
        existing_identity = db.query(GoogleAccount).filter_by(user_id=user.id).first()
        if existing_identity:
            raise HTTPException(status_code=403, detail="A different Google account is already linked.")
        db.add(GoogleAccount(user_id=user.id, google_sub=google_sub))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            identity = db.query(GoogleAccount).filter_by(google_sub=google_sub).first()
            if identity and identity.user_id == user.id:
                return user
            raise HTTPException(status_code=403, detail="This Google account is already linked.")
        return user

    if not settings.ALLOW_REGISTRATION:
        raise HTTPException(status_code=403, detail="New account registration is disabled.")

    name = str(claims.get("name") or claims.get("given_name") or email.split("@", 1)[0]).strip()[:120]
    user = User(
        name=name or email.split("@", 1)[0],
        email=email,
        password_hash=hash_password(secrets.token_urlsafe(48)),
        role="user",
        is_active=True,
    )
    db.add(user)
    try:
        db.flush()
        db.add(GoogleAccount(user_id=user.id, google_sub=google_sub))
        db.commit()
        db.refresh(user)
        return user
    except IntegrityError:
        db.rollback()
        identity = db.query(GoogleAccount).filter_by(google_sub=google_sub).first()
        if identity:
            user = db.get(User, identity.user_id)
        else:
            user = db.query(User).filter(func.lower(User.email) == email).first()
        if not user:
            raise
        if user.role != "user":
            raise HTTPException(status_code=403, detail="Administrator accounts cannot use Google sign-in.")
        if not user.is_active:
            raise HTTPException(status_code=403, detail="This account is inactive.")
        if not identity:
            existing_identity = db.query(GoogleAccount).filter_by(user_id=user.id).first()
            if existing_identity:
                raise HTTPException(status_code=403, detail="A different Google account is already linked.")
            db.add(GoogleAccount(user_id=user.id, google_sub=google_sub))
            db.commit()
        return user


@router.get("/google")
def google_login():
    try:
        redirect_uri = _google_redirect_uri()
    except HTTPException as exc:
        if exc.status_code == 503:
            return _google_login_redirect("not_configured")
        raise
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    response = RedirectResponse(
        url=f"{GOOGLE_AUTHORIZATION_ENDPOINT}?{urlencode({
            'client_id': settings.GOOGLE_CLIENT_ID,
            'redirect_uri': redirect_uri,
            'response_type': 'code',
            'scope': 'openid email profile',
            'state': state,
            'nonce': nonce,
            'code_challenge': challenge,
            'code_challenge_method': 'S256',
            'prompt': 'select_account',
        })}",
        status_code=status.HTTP_302_FOUND,
    )
    response.set_cookie(
        GOOGLE_STATE_COOKIE,
        _google_state_token(state, nonce, verifier),
        max_age=GOOGLE_STATE_TTL_SECONDS,
        httponly=True,
        secure=_oauth_cookie_secure(),
        samesite="lax",
        path="/api/auth/google",
    )
    return response


@router.get("/google/callback")
def google_callback(
    state: str | None = Query(default=None),
    code: str | None = Query(default=None),
    error: str | None = Query(default=None),
    oauth_state: str | None = Cookie(default=None, alias=GOOGLE_STATE_COOKIE),
    db: Session = Depends(get_db),
):
    return _google_callback(state, code, error, db, oauth_state)


def _google_callback(
    state: str | None,
    code: str | None,
    error: str | None,
    db: Session,
    oauth_state: str | None,
) -> RedirectResponse:
    if not state or not oauth_state:
        return _google_login_redirect("invalid_state")
    try:
        state_data = jwt.decode(oauth_state, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
    except JWTError:
        return _google_login_redirect("invalid_state")
    if (
        state_data.get("typ") != "google_oauth_state"
        or not isinstance(state_data.get("state"), str)
        or not hmac.compare_digest(state_data["state"], state)
    ):
        return _google_login_redirect("invalid_state")
    if error:
        return _google_login_redirect("access_denied")
    if not code:
        return _google_login_redirect("invalid_response")

    try:
        identity_token = _exchange_google_code(code, state_data["verifier"])
        claims = _verify_google_identity(identity_token)
    except HTTPException as exc:
        if exc.status_code == 403:
            return _google_login_redirect("account_not_allowed")
        if exc.status_code == 401:
            return _google_login_redirect("invalid_response")
        if exc.status_code == 503:
            return _google_login_redirect("not_configured")
        return _google_login_redirect("authentication_failed")

    if (
        not isinstance(claims, dict)
        or not isinstance(claims.get("nonce"), str)
        or not hmac.compare_digest(claims["nonce"], state_data["nonce"])
    ):
        return _google_login_redirect("invalid_response")
    if claims.get("email_verified") is not True:
        return _google_login_redirect("unverified_email")
    email = claims.get("email")
    if not isinstance(email, str) or not email.strip() or not isinstance(claims.get("sub"), str):
        return _google_login_redirect("invalid_response")

    try:
        user = _get_or_create_google_user(claims, db)
    except HTTPException as exc:
        if exc.status_code == 403:
            return _google_login_redirect("account_not_allowed")
        raise
    return _google_login_redirect(token=create_access_token(subject=user.email))


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    if not settings.ALLOW_REGISTRATION:
        raise HTTPException(status_code=403, detail="New account registration is disabled.")
    if payload.email.lower() == settings.ADMIN_EMAIL.lower():
        raise HTTPException(status_code=400, detail="This email is reserved for the administrator.")
    existing = db.query(User).filter(User.email == str(payload.email).lower()).first()
    if existing:
        raise HTTPException(status_code=400, detail="An account with this email already exists.")

    user = User(name=payload.name, email=str(payload.email).lower(), password_hash=hash_password(payload.password), role="user")
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_access_token(subject=user.email)
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == str(payload.email).lower()).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="This account is inactive.")

    token = create_access_token(subject=user.email)
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)):
    return current_user
