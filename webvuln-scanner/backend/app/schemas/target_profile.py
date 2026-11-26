"""Operator-owned lab configuration. Secrets are environment references, never scan fields."""
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.config import settings
from app.utils.url_utils import same_origin


class LabConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")


def lab_path(value: str) -> str:
    if not value.startswith("/") or value.startswith("//") or "\\" in value or any(ord(c) < 33 for c in value):
        raise ValueError("Use an absolute path within the configured lab origin.")
    if urlsplit(value).netloc or urlsplit(value).fragment:
        raise ValueError("Invalid lab path.")
    return value


class LabIdentity(LabConfig):
    identity_id: str = Field(min_length=1, max_length=100)
    username_env: str = Field(pattern=r"^[A-Z][A-Z0-9_]*$")
    password_env: str = Field(pattern=r"^[A-Z][A-Z0-9_]*$")
    headers_env: dict[str, str] = Field(default_factory=dict, max_length=10)

    @field_validator("headers_env")
    @classmethod
    def safe_headers(cls, value):
        import re
        for header, env_name in value.items():
            if not re.fullmatch(r"[A-Za-z0-9-]+", header) or header.lower() in {
                "host", "cookie", "content-length", "connection", "transfer-encoding", "accept-encoding",
            } or not re.fullmatch(r"[A-Z][A-Z0-9_]*", env_name):
                raise ValueError("Invalid lab header configuration.")
        return value


class AccessCheck(LabConfig):
    case_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,60}$")
    requester: str
    owner: str
    own_path: str
    resource_path: str
    own_resource_id: str
    resource_id: str
    protected_marker: str = Field(min_length=8, max_length=200)
    owner_field: str = "owner_id"
    resource_field: str = "resource_id"
    marker_field: str = "private_marker"

    _paths = field_validator("own_path", "resource_path")(lab_path)

    @model_validator(mode="after")
    def distinct_controls(self):
        if self.requester == self.owner or self.own_path == self.resource_path or self.own_resource_id == self.resource_id:
            raise ValueError("Access checks require distinct owners and resources.")
        return self


class TargetProfile(LabConfig):
    origin: str
    login_path: str = "/session/login"
    username_field: str = "username"
    password_field: str = "password"
    identity_path: str = "/session/me"
    identity_field: str = "user_id"
    primary_identity: str
    identities: dict[str, LabIdentity] = Field(min_length=1, max_length=2)
    access_checks: list[AccessCheck] = Field(default_factory=list, max_length=10)
    ca_file: str | None = None  # Explicit additional lab trust; never verify=False.

    _paths = field_validator("login_path", "identity_path")(lab_path)

    @field_validator("origin")
    @classmethod
    def exact_origin(cls, value):
        parsed = urlsplit(value)
        if not same_origin(value, value) or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError("Profile origin must be an HTTP(S) scheme, hostname and port only.")
        return value.rstrip("/")

    @model_validator(mode="after")
    def known_identities(self):
        if self.primary_identity not in self.identities:
            raise ValueError("Unknown primary lab identity.")
        if len({item.identity_id for item in self.identities.values()}) != len(self.identities):
            raise ValueError("Lab identities must have distinct identity IDs.")
        if len({check.case_id for check in self.access_checks}) != len(self.access_checks):
            raise ValueError("Duplicate access case IDs.")
        for check in self.access_checks:
            if check.requester not in self.identities or check.owner not in self.identities:
                raise ValueError("Access check references an unknown identity.")
        return self


def load_target_profile(name: str | None, target_url: str) -> TargetProfile | None:
    if name is None:
        return None
    import json
    if not settings.TARGET_PROFILES_FILE:
        raise ValueError("Target-session profiles are not configured by the lab operator.")
    try:
        path = Path(settings.TARGET_PROFILES_FILE).resolve()
        data = json.loads(path.read_text(encoding="utf-8"))
        profile = TargetProfile.model_validate(data[name])
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError("Unknown or invalid operator-configured target profile.") from None
    if not same_origin(target_url, profile.origin):
        raise ValueError("Target profile does not match the scan's exact lab origin.")
    if profile.ca_file:
        profile.ca_file = str((path.parent / profile.ca_file).resolve())
    return profile
