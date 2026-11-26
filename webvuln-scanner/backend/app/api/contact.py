from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.api.deps import get_current_admin, get_current_user
from app.database.database import get_db
from app.models.contact_message import ContactMessage
from app.models.user import User

router = APIRouter(prefix="/api/contact", tags=["contact"])
admin_router = APIRouter(prefix="/api/admin/contact-requests", tags=["admin"])


class ContactRequestCreate(BaseModel):
    subject: str = Field(min_length=1, max_length=160)
    message: str = Field(min_length=1, max_length=5000)

    @field_validator("subject", "message")
    @classmethod
    def strip_and_validate(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field cannot be blank.")
        return value


class ContactReply(BaseModel):
    reply: str = Field(min_length=1, max_length=5000)

    @field_validator("reply")
    @classmethod
    def strip_and_validate(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Reply cannot be blank.")
        return value


def _request_view(request: ContactMessage, include_user: bool = False) -> dict:
    result = {
        "id": request.id,
        "subject": request.subject,
        "message": request.message,
        "reply": request.reply,
        "created_at": request.created_at,
        "replied_at": request.replied_at,
        "status": "replied" if request.reply else "open",
    }
    if include_user:
        result.update({
            "user_id": request.user_id,
            "user_name": request.user.name,
            "user_email": request.user.email,
        })
    return result


@router.post("", status_code=status.HTTP_201_CREATED)
def create_contact_request(
    payload: ContactRequestCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    request = ContactMessage(user_id=current_user.id, subject=payload.subject, message=payload.message)
    db.add(request)
    db.commit()
    db.refresh(request)
    return _request_view(request)


@router.get("")
def list_my_contact_requests(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    requests = (
        db.query(ContactMessage)
        .filter(ContactMessage.user_id == current_user.id)
        .order_by(ContactMessage.created_at.desc(), ContactMessage.id.desc())
        .all()
    )
    return [_request_view(request) for request in requests]


@admin_router.get("")
def list_contact_requests(
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    requests = db.query(ContactMessage).order_by(ContactMessage.created_at.desc(), ContactMessage.id.desc()).all()
    return [_request_view(request, include_user=True) for request in requests]


@admin_router.post("/{request_id}/reply")
def reply_to_contact_request(
    request_id: int,
    payload: ContactReply,
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    request = db.get(ContactMessage, request_id)
    if request is None:
        raise HTTPException(status_code=404, detail="Contact request not found.")
    request.reply = payload.reply
    request.replied_at = dt.datetime.utcnow()
    db.commit()
    db.refresh(request)
    return _request_view(request, include_user=True)
