"""Authentication, JWT refresh, and RBAC user management endpoints."""

from datetime import datetime

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.audit import record_audit_event
from app.core.models import User
from app.core.schemas import UserRole
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.database import get_db
from app.dependencies import enforce_rate_limit, get_current_user, require_roles

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=6, max_length=128)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., min_length=5, max_length=255, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(..., min_length=8, max_length=128)
    role: UserRole = UserRole.ANALYST


class RefreshRequest(BaseModel):
    refresh_token: str = Field(..., min_length=20)


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    role: str
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserOut


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(enforce_rate_limit(bucket="auth_login", auth_bucket=True))],
)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    """Authenticate user credentials and issue JWT access + refresh tokens."""
    user = db.execute(select(User).where(User.username == payload.username)).scalar_one_or_none()
    client_ip = request.client.host if request.client else "local"

    if user is None or not user.is_active or not verify_password(payload.password, user.hashed_password):
        record_audit_event(
            db,
            action="auth.login_failed",
            actor_username=payload.username,
            resource="auth/login",
            method="POST",
            path=request.url.path,
            status_code=401,
            client_ip=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    access = create_access_token(user.username, user.role, user.id)
    refresh = create_refresh_token(user.username, user.role, user.id)
    record_audit_event(
        db,
        action="auth.login_success",
        actor_id=user.id,
        actor_username=user.username,
        resource=f"user:{user.username}",
        method="POST",
        path=request.url.path,
        status_code=200,
        client_ip=client_ip,
        details={"role": user.role},
    )
    return TokenResponse(
        access_token=access,
        refresh_token=refresh,
        expires_in_minutes=get_settings().access_token_expire_minutes,
        user=UserOut.model_validate(user),
    )


@router.post(
    "/refresh",
    response_model=TokenResponse,
    dependencies=[Depends(enforce_rate_limit(bucket="auth_refresh", auth_bucket=True))],
)
def refresh_tokens(payload: RefreshRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Exchange a valid refresh token for a fresh access + refresh token pair."""
    try:
        claims = decode_token(payload.refresh_token, expected_type="refresh")
        username = str(claims.get("sub", ""))
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token.",
        ) from exc

    user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account unavailable.")

    return TokenResponse(
        access_token=create_access_token(user.username, user.role, user.id),
        refresh_token=create_refresh_token(user.username, user.role, user.id),
        expires_in_minutes=get_settings().access_token_expire_minutes,
        user=UserOut.model_validate(user),
    )


@router.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
)
def register_user(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserOut:
    """Create a new CyberLab user account (Admin only)."""
    existing = db.execute(
        select(User).where((User.username == payload.username) | (User.email == payload.email))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already exists.",
        )

    user = User(
        username=payload.username,
        email=payload.email.lower(),
        hashed_password=hash_password(payload.password),
        role=payload.role.value,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit_event(
        db,
        action="auth.user_created",
        actor_id=admin.id,
        actor_username=admin.username,
        resource=f"user:{user.username}",
        method="POST",
        path=request.url.path,
        status_code=201,
        client_ip=request.client.host if request.client else "local",
        details={"role": user.role},
    )
    return UserOut.model_validate(user)


@router.get("/me", response_model=UserOut)
def read_me(current_user: User = Depends(get_current_user)) -> UserOut:
    """Return profile of the currently authenticated user."""
    return UserOut.model_validate(current_user)


@router.get("/users", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> list[UserOut]:
    """List registered CyberLab users (Admin only)."""
    users = db.execute(select(User).order_by(User.id.asc())).scalars().all()
    return [UserOut.model_validate(u) for u in users]

