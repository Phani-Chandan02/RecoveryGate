"""Authentication and User Management API endpoints."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app.core.security import (
    AdminUser,
    CurrentUser,
    DbSession,
    create_access_token,
    hash_password,
    verify_password,
)
from app.models.user import User
from app.schemas.auth import LoginRequest, TokenResponse, UserCreate, UserResponse
from app.services.audit_service import record_audit_log

router = APIRouter()


@router.post("/login", response_model=TokenResponse, summary="Authenticate and obtain JWT")
async def login(
    payload: LoginRequest,
    db: DbSession,
) -> TokenResponse:
    res = await db.execute(select(User).where(User.email == payload.email))
    user = res.scalar_one_or_none()
    if (
        user is None
        or not user.is_active
        or not verify_password(payload.password, user.password_hash)
    ):
        await record_audit_log(
            db,
            user_id=user.id if user is not None else None,
            action="auth.login_failed",
            resource_type="user",
            resource_id=str(user.id) if user is not None else None,
            context={"reason": "inactive_or_invalid_credentials"},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    token = create_access_token(subject=str(user.id), role=user.role)
    await record_audit_log(
        db,
        user_id=user.id,
        action="auth.login",
        resource_type="user",
        resource_id=str(user.id),
        context={"role": user.role},
    )
    await db.commit()
    return TokenResponse(access_token=token)


@router.get("/me", response_model=UserResponse, summary="Current authenticated user profile")
async def get_me(current_user: CurrentUser) -> UserResponse:
    return UserResponse.model_validate(current_user)


@router.post(
    "/users",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a platform user (admin only)",
)
async def create_user(
    payload: UserCreate,
    db: DbSession,
    admin_user: AdminUser,
) -> UserResponse:
    existing = await db.execute(select(User).where(User.email == payload.email))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User with this email already exists",
        )
    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        full_name=payload.full_name,
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    await db.flush()
    await record_audit_log(
        db,
        user_id=admin_user.id,
        action="user.create",
        resource_type="user",
        resource_id=str(user.id),
        context={"email": user.email, "role": user.role},
    )
    await db.commit()
    await db.refresh(user)
    return UserResponse.model_validate(user)


@router.get(
    "/users",
    response_model=list[UserResponse],
    summary="List registered platform users (admin only)",
)
async def list_users(
    db: DbSession,
    _admin: AdminUser,
) -> list[UserResponse]:
    res = await db.execute(select(User).order_by(User.created_at))
    users = res.scalars().all()
    return [UserResponse.model_validate(u) for u in users]
