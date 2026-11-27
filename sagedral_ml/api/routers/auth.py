"""
API Router for Authentication endpoints.
Handles user login (OAuth2 password flow) and current user profile retrieval.
"""

import json
import time
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status, Request, Form
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from sagedral_ml.database.connection import get_db
from sagedral_ml.database.models import UserModel, AuditLogModel
from sagedral_ml.auth.security import (
    verify_password,
    hash_password,
    create_access_token,
    get_current_user,
    get_lockout_settings,
    password_policy_errors,
)
from sagedral_ml.api.schemas.auth import (
    ChangePasswordRequest,
    LoginResponse,
    ProfileUpdateRequest,
    UserProfile,
)
from sagedral_ml.api.rate_limit import limiter

logger = logging.getLogger("sagedral_ml.api.routers.auth")

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


def _user_to_profile(user: UserModel) -> UserProfile:
    return UserProfile(
        id=user.id,
        username=user.username,
        role=user.role,
        full_name=user.full_name,
        email=user.email,
        is_active=bool(user.is_active),
        created_at=user.created_at,
        last_login=user.last_login,
        password_changed_at=getattr(user, "password_changed_at", None),
        must_change_password=bool(getattr(user, "must_change_password", 0) or 0),
    )


def _issue_token(user: UserModel) -> str:
    return create_access_token(
        subject=user.id,
        username=user.username,
        role=user.role,
        token_version=int(getattr(user, "token_version", 0) or 0),
    )


def _get_client_ip(request: Request) -> str:
    try:
        if request.client and request.client.host:
            return request.client.host
    except Exception:
        pass
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return "unknown"


def _get_user_agent(request: Request) -> str:
    ua = request.headers.get("user-agent", "")
    return ua[:500] if ua else ""


async def _write_audit_log(
    db: AsyncSession,
    user: Optional[UserModel],
    action_type: str,
    request: Request,
    target_entity: Optional[str] = None,
    target_id: Optional[str] = None,
    detail: Optional[dict] = None,
) -> None:
    try:
        detail_json = json.dumps(detail) if detail is not None else None
        log = AuditLogModel(
            timestamp=time.time(),
            user_id=user.id if user else None,
            username=user.username if user else None,
            action_type=action_type,
            target_entity=target_entity,
            target_id=target_id,
            ip_address=_get_client_ip(request),
            user_agent=_get_user_agent(request),
            detail_json=detail_json,
        )
        db.add(log)
        await db.commit()
    except Exception as e:
        logger.warning(f"Gagal menulis audit log action={action_type}: {e}")


INVALID_CREDENTIALS = "Invalid username or password."


@router.post("/login", response_model=LoginResponse)
@limiter.limit("10/minute")
async def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: AsyncSession = Depends(get_db),
):
    ip = _get_client_ip(request)
    username = form_data.username.strip() if form_data.username else ""

    if not username or not form_data.password:
        await _write_audit_log(
            db, None, "login_failed", request,
            target_entity="user", target_id=username or "<empty>",
            detail={"reason": "empty_credentials", "ip": ip},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Username and password are required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    stmt = select(UserModel).where(UserModel.username == username)
    res = await db.execute(stmt)
    user = res.scalar_one_or_none()

    if user is None:
        await _write_audit_log(
            db, None, "login_failed", request,
            target_entity="user", target_id=username,
            detail={"reason": "user_not_found", "ip": ip},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=INVALID_CREDENTIALS,
            headers={"WWW-Authenticate": "Bearer"},
        )

    now = time.time()
    if user.is_locked(now):
        await _write_audit_log(
            db, user, "login_failed", request,
            target_entity="user", target_id=username,
            detail={"reason": "locked", "ip": ip},
        )
        retry_after = max(1, int(user.locked_until - now))
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked after repeated failed sign-ins. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    if not bool(user.is_active):
        await _write_audit_log(
            db, user, "login_failed", request,
            target_entity="user", target_id=username,
            detail={"reason": "user_disabled", "ip": ip},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled. Contact an administrator.",
        )

    if not verify_password(form_data.password, user.password_hash):
        threshold, lock_seconds = get_lockout_settings()
        failures = int(user.failed_login_count or 0) + 1
        values = {"failed_login_count": failures}
        locked = failures >= threshold
        if locked:
            values = {"failed_login_count": 0, "locked_until": now + lock_seconds}
        await db.execute(update(UserModel).where(UserModel.id == user.id).values(**values))
        await db.commit()
        await _write_audit_log(
            db, user, "account_locked" if locked else "login_failed", request,
            target_entity="user", target_id=username,
            detail={"reason": "wrong_password", "ip": ip, "failures": failures},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=INVALID_CREDENTIALS,
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        await db.execute(
            update(UserModel)
            .where(UserModel.id == user.id)
            .values(last_login=now, failed_login_count=0, locked_until=None)
        )
        await db.commit()
        await db.refresh(user)
    except Exception as e:
        logger.warning(f"Could not update last_login for {username}: {e}")

    access_token = _issue_token(user)

    await _write_audit_log(
        db, user, "login_success", request,
        target_entity="user", target_id=username,
        detail={"ip": ip, "role": user.role},
    )

    logger.info(f"User '{username}' (role={user.role}) signed in from {ip}")

    return LoginResponse(
        access_token=access_token,
        token_type="bearer",
        user=_user_to_profile(user),
    )


@router.post("/change-password", response_model=LoginResponse)
@limiter.limit("5/minute")
async def change_password(
    request: Request,
    payload: ChangePasswordRequest,
    db: AsyncSession = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    if not verify_password(payload.current_password, current_user.password_hash):
        await _write_audit_log(
            db, current_user, "change_password_failed", request,
            target_entity="user", target_id=current_user.username,
            detail={"reason": "wrong_current_password"},
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect.")
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=422, detail="New password must differ from the current password.")
    errors = password_policy_errors(payload.new_password, current_user.username)
    if errors:
        raise HTTPException(status_code=422, detail=" ".join(errors))
    await db.execute(
        update(UserModel)
        .where(UserModel.id == current_user.id)
        .values(
            password_hash=hash_password(payload.new_password),
            password_changed_at=time.time(),
            must_change_password=0,
            token_version=int(current_user.token_version or 0) + 1,
        )
    )
    await db.commit()
    await db.refresh(current_user)
    await _write_audit_log(
        db, current_user, "change_password", request,
        target_entity="user", target_id=current_user.username,
    )
    # Other sessions are revoked by the token_version bump; this one continues.
    return LoginResponse(
        access_token=_issue_token(current_user),
        token_type="bearer",
        user=_user_to_profile(current_user),
    )


@router.put("/me", response_model=UserProfile)
async def update_me(
    request: Request,
    payload: ProfileUpdateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    values = {}
    if payload.full_name is not None:
        values["full_name"] = payload.full_name.strip() or None
    if payload.email is not None:
        values["email"] = payload.email.strip() or None
    if values:
        await db.execute(update(UserModel).where(UserModel.id == current_user.id).values(**values))
        await db.commit()
        await db.refresh(current_user)
        await _write_audit_log(
            db, current_user, "update_profile", request,
            target_entity="user", target_id=current_user.username,
            detail={"fields": sorted(values)},
        )
    return _user_to_profile(current_user)


@router.get("/me", response_model=UserProfile)
async def get_me(
    request: Request,
    current_user: UserModel = Depends(get_current_user),
):
    return _user_to_profile(current_user)


@router.post("/logout")
async def logout(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    await _write_audit_log(
        db,
        current_user,
        "logout",
        request,
        target_entity="user",
        target_id=current_user.username,
    )
    # Access tokens are short-lived and stateless. The client deletes its
    # token; a future refresh-token implementation can revoke the token family.
    return {"success": True}
