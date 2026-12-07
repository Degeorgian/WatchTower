from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from watchtower.models.user import User
from watchtower.services.security import (
    API_KEY_PREFIX,
    create_access_token,
    generate_api_key,
    hash_api_key,
    hash_password,
    verify_api_key,
    verify_password,
)


class EmailAlreadyExistsError(Exception):
    """Raised when attempting to register an email that already exists."""


class InvalidCredentialsError(Exception):
    """Raised when login credentials are invalid or the account is inactive."""


def _normalize_email(email: str) -> str:
    return email.strip().lower()


async def register_user(db: AsyncSession, email: str, password: str) -> User:
    normalized_email = _normalize_email(email)
    existing = await db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        raise EmailAlreadyExistsError("A user with this email already exists")

    user = User(
        email=normalized_email,
        password_hash=hash_password(password),
    )
    db.add(user)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise EmailAlreadyExistsError("A user with this email already exists") from exc
    await db.refresh(user)
    return user


async def authenticate_user(db: AsyncSession, email: str, password: str) -> tuple[User, str]:
    normalized_email = _normalize_email(email)
    user = await db.scalar(select(User).where(User.email == normalized_email))
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        raise InvalidCredentialsError("Invalid email or password")

    access_token = create_access_token(user.id)
    return user, access_token


async def get_user_by_id(db: AsyncSession, user_id: uuid.UUID) -> User | None:
    user = await db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        return None
    return user


async def get_user_by_api_key(db: AsyncSession, raw_api_key: str) -> User | None:
    if not raw_api_key.startswith(API_KEY_PREFIX):
        return None
    digest = hash_api_key(raw_api_key)
    user = await db.scalar(select(User).where(User.api_key_hash == digest))
    if user is None or not user.is_active or user.api_key_hash is None:
        return None
    if not verify_api_key(raw_api_key, user.api_key_hash):
        return None
    return user


async def rotate_user_api_key(db: AsyncSession, user: User) -> str:
    raw_key = generate_api_key()
    user.api_key_hash = hash_api_key(raw_key)
    await db.commit()
    await db.refresh(user)
    return raw_key
