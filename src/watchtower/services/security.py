from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from jwt.exceptions import InvalidTokenError
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from watchtower.config import settings

JWT_ALGORITHM = "HS256"
API_KEY_PREFIX = "wt_live_"

_password_hasher = PasswordHash((Argon2Hasher(),))


class TokenError(Exception):
    """Raised when a JWT access token cannot be verified."""


def hash_password(plain_password: str) -> str:
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    return _password_hasher.verify(plain_password, password_hash)


def create_access_token(
    subject: str | uuid.UUID,
    expires_delta: timedelta | None = None,
) -> str:
    now = datetime.now(UTC)
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.access_token_expire_minutes)
    )
    payload: dict[str, Any] = {
        "sub": str(subject),
        "iat": now,
        "exp": expire,
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[JWT_ALGORITHM],
        )
    except InvalidTokenError as exc:
        raise TokenError("Invalid or expired access token") from exc
    if not isinstance(payload, dict):
        raise TokenError("Invalid token payload")
    return payload


def verify_access_token(token: str) -> uuid.UUID:
    payload = decode_access_token(token)
    subject = payload.get("sub")
    if not isinstance(subject, str):
        raise TokenError("Token missing subject claim")
    try:
        return uuid.UUID(subject)
    except ValueError as exc:
        raise TokenError("Invalid subject claim") from exc


def generate_api_key() -> str:
    return f"{API_KEY_PREFIX}{secrets.token_urlsafe(32)}"


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def verify_api_key(raw_key: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_api_key(raw_key), expected_hash)


def generate_webhook_secret() -> str:
    return secrets.token_hex(32)


def sign_webhook_payload(secret: str, timestamp: int, raw_body: bytes) -> str:
    signed_payload = f"{timestamp}.".encode() + raw_body
    digest = hmac.new(
        secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()
    return f"t={timestamp},v1={digest}"


def verify_webhook_signature(
    secret: str,
    signature_header: str,
    raw_body: bytes,
    tolerance_seconds: int = 300,
) -> bool:
    if not secret or not signature_header:
        return False

    parts: dict[str, str] = {}
    for item in signature_header.split(","):
        key, sep, value = item.strip().partition("=")
        if sep and key and value:
            parts[key.strip()] = value.strip()

    raw_timestamp = parts.get("t")
    provided_v1 = parts.get("v1")
    if raw_timestamp is None or provided_v1 is None:
        return False

    try:
        timestamp = int(raw_timestamp)
    except ValueError:
        return False

    if abs(int(time.time()) - timestamp) > tolerance_seconds:
        return False

    expected_header = sign_webhook_payload(secret, timestamp, raw_body)
    expected_v1 = expected_header.split(",v1=", 1)[1]
    return hmac.compare_digest(provided_v1, expected_v1)
