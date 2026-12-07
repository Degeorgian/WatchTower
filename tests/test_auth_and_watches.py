from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import httpx
import jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from watchtower.models.user import User
from watchtower.models.watch import Watch
from watchtower.services.security import API_KEY_PREFIX, hash_api_key


async def _register_and_login(
    client: httpx.AsyncClient,
    email: str,
    password: str = "supersecret123",
) -> tuple[dict[str, object], str]:
    register_resp = await client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert register_resp.status_code == 201
    user_data = register_resp.json()

    login_resp = await client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert login_resp.status_code == 200
    token_data = login_resp.json()
    assert token_data["token_type"] == "bearer"
    return user_data, token_data["access_token"]


async def test_register_and_duplicate_email_conflict(
    client: httpx.AsyncClient,
    db_session: AsyncSession,
) -> None:
    resp = await client.post(
        "/auth/register",
        json={"email": "Alice@Example.com", "password": "strongpassword123"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["email"] == "alice@example.com"
    assert body["is_active"] is True
    assert "password_hash" not in body
    assert "api_key_hash" not in body

    user = await db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None
    assert user.password_hash.startswith("$argon2id$")
    assert user.api_key_hash is None

    dup_resp = await client.post(
        "/auth/register",
        json={"email": "alice@example.com", "password": "anotherpassword123"},
    )
    assert dup_resp.status_code == 409


async def test_jwt_login_and_me(client: httpx.AsyncClient) -> None:
    user_data, token = await _register_and_login(client, "bob@example.com")

    me_resp = await client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    me_body = me_resp.json()
    assert me_body["id"] == user_data["id"]
    assert me_body["email"] == "bob@example.com"
    assert "password_hash" not in me_body
    assert "api_key_hash" not in me_body

    # Wrong password
    bad_login = await client.post(
        "/auth/login",
        json={"email": "bob@example.com", "password": "wrongpassword"},
    )
    assert bad_login.status_code == 401

    # Missing auth
    unauth = await client.get("/auth/me")
    assert unauth.status_code == 401

    # Token signed with wrong secret / algorithm rejected
    forged = jwt.encode(
        {"sub": user_data["id"], "exp": datetime.now(UTC) + timedelta(minutes=5)},
        "wrong-secret-key-that-is-32-bytes!",
        algorithm="HS256",
    )
    bad_token_resp = await client.get("/auth/me", headers={"Authorization": f"Bearer {forged}"})
    assert bad_token_resp.status_code == 401

    unsigned_token = jwt.encode(
        {"sub": user_data["id"]},
        key="",
        algorithm="none",
    )
    none_alg_resp = await client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {unsigned_token}"},
    )
    assert none_alg_resp.status_code == 401


async def test_api_key_rotation_and_x_api_key_auth(
    client: httpx.AsyncClient,
    db_session: AsyncSession,
) -> None:
    user_data, token = await _register_and_login(client, "carol@example.com")

    rotate_resp = await client.post(
        "/auth/api-key/rotate",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert rotate_resp.status_code == 200
    raw_key = rotate_resp.json()["api_key"]
    assert raw_key.startswith(API_KEY_PREFIX)
    assert len(raw_key) > len(API_KEY_PREFIX) + 32

    user = await db_session.scalar(select(User).where(User.email == "carol@example.com"))
    assert user is not None
    assert user.api_key_hash == hash_api_key(raw_key)
    assert user.api_key_hash != raw_key

    # Authenticate using X-API-Key
    me_resp = await client.get("/auth/me", headers={"X-API-Key": raw_key})
    assert me_resp.status_code == 200
    assert me_resp.json()["id"] == user_data["id"]

    # Rotate again via X-API-Key; old key stops working, new key works
    rotate_resp_2 = await client.post("/auth/api-key/rotate", headers={"X-API-Key": raw_key})
    assert rotate_resp_2.status_code == 200
    new_raw_key = rotate_resp_2.json()["api_key"]
    assert new_raw_key != raw_key

    old_key_resp = await client.get("/auth/me", headers={"X-API-Key": raw_key})
    assert old_key_resp.status_code == 401

    new_key_resp = await client.get("/auth/me", headers={"X-API-Key": new_raw_key})
    assert new_key_resp.status_code == 200

    # Invalid X-API-Key rejected
    invalid_resp = await client.get("/auth/me", headers={"X-API-Key": "wt_live_invalid"})
    assert invalid_resp.status_code == 401


async def test_watch_crud_validation_and_trigger(
    client: httpx.AsyncClient,
    db_session: AsyncSession,
) -> None:
    user_data, token = await _register_and_login(client, "dave@example.com")
    auth_headers = {"Authorization": f"Bearer {token}"}

    # Reject check_interval_seconds < 60 (and interval_seconds alias < 60)
    too_fast = await client.post(
        "/watches",
        headers=auth_headers,
        json={
            "name": "Too fast",
            "url": "https://example.com/pricing",
            "interval_seconds": 30,
        },
    )
    assert too_fast.status_code == 422

    # Create watch
    create_resp = await client.post(
        "/watches",
        headers=auth_headers,
        json={
            "name": "Pricing Page",
            "url": "https://example.com/pricing",
            "css_selector": ".price",
            "check_interval_seconds": 120,
            "webhook_url": "https://hooks.example.com/notify",
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["user_id"] == user_data["id"]
    assert created["name"] == "Pricing Page"
    assert created["url"] == "https://example.com/pricing"
    assert created["css_selector"] == ".price"
    assert created["check_interval_seconds"] == 120
    assert created["webhook_url"] == "https://hooks.example.com/notify"
    assert created["is_active"] is True
    assert isinstance(created["webhook_secret"], str)
    assert len(created["webhook_secret"]) == 64
    int(created["webhook_secret"], 16)  # valid 32-byte hex string

    watch_id = created["id"]

    # List watches
    list_resp = await client.get("/watches", headers=auth_headers)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1
    assert list_resp.json()[0]["id"] == watch_id

    # Get single watch
    get_resp = await client.get(f"/watches/{watch_id}", headers=auth_headers)
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == watch_id

    # Missing UUID returns 404
    missing_resp = await client.get(f"/watches/{uuid.uuid4()}", headers=auth_headers)
    assert missing_resp.status_code == 404

    # PATCH validation rejects < 60
    bad_patch = await client.patch(
        f"/watches/{watch_id}",
        headers=auth_headers,
        json={"check_interval_seconds": 59},
    )
    assert bad_patch.status_code == 422

    # PATCH updates fields and allows clearing nullable css_selector
    patch_resp = await client.patch(
        f"/watches/{watch_id}",
        headers=auth_headers,
        json={
            "name": "Updated Pricing Page",
            "css_selector": None,
            "check_interval_seconds": 60,
            "is_active": False,
        },
    )
    assert patch_resp.status_code == 200
    updated = patch_resp.json()
    assert updated["name"] == "Updated Pricing Page"
    assert updated["css_selector"] is None
    assert updated["check_interval_seconds"] == 60
    assert updated["is_active"] is False

    # Move next_check_at far into the future, then trigger immediately
    watch_row = await db_session.scalar(select(Watch).where(Watch.id == uuid.UUID(watch_id)))
    assert watch_row is not None
    future_time = datetime.now(UTC) + timedelta(hours=6)
    watch_row.next_check_at = future_time
    await db_session.commit()

    before_trigger = datetime.now(UTC)
    trigger_resp = await client.post(f"/watches/{watch_id}/trigger", headers=auth_headers)
    after_trigger = datetime.now(UTC)
    assert trigger_resp.status_code == 200
    triggered_at = datetime.fromisoformat(trigger_resp.json()["next_check_at"])
    assert before_trigger - timedelta(seconds=1) <= triggered_at <= after_trigger + timedelta(
        seconds=1
    )

    # Delete watch
    delete_resp = await client.delete(f"/watches/{watch_id}", headers=auth_headers)
    assert delete_resp.status_code == 204

    get_deleted = await client.get(f"/watches/{watch_id}", headers=auth_headers)
    assert get_deleted.status_code == 404


async def test_cross_tenant_watch_isolation(client: httpx.AsyncClient) -> None:
    _, token_a = await _register_and_login(client, "tenant_a@example.com")
    _, token_b = await _register_and_login(client, "tenant_b@example.com")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    create_resp = await client.post(
        "/watches",
        headers=headers_a,
        json={
            "name": "Tenant A Secret Watch",
            "url": "https://tenant-a.example.com/status",
        },
    )
    assert create_resp.status_code == 201
    watch_a_id = create_resp.json()["id"]

    # Tenant B cannot list, read, update, trigger, or delete Tenant A's watch
    list_b = await client.get("/watches", headers=headers_b)
    assert list_b.status_code == 200
    assert list_b.json() == []

    assert (await client.get(f"/watches/{watch_a_id}", headers=headers_b)).status_code == 404
    assert (
        await client.patch(
            f"/watches/{watch_a_id}",
            headers=headers_b,
            json={"name": "Hijacked"},
        )
    ).status_code == 404
    assert (
        await client.post(f"/watches/{watch_a_id}/trigger", headers=headers_b)
    ).status_code == 404
    assert (await client.delete(f"/watches/{watch_a_id}", headers=headers_b)).status_code == 404

    # Tenant A's watch is still intact and unchanged
    still_there = await client.get(f"/watches/{watch_a_id}", headers=headers_a)
    assert still_there.status_code == 200
    assert still_there.json()["name"] == "Tenant A Secret Watch"
