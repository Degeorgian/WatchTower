from __future__ import annotations

import json
import socket
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from watchtower.config import settings
from watchtower.models.check_run import CheckRun
from watchtower.models.snapshot import Snapshot
from watchtower.models.user import User
from watchtower.models.watch import Watch
from watchtower.models.webhook_delivery import WebhookDelivery
from watchtower.services.scheduler import run_due_checks
from watchtower.services.security import (
    generate_webhook_secret,
    hash_password,
    sign_webhook_payload,
    verify_webhook_signature,
)
from watchtower.services.webhooks import WEBHOOK_USER_AGENT, process_pending_deliveries


def _mock_public_dns(monkeypatch: pytest.MonkeyPatch, hosts: list[str]) -> None:
    host_set = set(hosts)
    orig_getaddrinfo = socket.getaddrinfo

    def _fake_getaddrinfo(
        host: str,
        port: int | str | None,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        if host in host_set:
            port_int = int(port) if port is not None else 80
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    ("93.184.216.34", port_int),
                )
            ]
        return orig_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)


async def _seed_user_and_watch(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    url: str = "https://watched.example.com/status",
    webhook_url: str | None = "https://hooks.example.com/watchtower",
    css_selector: str | None = None,
    interval_seconds: int = 120,
) -> tuple[uuid.UUID, uuid.UUID, str]:
    secret = generate_webhook_secret()
    async with session_factory() as session:
        user = User(
            email=f"user-{uuid.uuid4().hex[:8]}@example.com",
            password_hash=hash_password("password1234"),
        )
        session.add(user)
        await session.flush()

        watch = Watch(
            user_id=user.id,
            name="Status Page",
            url=url,
            css_selector=css_selector,
            check_interval_seconds=interval_seconds,
            webhook_url=webhook_url,
            webhook_secret=secret,
            is_active=True,
            next_check_at=datetime.now(UTC) - timedelta(seconds=10),
        )
        session.add(watch)
        await session.commit()
        return user.id, watch.id, secret


async def test_scheduler_baseline_unchanged_and_change_detection_atomic(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _mock_public_dns(monkeypatch, ["watched.example.com"])
    _, watch_id, _ = await _seed_user_and_watch(session_factory)

    # 1. First check -> baseline Snapshot (empty diff), no webhook queued
    with respx.mock as mock_router:
        mock_router.get("https://watched.example.com/status").mock(
            return_value=httpx.Response(
                200,
                text="<html><body><h1>Status</h1><p>All green</p></body></html>",
                headers={"ETag": '"v1"'},
            )
        )
        counts = await run_due_checks(session_factory)

    assert counts == {"claimed": 1, "baseline": 1, "unchanged": 0, "changed": 0, "errors": 0}

    async with session_factory() as session:
        watch = await session.get(Watch, watch_id)
        assert watch is not None
        assert watch.last_content_hash is not None
        assert watch.last_etag == '"v1"'
        assert watch.locked_until is None
        assert watch.next_check_at > datetime.now(UTC)

        snapshots = list((await session.scalars(select(Snapshot).where(Snapshot.watch_id == watch_id))).all())
        assert len(snapshots) == 1
        assert snapshots[0].diff_from_previous == ""
        assert snapshots[0].normalized_content == "Status\nAll green"

        runs = list((await session.scalars(select(CheckRun).where(CheckRun.watch_id == watch_id))).all())
        assert len(runs) == 1
        assert runs[0].status == "baseline"
        assert runs[0].changed is False
        assert runs[0].http_status == 200

        deliveries = list(
            (await session.scalars(select(WebhookDelivery).where(WebhookDelivery.watch_id == watch_id))).all()
        )
        assert deliveries == []

        # Make watch due again for step 2
        watch.next_check_at = datetime.now(UTC) - timedelta(seconds=5)
        await session.commit()

    # 2. Second check -> 304 Not Modified -> unchanged run, no new snapshot, no webhook
    with respx.mock as mock_router:
        route = mock_router.get("https://watched.example.com/status").mock(
            return_value=httpx.Response(304, headers={"ETag": '"v1"'})
        )
        counts_2 = await run_due_checks(session_factory)
        assert route.calls.last.request.headers["if-none-match"] == '"v1"'

    assert counts_2 == {"claimed": 1, "baseline": 0, "unchanged": 1, "changed": 0, "errors": 0}

    async with session_factory() as session:
        watch = await session.get(Watch, watch_id)
        assert watch is not None
        assert watch.locked_until is None
        snapshots = list((await session.scalars(select(Snapshot).where(Snapshot.watch_id == watch_id))).all())
        assert len(snapshots) == 1

        # Make watch due again for step 3
        watch.next_check_at = datetime.now(UTC) - timedelta(seconds=5)
        await session.commit()

    # 3. Third check -> real content change -> Snapshot + WebhookDelivery committed atomically
    with respx.mock as mock_router:
        mock_router.get("https://watched.example.com/status").mock(
            return_value=httpx.Response(
                200,
                text="<html><body><h1>Status</h1><p>Major outage</p></body></html>",
                headers={"ETag": '"v2"'},
            )
        )
        counts_3 = await run_due_checks(session_factory)

    assert counts_3 == {"claimed": 1, "baseline": 0, "unchanged": 0, "changed": 1, "errors": 0}

    async with session_factory() as session:
        watch = await session.get(Watch, watch_id)
        assert watch is not None
        assert watch.last_etag == '"v2"'
        assert watch.last_changed_at is not None
        assert watch.locked_until is None

        snapshots = list(
            (
                await session.scalars(
                    select(Snapshot)
                    .where(Snapshot.watch_id == watch_id)
                    .order_by(Snapshot.created_at.asc())
                )
            ).all()
        )
        assert len(snapshots) == 2
        assert snapshots[1].diff_from_previous is not None
        assert "-All green" in snapshots[1].diff_from_previous
        assert "+Major outage" in snapshots[1].diff_from_previous

        deliveries = list(
            (await session.scalars(select(WebhookDelivery).where(WebhookDelivery.watch_id == watch_id))).all()
        )
        assert len(deliveries) == 1
        delivery = deliveries[0]
        assert delivery.status == "pending"
        assert delivery.snapshot_id == snapshots[1].id
        assert delivery.event_id is not None
        assert delivery.next_attempt_at is not None
        assert delivery.payload["event"] == "watch.changed"
        assert delivery.payload["watch_id"] == str(watch_id)


async def test_scheduler_records_error_run_on_domain_failure(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _mock_public_dns(monkeypatch, ["watched.example.com"])
    _, watch_id, _ = await _seed_user_and_watch(
        session_factory,
        css_selector=".missing-element",
    )

    with respx.mock as mock_router:
        mock_router.get("https://watched.example.com/status").mock(
            return_value=httpx.Response(200, text="<html><body><p>Hello</p></body></html>")
        )
        counts = await run_due_checks(session_factory)

    assert counts["errors"] == 1

    async with session_factory() as session:
        watch = await session.get(Watch, watch_id)
        assert watch is not None
        assert watch.locked_until is None
        assert watch.next_check_at > datetime.now(UTC)

        runs = list((await session.scalars(select(CheckRun).where(CheckRun.watch_id == watch_id))).all())
        assert len(runs) == 1
        assert runs[0].status == "error"
        assert runs[0].error_message is not None
        assert ".missing-element" in runs[0].error_message


def test_hmac_webhook_signature_and_replay_rejection() -> None:
    secret = generate_webhook_secret()
    raw_body = b'{"event":"watch.changed","watch_id":"123"}'
    now_ts = int(time.time())

    sig = sign_webhook_payload(secret, now_ts, raw_body)
    assert sig.startswith(f"t={now_ts},v1=")
    assert verify_webhook_signature(secret, sig, raw_body) is True

    # Tampered payload fails
    assert verify_webhook_signature(secret, sig, raw_body + b" ") is False

    # Wrong secret fails
    assert verify_webhook_signature("wrong-secret", sig, raw_body) is False

    # Expired timestamp outside tolerance fails replay check
    stale_ts = now_ts - 600
    stale_sig = sign_webhook_payload(secret, stale_ts, raw_body)
    assert verify_webhook_signature(secret, stale_sig, raw_body, tolerance_seconds=300) is False

    # Malformed header fails
    assert verify_webhook_signature(secret, "malformed-header", raw_body) is False


async def test_webhook_delivery_200_success_and_signature_headers(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _mock_public_dns(monkeypatch, ["hooks.example.com"])
    _, watch_id, secret = await _seed_user_and_watch(session_factory)
    event_id = uuid.uuid4()

    async with session_factory() as session:
        delivery = WebhookDelivery(
            event_id=event_id,
            watch_id=watch_id,
            target_url="https://hooks.example.com/watchtower",
            payload={"event": "watch.changed", "watch_id": str(watch_id)},
            status="pending",
            attempt_count=0,
            next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        session.add(delivery)
        await session.commit()
        delivery_id = delivery.id

    long_response_text = "ok-" + ("x" * 1500)
    with respx.mock as mock_router:
        route = mock_router.post("https://hooks.example.com/watchtower").mock(
            return_value=httpx.Response(200, text=long_response_text)
        )
        counts = await process_pending_deliveries(session_factory)

        sent_request = route.calls.last.request
        assert sent_request.headers["content-type"] == "application/json"
        assert sent_request.headers["user-agent"] == WEBHOOK_USER_AGENT
        assert sent_request.headers["x-watchtower-event-id"] == str(event_id)
        sig_header = sent_request.headers["x-watchtower-signature"]
        assert verify_webhook_signature(secret, sig_header, sent_request.content) is True

    assert counts == {"claimed": 1, "delivered": 1, "retried": 0, "failed": 0, "dead": 0}

    async with session_factory() as session:
        updated = await session.get(WebhookDelivery, delivery_id)
        assert updated is not None
        assert updated.status == "delivered"
        assert updated.attempt_count == 1
        assert updated.last_http_status == 200
        assert updated.response_body is not None
        assert len(updated.response_body) == 1000
        assert updated.latency_ms is not None
        assert updated.delivered_at is not None
        assert updated.next_attempt_at is None


async def test_webhook_503_exponential_backoff_and_dead_transition(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _mock_public_dns(monkeypatch, ["hooks.example.com"])
    _, watch_id, _ = await _seed_user_and_watch(session_factory)

    async with session_factory() as session:
        delivery = WebhookDelivery(
            event_id=uuid.uuid4(),
            watch_id=watch_id,
            target_url="https://hooks.example.com/watchtower",
            payload={"event": "watch.changed"},
            status="pending",
            attempt_count=0,
            max_attempts=3,
            next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        session.add(delivery)
        await session.commit()
        delivery_id = delivery.id

    with respx.mock as mock_router:
        mock_router.post("https://hooks.example.com/watchtower").mock(
            return_value=httpx.Response(503, text="Service Unavailable")
        )

        # Attempt 1 -> pending, delay ~30..35s
        t1 = datetime.now(UTC)
        c1 = await process_pending_deliveries(session_factory)
        assert c1 == {"claimed": 1, "delivered": 0, "retried": 1, "failed": 0, "dead": 0}
        async with session_factory() as session:
            d1 = await session.get(WebhookDelivery, delivery_id)
            assert d1 is not None
            assert d1.status == "pending"
            assert d1.attempt_count == 1
            assert d1.next_attempt_at is not None
            delay_1 = (d1.next_attempt_at - t1).total_seconds()
            assert 29.0 <= delay_1 <= 37.0
            d1.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
            await session.commit()

        # Attempt 2 -> pending, delay ~60..65s
        t2 = datetime.now(UTC)
        c2 = await process_pending_deliveries(session_factory)
        assert c2 == {"claimed": 1, "delivered": 0, "retried": 1, "failed": 0, "dead": 0}
        async with session_factory() as session:
            d2 = await session.get(WebhookDelivery, delivery_id)
            assert d2 is not None
            assert d2.status == "pending"
            assert d2.attempt_count == 2
            assert d2.next_attempt_at is not None
            delay_2 = (d2.next_attempt_at - t2).total_seconds()
            assert 59.0 <= delay_2 <= 67.0
            d2.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
            await session.commit()

        # Attempt 3 (== max_attempts) -> dead
        c3 = await process_pending_deliveries(session_factory)
        assert c3 == {"claimed": 1, "delivered": 0, "retried": 0, "failed": 0, "dead": 1}
        async with session_factory() as session:
            d3 = await session.get(WebhookDelivery, delivery_id)
            assert d3 is not None
            assert d3.status == "dead"
            assert d3.attempt_count == 3
            assert d3.next_attempt_at is None
            assert d3.last_http_status == 503


async def test_webhook_400_marks_failed_immediately(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _mock_public_dns(monkeypatch, ["hooks.example.com"])
    _, watch_id, _ = await _seed_user_and_watch(session_factory)

    async with session_factory() as session:
        delivery = WebhookDelivery(
            event_id=uuid.uuid4(),
            watch_id=watch_id,
            target_url="https://hooks.example.com/watchtower",
            payload={"event": "watch.changed"},
            status="pending",
            attempt_count=0,
            max_attempts=5,
            next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        session.add(delivery)
        await session.commit()
        delivery_id = delivery.id

    with respx.mock as mock_router:
        mock_router.post("https://hooks.example.com/watchtower").mock(
            return_value=httpx.Response(400, text="Bad Request")
        )
        counts = await process_pending_deliveries(session_factory)

    assert counts == {"claimed": 1, "delivered": 0, "retried": 0, "failed": 1, "dead": 0}

    async with session_factory() as session:
        updated = await session.get(WebhookDelivery, delivery_id)
        assert updated is not None
        assert updated.status == "failed"
        assert updated.attempt_count == 1
        assert updated.last_http_status == 400
        assert updated.next_attempt_at is None


async def test_internal_tick_auth_history_replay_and_demo_sink(
    monkeypatch: pytest.MonkeyPatch,
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _mock_public_dns(monkeypatch, ["watched.example.com", "hooks.example.com"])

    # Reject missing or wrong X-Cron-Secret
    assert (await client.post("/internal/tick")).status_code == 401
    assert (
        await client.post("/internal/tick", headers={"X-Cron-Secret": "wrong-secret"})
    ).status_code == 401

    # Register & login user, create watch
    await client.post(
        "/auth/register",
        json={"email": "ops@example.com", "password": "strongpassword123"},
    )
    login_resp = await client.post(
        "/auth/login",
        json={"email": "ops@example.com", "password": "strongpassword123"},
    )
    token = login_resp.json()["access_token"]
    auth_headers = {"Authorization": f"Bearer {token}"}

    watch_resp = await client.post(
        "/watches",
        headers=auth_headers,
        json={
            "name": "Ops Page",
            "url": "https://watched.example.com/page",
            "webhook_url": "https://hooks.example.com/sink",
        },
    )
    assert watch_resp.status_code == 201
    watch_data = watch_resp.json()
    watch_id = watch_data["id"]
    webhook_secret = watch_data["webhook_secret"]

    # First /internal/tick -> baseline check
    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.get("https://watched.example.com/page").mock(
            return_value=httpx.Response(200, text="<html><body>v1</body></html>")
        )
        tick_1 = await client.post(
            "/internal/tick",
            headers={"X-Cron-Secret": settings.cron_secret},
        )

    assert tick_1.status_code == 200
    assert tick_1.json()["checks"]["baseline"] == 1

    # Trigger watch and simulate content change + webhook failure -> replay
    await client.post(f"/watches/{watch_id}/trigger", headers=auth_headers)
    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.get("https://watched.example.com/page").mock(
            return_value=httpx.Response(200, text="<html><body>v2</body></html>")
        )
        mock_router.post("https://hooks.example.com/sink").mock(
            return_value=httpx.Response(400, text="Bad payload")
        )
        tick_2 = await client.post(
            "/internal/tick",
            headers={"X-Cron-Secret": settings.cron_secret},
        )

    assert tick_2.status_code == 200
    assert tick_2.json()["checks"]["changed"] == 1
    assert tick_2.json()["deliveries"]["failed"] == 1

    # Inspect history endpoints
    snaps = (await client.get(f"/watches/{watch_id}/snapshots", headers=auth_headers)).json()
    runs = (await client.get(f"/watches/{watch_id}/runs", headers=auth_headers)).json()
    deliveries = (await client.get(f"/watches/{watch_id}/deliveries", headers=auth_headers)).json()
    assert len(snaps) == 2
    assert len(runs) == 2
    assert len(deliveries) == 1
    assert deliveries[0]["status"] == "failed"

    # Replay delivery
    delivery_id = deliveries[0]["id"]
    replay_resp = await client.post(f"/deliveries/{delivery_id}/replay", headers=auth_headers)
    assert replay_resp.status_code == 200
    replayed = replay_resp.json()
    assert replayed["status"] == "pending"
    assert replayed["attempt_count"] == 0
    assert replayed["next_attempt_at"] is not None

    # Test built-in /demo/webhook-sink/{watch_id} signature check & receipt storage
    sink_payload = {"event": "watch.changed", "watch_id": watch_id}
    raw_body = json.dumps(sink_payload, separators=(",", ":")).encode("utf-8")
    valid_sig = sign_webhook_payload(webhook_secret, int(time.time()), raw_body)

    bad_sink = await client.post(
        f"/demo/webhook-sink/{watch_id}",
        content=raw_body,
        headers={"Content-Type": "application/json", "X-Watchtower-Signature": "t=0,v1=bad"},
    )
    assert bad_sink.status_code == 401

    good_sink = await client.post(
        f"/demo/webhook-sink/{watch_id}",
        content=raw_body,
        headers={
            "Content-Type": "application/json",
            "X-Watchtower-Signature": valid_sig,
            "X-Watchtower-Event-Id": str(uuid.uuid4()),
        },
    )
    assert good_sink.status_code == 200

    receipts_resp = await client.get(f"/demo/webhook-sink/{watch_id}")
    assert receipts_resp.status_code == 200
    receipts = receipts_resp.json()
    assert len(receipts) == 1
    assert receipts[0]["payload"] == sink_payload
