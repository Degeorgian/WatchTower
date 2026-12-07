from __future__ import annotations

import json
import random
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from watchtower.config import settings
from watchtower.models.webhook_delivery import WebhookDelivery
from watchtower.services.exceptions import UnsafeURLError
from watchtower.services.security import sign_webhook_payload
from watchtower.services.ssrf import validate_url_safe

DELIVERY_LEASE_MINUTES = 2
WEBHOOK_USER_AGENT = "WatchtowerWebhook/1.0"
WEBHOOK_TIMEOUT = httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0)
MAX_RESPONSE_BODY_CHARS = 1000
RETRYABLE_HTTP_STATUS_CODES = frozenset({408, 429})

logger = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class _ClaimedDelivery:
    delivery_id: uuid.UUID
    watch_id: uuid.UUID
    event_id: uuid.UUID
    target_url: str
    webhook_secret: str
    payload: dict[str, Any]


async def _claim_pending_deliveries(
    session_factory: async_sessionmaker[AsyncSession],
    batch_size: int,
) -> list[_ClaimedDelivery]:
    now = datetime.now(UTC)
    lease_until = now + timedelta(minutes=DELIVERY_LEASE_MINUTES)

    async with session_factory() as session:
        stmt = (
            select(WebhookDelivery)
            .options(selectinload(WebhookDelivery.watch))
            .where(
                WebhookDelivery.status == "pending",
                WebhookDelivery.next_attempt_at <= now,
            )
            .order_by(WebhookDelivery.next_attempt_at.asc())
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        )
        deliveries = list((await session.scalars(stmt)).all())
        claimed: list[_ClaimedDelivery] = []
        for delivery in deliveries:
            delivery.next_attempt_at = lease_until
            target_url = delivery.watch.webhook_url or delivery.target_url
            secret = delivery.watch.webhook_secret or ""
            claimed.append(
                _ClaimedDelivery(
                    delivery_id=delivery.id,
                    watch_id=delivery.watch_id,
                    event_id=delivery.event_id,
                    target_url=target_url,
                    webhook_secret=secret,
                    payload=delivery.payload,
                )
            )
        await session.commit()
    return claimed


def _compute_backoff_seconds(attempt_count: int) -> float:
    base_delay = min(3600, 15 * (2**attempt_count))
    return float(base_delay) + random.uniform(0.0, 5.0)


async def _deliver_one(
    session_factory: async_sessionmaker[AsyncSession],
    claimed: _ClaimedDelivery,
) -> str:
    raw_body = json.dumps(claimed.payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

    url_error: str | None = None
    try:
        await validate_url_safe(claimed.target_url, allow_local=settings.allow_local_webhooks)
    except UnsafeURLError as exc:
        url_error = str(exc)

    status_code: int | None = None
    response_body: str | None = None
    request_error: str | None = None
    latency_ms: int | None = None

    if url_error is None:
        timestamp = int(time.time())
        signature = sign_webhook_payload(claimed.webhook_secret, timestamp, raw_body)
        headers = {
            "Content-Type": "application/json",
            "X-Watchtower-Signature": signature,
            "X-Watchtower-Event-Id": str(claimed.event_id),
            "User-Agent": WEBHOOK_USER_AGENT,
        }

        t0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(
                timeout=WEBHOOK_TIMEOUT,
                follow_redirects=False,
            ) as client:
                response = await client.post(
                    claimed.target_url,
                    content=raw_body,
                    headers=headers,
                )
            latency_ms = int((time.perf_counter() - t0) * 1000)
            status_code = response.status_code
            response_body = response.text[:MAX_RESPONSE_BODY_CHARS]
        except httpx.RequestError as exc:
            latency_ms = int((time.perf_counter() - t0) * 1000)
            request_error = str(exc)

    attempt_now = datetime.now(UTC)

    async with session_factory() as session:
        delivery = await session.get(WebhookDelivery, claimed.delivery_id)
        if delivery is None:
            return "skipped"

        delivery.attempt_count += 1
        delivery.latency_ms = latency_ms

        if url_error is not None:
            delivery.status = "failed"
            delivery.last_error = url_error
            delivery.next_attempt_at = None
            await session.commit()
            return "failed"

        if status_code is not None and 200 <= status_code < 300:
            delivery.status = "delivered"
            delivery.last_http_status = status_code
            delivery.response_body = response_body
            delivery.last_error = None
            delivery.delivered_at = attempt_now
            delivery.next_attempt_at = None
            await session.commit()
            return "delivered"

        is_retryable = request_error is not None or (
            status_code is not None
            and (status_code >= 500 or status_code in RETRYABLE_HTTP_STATUS_CODES)
        )

        delivery.last_http_status = status_code
        delivery.response_body = response_body

        if is_retryable:
            delivery.last_error = (
                request_error if request_error is not None else f"HTTP {status_code}"
            )
            if delivery.attempt_count >= delivery.max_attempts:
                delivery.status = "dead"
                delivery.next_attempt_at = None
                await session.commit()
                return "dead"

            delay_seconds = _compute_backoff_seconds(delivery.attempt_count)
            delivery.status = "pending"
            delivery.next_attempt_at = attempt_now + timedelta(seconds=delay_seconds)
            await session.commit()
            return "retried"

        delivery.status = "failed"
        delivery.last_error = f"Non-retryable HTTP {status_code}"
        delivery.next_attempt_at = None
        await session.commit()
        return "failed"


async def process_pending_deliveries(
    session_factory: async_sessionmaker[AsyncSession],
    batch_size: int = 10,
) -> dict[str, int]:
    claimed_deliveries = await _claim_pending_deliveries(session_factory, batch_size)
    counts: dict[str, int] = {
        "claimed": len(claimed_deliveries),
        "delivered": 0,
        "retried": 0,
        "failed": 0,
        "dead": 0,
    }

    for claimed in claimed_deliveries:
        with structlog.contextvars.bound_contextvars(
            watch_id=str(claimed.watch_id),
            delivery_id=str(claimed.delivery_id),
        ):
            outcome = await _deliver_one(session_factory, claimed)
            logger.info("webhook.delivery_completed", outcome=outcome)
            if outcome in counts:
                counts[outcome] += 1

    return counts
