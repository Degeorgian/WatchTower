from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from watchtower.models.check_run import CheckRun
from watchtower.models.snapshot import Snapshot
from watchtower.models.watch import Watch
from watchtower.models.webhook_delivery import WebhookDelivery
from watchtower.services.differ import compute_unified_diff, extract_and_normalize
from watchtower.services.exceptions import (
    FetchError,
    ResponseTooLargeError,
    SelectorNotFoundError,
    UnsafeURLError,
)
from watchtower.services.fetcher import FetchResult, fetch_page

CLAIM_LOCK_MINUTES = 5

logger = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class _ClaimedWatch:
    watch_id: uuid.UUID
    url: str
    css_selector: str | None
    last_etag: str | None
    last_modified: str | None


async def _claim_due_watches(
    session_factory: async_sessionmaker[AsyncSession],
    batch_size: int,
) -> list[_ClaimedWatch]:
    now = datetime.now(UTC)
    lock_expiry = now + timedelta(minutes=CLAIM_LOCK_MINUTES)

    async with session_factory() as session:
        stmt = (
            select(Watch)
            .where(
                Watch.is_active.is_(True),
                Watch.next_check_at <= now,
                or_(Watch.locked_until.is_(None), Watch.locked_until < now),
            )
            .order_by(Watch.next_check_at.asc())
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        )
        watches = list((await session.scalars(stmt)).all())
        claimed: list[_ClaimedWatch] = []
        for watch in watches:
            watch.locked_until = lock_expiry
            claimed.append(
                _ClaimedWatch(
                    watch_id=watch.id,
                    url=watch.url,
                    css_selector=watch.css_selector,
                    last_etag=watch.last_etag,
                    last_modified=watch.last_modified,
                )
            )
        await session.commit()
    return claimed


async def _execute_claimed_watch(
    session_factory: async_sessionmaker[AsyncSession],
    claimed: _ClaimedWatch,
) -> str:
    started_at = datetime.now(UTC)
    t0 = time.perf_counter()

    fetch_result: FetchResult | None = None
    normalized_text: str | None = None
    content_hash: str | None = None
    error_message: str | None = None
    error_http_status: int | None = None

    try:
        fetch_result = await fetch_page(
            claimed.url,
            etag=claimed.last_etag,
            last_modified=claimed.last_modified,
        )
        if not fetch_result.not_modified:
            normalized_text, content_hash = extract_and_normalize(
                fetch_result.body or "",
                css_selector=claimed.css_selector,
            )
    except (UnsafeURLError, ResponseTooLargeError, FetchError, SelectorNotFoundError) as exc:
        error_message = str(exc)
        if isinstance(exc, FetchError):
            error_http_status = exc.status_code

    finished_at = datetime.now(UTC)
    duration_ms = int((time.perf_counter() - t0) * 1000)

    async with session_factory() as session:
        watch = await session.get(Watch, claimed.watch_id)
        if watch is None:
            return "skipped"

        next_check = finished_at + timedelta(seconds=watch.check_interval_seconds)

        if error_message is not None:
            session.add(
                CheckRun(
                    watch_id=watch.id,
                    status="error",
                    http_status=error_http_status,
                    changed=False,
                    duration_ms=duration_ms,
                    error_message=error_message,
                    started_at=started_at,
                    finished_at=finished_at,
                )
            )
            watch.last_checked_at = finished_at
            watch.next_check_at = next_check
            watch.locked_until = None
            await session.commit()
            return "errors"

        assert fetch_result is not None

        if fetch_result.not_modified or content_hash == watch.last_content_hash:
            session.add(
                CheckRun(
                    watch_id=watch.id,
                    status="unchanged",
                    http_status=fetch_result.status_code,
                    changed=False,
                    duration_ms=duration_ms,
                    started_at=started_at,
                    finished_at=finished_at,
                )
            )
            if fetch_result.etag is not None:
                watch.last_etag = fetch_result.etag
            if fetch_result.last_modified is not None:
                watch.last_modified = fetch_result.last_modified
            watch.last_checked_at = finished_at
            watch.next_check_at = next_check
            watch.locked_until = None
            await session.commit()
            return "unchanged"

        assert normalized_text is not None
        assert content_hash is not None

        if watch.last_content_hash is None:
            baseline = Snapshot(
                watch_id=watch.id,
                content_hash=content_hash,
                normalized_content=normalized_text,
                diff_from_previous="",
                http_status=fetch_result.status_code,
                etag=fetch_result.etag,
                last_modified=fetch_result.last_modified,
            )
            session.add(baseline)
            await session.flush()

            session.add(
                CheckRun(
                    watch_id=watch.id,
                    snapshot_id=baseline.id,
                    status="baseline",
                    http_status=fetch_result.status_code,
                    changed=False,
                    duration_ms=duration_ms,
                    started_at=started_at,
                    finished_at=finished_at,
                )
            )
            watch.last_content_hash = content_hash
            watch.last_etag = fetch_result.etag
            watch.last_modified = fetch_result.last_modified
            watch.last_checked_at = finished_at
            watch.next_check_at = next_check
            watch.locked_until = None
            await session.commit()
            return "baseline"

        previous_snapshot = await session.scalar(
            select(Snapshot)
            .where(Snapshot.watch_id == watch.id)
            .order_by(Snapshot.created_at.desc())
            .limit(1)
        )
        previous_text = previous_snapshot.normalized_content if previous_snapshot is not None else ""
        diff_text = compute_unified_diff(previous_text, normalized_text)

        new_snapshot = Snapshot(
            watch_id=watch.id,
            content_hash=content_hash,
            normalized_content=normalized_text,
            diff_from_previous=diff_text,
            http_status=fetch_result.status_code,
            etag=fetch_result.etag,
            last_modified=fetch_result.last_modified,
        )
        session.add(new_snapshot)
        await session.flush()

        session.add(
            CheckRun(
                watch_id=watch.id,
                snapshot_id=new_snapshot.id,
                status="changed",
                http_status=fetch_result.status_code,
                changed=True,
                duration_ms=duration_ms,
                started_at=started_at,
                finished_at=finished_at,
            )
        )

        if watch.webhook_url:
            event_id = uuid.uuid4()
            webhook_payload: dict[str, Any] = {
                "event": "watch.changed",
                "event_id": str(event_id),
                "watch_id": str(watch.id),
                "watch_name": watch.name,
                "url": watch.url,
                "snapshot_id": str(new_snapshot.id),
                "previous_hash": watch.last_content_hash,
                "current_hash": content_hash,
                "diff": diff_text,
                "detected_at": finished_at.isoformat(),
            }
            session.add(
                WebhookDelivery(
                    event_id=event_id,
                    watch_id=watch.id,
                    snapshot_id=new_snapshot.id,
                    target_url=watch.webhook_url,
                    payload=webhook_payload,
                    status="pending",
                    attempt_count=0,
                    next_attempt_at=finished_at,
                )
            )

        watch.last_content_hash = content_hash
        watch.last_etag = fetch_result.etag
        watch.last_modified = fetch_result.last_modified
        watch.last_checked_at = finished_at
        watch.last_changed_at = finished_at
        watch.next_check_at = next_check
        watch.locked_until = None
        await session.commit()
        return "changed"


async def run_due_checks(
    session_factory: async_sessionmaker[AsyncSession],
    batch_size: int = 10,
) -> dict[str, int]:
    claimed_watches = await _claim_due_watches(session_factory, batch_size)
    counts: dict[str, int] = {
        "claimed": len(claimed_watches),
        "baseline": 0,
        "unchanged": 0,
        "changed": 0,
        "errors": 0,
    }

    for claimed in claimed_watches:
        with structlog.contextvars.bound_contextvars(watch_id=str(claimed.watch_id)):
            outcome = await _execute_claimed_watch(session_factory, claimed)
            logger.info("watch.check_completed", outcome=outcome)
            if outcome in counts:
                counts[outcome] += 1

    return counts
