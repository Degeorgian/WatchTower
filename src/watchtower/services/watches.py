from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from watchtower.models.watch import Watch
from watchtower.schemas.watch import WatchCreate, WatchUpdate
from watchtower.services.security import generate_webhook_secret


async def create_watch(
    db: AsyncSession,
    user_id: uuid.UUID,
    data: WatchCreate,
) -> Watch:
    watch = Watch(
        user_id=user_id,
        name=data.name,
        url=str(data.url),
        css_selector=data.css_selector,
        check_interval_seconds=data.check_interval_seconds,
        webhook_url=str(data.webhook_url) if data.webhook_url is not None else None,
        webhook_secret=generate_webhook_secret(),
        is_active=data.is_active,
        next_check_at=datetime.now(UTC),
    )
    db.add(watch)
    await db.commit()
    await db.refresh(watch)
    return watch


async def list_watches(db: AsyncSession, user_id: uuid.UUID) -> list[Watch]:
    result = await db.scalars(
        select(Watch).where(Watch.user_id == user_id).order_by(Watch.created_at.desc())
    )
    return list(result.all())


async def get_watch(
    db: AsyncSession,
    user_id: uuid.UUID,
    watch_id: uuid.UUID,
) -> Watch | None:
    return await db.scalar(
        select(Watch).where(Watch.id == watch_id, Watch.user_id == user_id)
    )


async def update_watch(
    db: AsyncSession,
    user_id: uuid.UUID,
    watch_id: uuid.UUID,
    data: WatchUpdate,
) -> Watch | None:
    watch = await get_watch(db, user_id, watch_id)
    if watch is None:
        return None

    updates = data.model_dump(exclude_unset=True)
    for field_name, value in updates.items():
        if field_name in ("url", "webhook_url") and value is not None:
            value = str(value)
        setattr(watch, field_name, value)

    await db.commit()
    await db.refresh(watch)
    return watch


async def delete_watch(
    db: AsyncSession,
    user_id: uuid.UUID,
    watch_id: uuid.UUID,
) -> bool:
    watch = await get_watch(db, user_id, watch_id)
    if watch is None:
        return False

    await db.delete(watch)
    await db.commit()
    return True


async def trigger_watch(
    db: AsyncSession,
    user_id: uuid.UUID,
    watch_id: uuid.UUID,
) -> Watch | None:
    watch = await get_watch(db, user_id, watch_id)
    if watch is None:
        return None

    watch.next_check_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(watch)
    return watch
