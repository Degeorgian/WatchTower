from __future__ import annotations

import json
import uuid
from collections import deque
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from watchtower.db import get_db
from watchtower.schemas.delivery import SinkReceipt
from watchtower.services import watches as watch_service
from watchtower.services.security import verify_webhook_signature

MAX_RECEIPTS_PER_WATCH = 20

router = APIRouter(prefix="/demo/webhook-sink", tags=["demo"])

_sink_receipts: dict[uuid.UUID, deque[SinkReceipt]] = {}


def clear_sink_receipts() -> None:
    _sink_receipts.clear()


@router.post("/{watch_id}")
async def receive_demo_webhook(
    watch_id: uuid.UUID,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    x_watchtower_signature: Annotated[str | None, Header(alias="X-Watchtower-Signature")] = None,
    x_watchtower_event_id: Annotated[str | None, Header(alias="X-Watchtower-Event-Id")] = None,
) -> dict[str, str | None]:
    watch = await watch_service.get_watch_by_id(db, watch_id)
    if watch is None or not watch.webhook_secret:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watch not found")

    if not x_watchtower_signature:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-Watchtower-Signature header",
        )

    raw_body = await request.body()
    if not verify_webhook_signature(watch.webhook_secret, x_watchtower_signature, raw_body):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook signature",
        )

    try:
        parsed_payload: Any = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload",
        ) from exc

    if not isinstance(parsed_payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook payload must be a JSON object",
        )

    bucket = _sink_receipts.setdefault(watch_id, deque(maxlen=MAX_RECEIPTS_PER_WATCH))
    bucket.append(
        SinkReceipt(
            received_at=datetime.now(UTC),
            event_id=x_watchtower_event_id,
            signature=x_watchtower_signature,
            payload=parsed_payload,
        )
    )
    return {"status": "received", "event_id": x_watchtower_event_id}


@router.get("/{watch_id}", response_model=list[SinkReceipt])
async def inspect_demo_webhook_receipts(watch_id: uuid.UUID) -> list[SinkReceipt]:
    bucket = _sink_receipts.get(watch_id)
    if bucket is None:
        return []
    return list(bucket)
