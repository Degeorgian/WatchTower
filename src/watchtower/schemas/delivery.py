from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class SnapshotResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    watch_id: uuid.UUID
    content_hash: str
    normalized_content: str
    diff_from_previous: str | None
    http_status: int | None
    etag: str | None
    last_modified: str | None
    created_at: datetime


class CheckRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    watch_id: uuid.UUID
    snapshot_id: uuid.UUID | None
    status: str
    http_status: int | None
    changed: bool
    duration_ms: int | None
    error_message: str | None
    started_at: datetime
    finished_at: datetime | None


class WebhookDeliveryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_id: uuid.UUID
    watch_id: uuid.UUID
    snapshot_id: uuid.UUID | None
    target_url: str
    payload: dict[str, Any]
    status: str
    attempt_count: int
    max_attempts: int
    next_attempt_at: datetime | None
    last_http_status: int | None
    response_body: str | None
    latency_ms: int | None
    last_error: str | None
    delivered_at: datetime | None
    created_at: datetime
    updated_at: datetime


class TickResponse(BaseModel):
    checks: dict[str, int]
    deliveries: dict[str, int]


class SinkReceipt(BaseModel):
    received_at: datetime
    event_id: str | None
    signature: str
    payload: dict[str, Any]
