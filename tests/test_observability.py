from __future__ import annotations

import uuid

import httpx
import pytest

from watchtower.config import settings
from watchtower.db import engine
from watchtower.logging import configure_logging


async def test_health_returns_generated_and_echoed_request_id(
    client: httpx.AsyncClient,
) -> None:
    generated_resp = await client.get("/health")
    assert generated_resp.status_code == 200
    generated_id = generated_resp.headers.get("X-Request-ID")
    assert generated_id is not None
    uuid.UUID(generated_id)

    custom_id = "req-observability-test-123"
    echoed_resp = await client.get("/health", headers={"X-Request-ID": custom_id})
    assert echoed_resp.status_code == 200
    assert echoed_resp.headers.get("X-Request-ID") == custom_id


def test_configure_logging_dev_and_prod_and_db_pool_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "app_env", "production")
    configure_logging()

    monkeypatch.setattr(settings, "app_env", "development")
    configure_logging()

    assert getattr(engine.pool, "_recycle", None) == 300
    assert getattr(engine.pool, "_pre_ping", False) is True
