from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from watchtower.config import settings
from watchtower.db import get_session_factory
from watchtower.schemas.delivery import TickResponse
from watchtower.services.scheduler import run_due_checks
from watchtower.services.webhooks import process_pending_deliveries

router = APIRouter(prefix="/internal", tags=["internal"])


@router.post("/tick", response_model=TickResponse)
async def internal_tick(
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(get_session_factory)],
    x_cron_secret: Annotated[str | None, Header(alias="X-Cron-Secret")] = None,
) -> TickResponse:
    if x_cron_secret is None or not hmac.compare_digest(x_cron_secret, settings.cron_secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid cron secret",
        )

    checks_summary = await run_due_checks(session_factory)
    deliveries_summary = await process_pending_deliveries(session_factory)
    return TickResponse(checks=checks_summary, deliveries=deliveries_summary)
