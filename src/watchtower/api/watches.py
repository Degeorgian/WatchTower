from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from watchtower.api.deps import get_current_user
from watchtower.db import get_db
from watchtower.models.check_run import CheckRun
from watchtower.models.snapshot import Snapshot
from watchtower.models.user import User
from watchtower.models.watch import Watch
from watchtower.models.webhook_delivery import WebhookDelivery
from watchtower.schemas.delivery import (
    CheckRunResponse,
    SnapshotResponse,
    WebhookDeliveryResponse,
)
from watchtower.schemas.watch import WatchCreate, WatchResponse, WatchUpdate
from watchtower.services import watches as watch_service

router = APIRouter(prefix="/watches", tags=["watches"])
deliveries_router = APIRouter(prefix="/deliveries", tags=["deliveries"])


@router.post("", status_code=status.HTTP_201_CREATED, response_model=WatchResponse)
async def create_watch(
    payload: WatchCreate,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> Watch:
    return await watch_service.create_watch(db, current_user.id, payload)


@router.get("", response_model=list[WatchResponse])
async def list_watches(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> list[Watch]:
    return await watch_service.list_watches(db, current_user.id)


@router.get("/{watch_id}", response_model=WatchResponse)
async def get_watch(
    watch_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> Watch:
    watch = await watch_service.get_watch(db, current_user.id, watch_id)
    if watch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watch not found")
    return watch


@router.patch("/{watch_id}", response_model=WatchResponse)
async def update_watch(
    watch_id: uuid.UUID,
    payload: WatchUpdate,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> Watch:
    watch = await watch_service.update_watch(db, current_user.id, watch_id, payload)
    if watch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watch not found")
    return watch


@router.delete("/{watch_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_watch(
    watch_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    deleted = await watch_service.delete_watch(db, current_user.id, watch_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watch not found")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{watch_id}/trigger", response_model=WatchResponse)
async def trigger_watch(
    watch_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> Watch:
    watch = await watch_service.trigger_watch(db, current_user.id, watch_id)
    if watch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watch not found")
    return watch


@router.get("/{watch_id}/snapshots", response_model=list[SnapshotResponse])
async def list_watch_snapshots(
    watch_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> list[Snapshot]:
    snapshots = await watch_service.list_watch_snapshots(db, current_user.id, watch_id)
    if snapshots is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watch not found")
    return snapshots


@router.get("/{watch_id}/runs", response_model=list[CheckRunResponse])
async def list_watch_runs(
    watch_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> list[CheckRun]:
    runs = await watch_service.list_watch_runs(db, current_user.id, watch_id)
    if runs is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watch not found")
    return runs


@router.get("/{watch_id}/deliveries", response_model=list[WebhookDeliveryResponse])
async def list_watch_deliveries(
    watch_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> list[WebhookDelivery]:
    deliveries = await watch_service.list_watch_deliveries(db, current_user.id, watch_id)
    if deliveries is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watch not found")
    return deliveries


@deliveries_router.post("/{delivery_id}/replay", response_model=WebhookDeliveryResponse)
async def replay_delivery(
    delivery_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> WebhookDelivery:
    delivery = await watch_service.replay_delivery(db, current_user.id, delivery_id)
    if delivery is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Delivery not found")
    return delivery
