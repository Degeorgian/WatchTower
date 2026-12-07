from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from watchtower.api.deps import get_current_user
from watchtower.db import get_db
from watchtower.models.user import User
from watchtower.models.watch import Watch
from watchtower.schemas.watch import WatchCreate, WatchResponse, WatchUpdate
from watchtower.services import watches as watch_service

router = APIRouter(prefix="/watches", tags=["watches"])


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
