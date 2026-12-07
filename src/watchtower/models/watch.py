from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Uuid, func, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from watchtower.db import Base

if TYPE_CHECKING:
    from watchtower.models.check_run import CheckRun
    from watchtower.models.snapshot import Snapshot
    from watchtower.models.user import User
    from watchtower.models.webhook_delivery import WebhookDelivery


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Watch(Base):
    __tablename__ = "watches"
    __table_args__ = (
        Index("ix_watches_is_active_next_check_at", "is_active", "next_check_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    css_selector: Mapped[str | None] = mapped_column(String(500), nullable=True)
    check_interval_seconds: Mapped[int] = mapped_column(
        Integer,
        default=300,
        server_default=text("300"),
        nullable=False,
    )
    webhook_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    webhook_secret: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=text("true"),
        nullable=False,
    )
    next_check_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        server_default=func.now(),
        nullable=False,
    )
    locked_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    last_content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_etag: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    last_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
        nullable=False,
    )

    user: Mapped[User] = relationship(back_populates="watches")
    snapshots: Mapped[list[Snapshot]] = relationship(
        back_populates="watch",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    check_runs: Mapped[list[CheckRun]] = relationship(
        back_populates="watch",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    webhook_deliveries: Mapped[list[WebhookDelivery]] = relationship(
        back_populates="watch",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
