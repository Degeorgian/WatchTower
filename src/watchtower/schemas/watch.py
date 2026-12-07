from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, HttpUrl, model_validator


class WatchCreate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(min_length=1, max_length=255)
    url: HttpUrl
    css_selector: str | None = Field(default=None, max_length=500)
    check_interval_seconds: int = Field(
        default=300,
        ge=60,
        validation_alias=AliasChoices("check_interval_seconds", "interval_seconds"),
    )
    webhook_url: HttpUrl | None = None
    is_active: bool = True


class WatchUpdate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str | None = Field(default=None, min_length=1, max_length=255)
    url: HttpUrl | None = None
    css_selector: str | None = Field(default=None, max_length=500)
    check_interval_seconds: int | None = Field(
        default=None,
        ge=60,
        validation_alias=AliasChoices("check_interval_seconds", "interval_seconds"),
    )
    webhook_url: HttpUrl | None = None
    is_active: bool | None = None

    @model_validator(mode="after")
    def _reject_null_required_fields(self) -> WatchUpdate:
        for field_name in ("name", "url", "check_interval_seconds", "is_active"):
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"'{field_name}' cannot be null")
        return self


class WatchResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    name: str
    url: str
    css_selector: str | None
    check_interval_seconds: int
    webhook_url: str | None
    webhook_secret: str | None
    is_active: bool
    next_check_at: datetime
    last_checked_at: datetime | None
    last_changed_at: datetime | None
    created_at: datetime
    updated_at: datetime
