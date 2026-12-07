# Watchtower Agent Guidelines
- Package manager: always use `uv add` and `uv run`. Never invoke raw `pip`.
- Project layout: `src` layout. All application code lives under `src/watchtower/` and is imported as `watchtower.<module>`. Alembic migrations live at the root `alembic/` folder.
- Python version: 3.13 with full type annotations checked via `uv run basedpyright`.
- Database: SQLAlchemy 2.0 async API (`select()`, `Mapped[]`, `mapped_column()`). Never use legacy 1.x `session.query()`.
- Driver: `psycopg` v3 async (`postgresql+psycopg://`).
- Configuration: read all settings from `watchtower.config.settings` (`pydantic-settings`). Never hardcode secrets or URLs.
- Architecture: keep `src/watchtower/services/` free of FastAPI imports (`Request`, `HTTPException`). Route handlers in `src/watchtower/api/` must delegate business logic to `services/`.
- Verification: after completing any phase, run `uv run ruff check .`, `uv run basedpyright`, and `uv run pytest`, fixing all errors before concluding.
