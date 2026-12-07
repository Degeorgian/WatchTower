# Watchtower

Watchtower is an async web page change monitoring and signed webhook delivery service built with **FastAPI**, **SQLAlchemy 2.0**, **PostgreSQL**, and **Python 3.13**. It periodically fetches public web pages with SSRF protection and conditional HTTP caching, strips noisy DOM elements to detect meaningful text diffs, and dispatches HMAC-SHA256 signed webhooks with exponential-backoff retries.

---

## Key Features

- **SSRF-Safe Conditional HTTP Fetching**
  - Enforces `http`/`https` schemes, resolves all A/AAAA DNS records off the event loop, and blocks loopback, private, link-local (e.g., `169.254.169.254`), multicast, reserved, unspecified, and IPv4-mapped IPv6 targets.
  - Uses a manual redirect loop (`follow_redirects=False`, up to 5 hops) validating every `Location` target before connecting.
  - Supports polite conditional requests (`If-None-Match` / `If-Modified-Since` → `304 Not Modified`) and streams response bodies with an immediate abort above `MAX_RESPONSE_BYTES`.
- **Meaningful HTML Change Detection**
  - Uses `selectolax` (`LexborHTMLParser`) to strip noisy elements (`script`, `style`, `noscript`, `iframe`, `svg`, `template`) before extracting either a CSS selector or `<body>` text.
  - Normalizes per-line whitespace, hashes UTF-8 content with SHA-256, and stores unified diffs (`difflib.unified_diff`) on real content changes.
- **PostgreSQL `FOR UPDATE SKIP LOCKED` Scheduler**
  - Two-phase claim-and-execute worker (`run_due_checks`) claims due watches with short leases (`locked_until`) and commits before making outbound HTTP requests so DB locks and connections are never held during network I/O.
  - First successful run captures a baseline snapshot without firing a webhook; subsequent changes atomically insert a new `Snapshot`, `CheckRun`, and pending `WebhookDelivery` in one transaction.
- **HMAC-SHA256 Signed Webhooks & Retries**
  - Signs compact JSON payloads with `X-Watchtower-Signature: t=<unix_ts>,v1=<hmac_sha256_hex>` and an idempotency header `X-Watchtower-Event-Id`.
  - Retries `5xx`, `429`, `408`, and transport errors with capped exponential backoff + jitter (`min(3600, 15 * 2^attempt) + uniform(0, 5)`) before transitioning to `dead` at `max_attempts`; marks non-retryable `4xx` responses `failed` immediately.
- **Dual Authentication & Multi-Tenant Isolation**
  - Argon2id password hashing (`pwdlib`), HS256-pinned JWTs (`PyJWT`), and rotatable `wt_live_...` API keys stored strictly as SHA-256 digests (`users.api_key_hash`).
  - Supports both `Authorization: Bearer <jwt>` and `X-API-Key: <key>` with strict `user_id` scoping across all watch, snapshot, run, and delivery endpoints.
- **Zero-Build Developer Dashboard & Built-in Demo Sink**
  - Dark-slate single-page UI served directly at `/` using Tailwind CSS + Alpine.js (strictly `x-text` rendered for XSS safety).
  - Includes a built-in `/demo/webhook-sink/{watch_id}` endpoint that verifies `X-Watchtower-Signature` against the watch's `webhook_secret` and displays live received payloads in the dashboard.
- **Production Observability & Cloud-Ready Packaging**
  - `structlog` structured logging (console in development, JSON in production) unifying stdlib and Uvicorn logs with `X-Request-ID`, `watch_id`, and `delivery_id` contextvars.
  - Serverless Postgres pool tuning (`pool_pre_ping=True`, `pool_recycle=300`), multi-stage non-root `Dockerfile`, standalone local worker (`python -m watchtower.worker`), and GitHub Actions CI + `/internal/tick` cron workflows.

---

## Tech Stack

| Layer | Technology |
| :--- | :--- |
| API & Static UI | FastAPI, Uvicorn, Tailwind CSS (CDN), Alpine.js (CDN) |
| Database & Migrations | PostgreSQL 16, SQLAlchemy 2.0 (async), `psycopg` v3, Alembic |
| Fetching & Diffing | `httpx` (async streaming), `selectolax`, `difflib` |
| Auth & Crypto | `pwdlib[argon2]`, `PyJWT` (HS256), `hmac` / `hashlib` |
| Observability & Tooling | `structlog`, `uv`, `ruff`, `basedpyright`, `pytest`, `respx` |

---

## Project Layout

```text
watchtower/
├── alembic/                      # Async Alembic migrations & env.py
├── scripts/entrypoint.sh         # Container entrypoint (migrate + uvicorn)
├── src/watchtower/
│   ├── api/                      # FastAPI routers (auth, watches, internal, sink, deps)
│   ├── models/                   # SQLAlchemy 2.0 ORM models
│   ├── schemas/                  # Pydantic v2 request/response schemas
│   ├── services/                 # FastAPI-free business logic (ssrf, fetcher, differ, scheduler, webhooks, security)
│   ├── static/                   # Single-page dashboard (index.html, app.js)
│   ├── config.py                 # pydantic-settings configuration
│   ├── db.py                     # Async engine, session factory, Base
│   ├── logging.py                # structlog + stdlib/uvicorn setup
│   ├── main.py                   # FastAPI app, middleware, static mounts
│   └── worker.py                 # Standalone async polling worker
├── tests/                        # Async integration & unit test suite
├── .github/workflows/            # CI (ci.yml) & scheduled cron (watchtower-tick.yml)
├── Dockerfile                    # Multi-stage uv -> python:3.13-slim non-root image
└── pyproject.toml
```

---

## Local Development

### Prerequisites

- Python **3.13+**
- [`uv`](https://docs.astral.sh/uv/)
- PostgreSQL **16+** (with `watchtower_dev` and `watchtower_test` databases created)

### 1. Install Dependencies

```bash
uv sync
```

### 2. Configure Environment

Copy `.env.example` to `.env` and fill in your local PostgreSQL credentials and secrets:

```bash
cp .env.example .env
```

| Variable | Description | Default |
| :--- | :--- | :--- |
| `APP_ENV` | `development` (console logs) or `production` (JSON logs) | `development` |
| `DATABASE_URL` | Async Postgres URL (`postgresql+psycopg://...`) | *required* |
| `TEST_DATABASE_URL` | Dedicated Postgres URL used by `pytest` | `None` |
| `JWT_SECRET_KEY` | Secret key for signing HS256 JWT access tokens | *required* |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | JWT expiration window in minutes | `60` |
| `CRON_SECRET` | Shared secret for `POST /internal/tick` (`X-Cron-Secret`) | *required* |
| `ALLOW_LOCAL_WEBHOOKS` | Allow loopback (`127.0.0.1` / `::1`) webhook targets for demo sink testing | `false` |
| `MAX_RESPONSE_BYTES` | Maximum streamed HTTP response size when fetching watched pages | `5242880` (5 MiB) |
| `WORKER_POLL_INTERVAL_SECONDS` | Polling interval for `python -m watchtower.worker` | `10` |

### 3. Apply Database Migrations

```bash
uv run alembic upgrade head
```

### 4. Run the API Server & Background Worker

Start the FastAPI server (serves both the REST API and dashboard at `http://localhost:8000`):

```bash
uv run uvicorn watchtower.main:app --reload
```

In a second terminal, start the standalone polling worker:

```bash
uv run python -m watchtower.worker
```

Open `http://localhost:8000` to register an account, create a watch (with the one-click **Use Built-in Demo Sink** option), click **Check Now**, and inspect snapshots, color-coded diffs, check runs, and verified webhook deliveries live.

---

## API Overview

| Method & Path | Auth | Description |
| :--- | :--- | :--- |
| `GET /` | Public | Serves the single-page Watchtower dashboard |
| `GET /health` | Public | Executes `SELECT 1` against Postgres; echoes `X-Request-ID` |
| `POST /auth/register` | Public | Register a new user (`201`, or `409` if email exists) |
| `POST /auth/login` | Public | Authenticate and return a Bearer JWT |
| `GET /auth/me` | JWT / API Key | Return current authenticated user |
| `POST /auth/api-key/rotate` | JWT / API Key | Generate & return a new `wt_live_...` API key once |
| `POST /watches` | JWT / API Key | Create a watch (`check_interval_seconds >= 60`, auto-generates 32-byte hex `webhook_secret`) |
| `GET /watches` | JWT / API Key | List watches belonging to the current user |
| `GET /watches/{watch_id}` | JWT / API Key | Retrieve a single watch |
| `PATCH /watches/{watch_id}` | JWT / API Key | Partially update a watch (pause/resume, selector, interval, webhook) |
| `DELETE /watches/{watch_id}` | JWT / API Key | Delete a watch and cascade its snapshots/runs/deliveries |
| `POST /watches/{watch_id}/trigger` | JWT / API Key | Schedule an immediate check (`next_check_at = now()`) |
| `GET /watches/{watch_id}/snapshots` | JWT / API Key | List snapshots and unified diffs for a watch |
| `GET /watches/{watch_id}/runs` | JWT / API Key | List check execution runs (status, HTTP status, duration, errors) |
| `GET /watches/{watch_id}/deliveries` | JWT / API Key | List webhook delivery attempts and statuses |
| `POST /deliveries/{delivery_id}/replay` | JWT / API Key | Reset a delivery to `pending` (`attempt_count = 0`) for immediate retry |
| `POST /internal/tick` | `X-Cron-Secret` | Run one scheduler + webhook delivery batch (for cloud cron triggers) |
| `POST /demo/webhook-sink/{watch_id}` | HMAC Signature | Built-in demo receiver verifying `X-Watchtower-Signature` |
| `GET /demo/webhook-sink/{watch_id}` | Public | Inspect the last 20 verified receipts for a watch |

---

## Verifying Webhook Signatures

Every outbound webhook request includes:
- `X-Watchtower-Signature: t=<unix_timestamp>,v1=<hex_digest>`
- `X-Watchtower-Event-Id: <uuid>`

Compute `HMAC-SHA256(webhook_secret, f"{timestamp}.".encode() + raw_request_body)` and compare in constant time while enforcing timestamp freshness (e.g., ±300 seconds):

```python
import hashlib
import hmac
import time


def verify_signature(secret: str, header: str, raw_body: bytes, tolerance: int = 300) -> bool:
    parts = dict(item.strip().split("=", 1) for item in header.split(",") if "=" in item)
    ts = int(parts["t"])
    if abs(int(time.time()) - ts) > tolerance:
        return False
    expected = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.".encode("utf-8") + raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(parts["v1"], expected)
```

---

## Testing & Verification

Run linting, static type checking, and the full async test suite:

```bash
uv run ruff check .
uv run basedpyright
uv run pytest -v
```

---

## Production Deployment

### Docker

Build and run the multi-stage container (runs `alembic upgrade head` automatically before starting Uvicorn as non-root `appuser`):

```bash
docker build -t watchtower .
docker run --rm -p 8000:8000 --env-file .env watchtower
```

### GitHub Actions CI & Cloud Cron

- **CI (`.github/workflows/ci.yml`)**: Runs `ruff`, `basedpyright`, and `pytest` against a `postgres:16` service container on every push and PR to `main`.
- **Scheduled Tick (`.github/workflows/watchtower-tick.yml`)**: Calls `POST /internal/tick` every 10 minutes (and on manual `workflow_dispatch`). Configure the following repository secrets in GitHub:
  - `WATCHTOWER_URL` — Base URL of your deployed Watchtower instance (e.g., `https://watchtower.example.com`)
  - `CRON_SECRET` — Matching `CRON_SECRET` configured on the server
