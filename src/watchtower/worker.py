from __future__ import annotations

import asyncio
import signal
import sys

import structlog

from watchtower.config import settings
from watchtower.db import async_session_factory, engine
from watchtower.logging import configure_logging
from watchtower.services.scheduler import run_due_checks
from watchtower.services.webhooks import process_pending_deliveries

logger = structlog.get_logger(__name__)


async def run_worker_loop(stop_event: asyncio.Event | None = None) -> None:
    shutdown = stop_event if stop_event is not None else asyncio.Event()
    loop = asyncio.get_running_loop()

    def _request_shutdown(*_args: object) -> None:
        logger.info("worker.shutdown_requested")
        shutdown.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_shutdown)
        except (NotImplementedError, RuntimeError):
            signal.signal(sig, _request_shutdown)

    poll_interval = settings.worker_poll_interval_seconds
    logger.info("worker.started", poll_interval_seconds=poll_interval)

    try:
        while not shutdown.is_set():
            try:
                checks_summary = await run_due_checks(async_session_factory)
                deliveries_summary = await process_pending_deliveries(async_session_factory)
                logger.info(
                    "worker.tick",
                    checks=checks_summary,
                    deliveries=deliveries_summary,
                )
            except Exception:
                logger.exception("worker.tick_failed")

            try:
                await asyncio.wait_for(shutdown.wait(), timeout=poll_interval)
            except TimeoutError:
                continue
    finally:
        await engine.dispose()
        logger.info("worker.stopped")


def main() -> None:
    configure_logging()
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    try:
        asyncio.run(run_worker_loop())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
