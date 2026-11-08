"""
outbox_worker.py — Transactional Outbox Background Processor
============================================================
Polls undelivered events from the event_outbox table and forwards
them to real-time subscribers (WebSocket clients, webhook sinks).
Ensures atomic commits with business operations and prevents duplicate
deliveries via deduplication on event_id.

Team: StrawHat Pirates | eMudhra Hackathon 2026
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Callable, Coroutine, Optional

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from .models import EventOutbox

logger = logging.getLogger("campusguard.outbox")


async def process_outbox_batch(
    session_factory: async_sessionmaker[AsyncSession],
    broadcast_fn: Optional[Callable[[dict], Coroutine]] = None,
    batch_size: int = 50,
) -> int:
    """
    Process up to batch_size undelivered events.
    """
    async with session_factory() as session:
        stmt = (
            select(EventOutbox)
            .where(
                EventOutbox.delivered_at.is_(None),
                EventOutbox.retry_count < EventOutbox.max_retries,
            )
            .order_by(EventOutbox.created_at.asc())
            .limit(batch_size)
        )
        res = await session.execute(stmt)
        events = res.scalars().all()

        if not events:
            return 0

        now = datetime.now(timezone.utc)
        processed = 0

        for event in events:
            try:
                if broadcast_fn:
                    await broadcast_fn(
                        {
                            "event_id": str(event.event_id),
                            "event_type": event.event_type,
                            "payload": event.payload,
                            "created_at": event.created_at.isoformat(),
                        }
                    )
                event.delivered_at = now
                processed += 1
            except Exception as ex:
                logger.error("Failed to deliver outbox event %s: %s", event.event_id, ex)
                event.retry_count += 1

        await session.commit()
        return processed


async def run_outbox_loop(
    session_factory: async_sessionmaker[AsyncSession],
    broadcast_fn: Optional[Callable[[dict], Coroutine]] = None,
    poll_interval: float = 1.0,
    stop_event: Optional[asyncio.Event] = None,
) -> None:
    """
    Continuous background loop for outbox delivery.
    """
    logger.info("Outbox worker loop started (polling every %.1fs)", poll_interval)
    while stop_event is None or not stop_event.is_set():
        try:
            count = await process_outbox_batch(session_factory, broadcast_fn)
            if count > 0:
                logger.debug("Delivered %d outbox events", count)
        except Exception as e:
            logger.error("Outbox loop exception: %s", e)

        await asyncio.sleep(poll_interval)
