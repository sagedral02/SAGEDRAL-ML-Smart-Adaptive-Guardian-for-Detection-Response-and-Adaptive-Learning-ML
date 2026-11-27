"""
Persistent asyncio loop running in a background thread.

The packet-processing worker is synchronous. It hands database writes and
WebSocket broadcasts to this bridge instead of creating (and closing) a new
event loop for every alert, so detection never waits on SQLite commits.
"""

import asyncio
import concurrent.futures
import logging
import threading
from typing import Any, Awaitable, Callable, Optional

logger = logging.getLogger("sagedral_ml.core.async_bridge")


class AsyncBridge:
    def __init__(self, name: str = "sagedral-async-bridge", max_pending: int = 5000) -> None:
        self._name = name
        self._loop = None  # type: Optional[asyncio.AbstractEventLoop]
        self._thread = None  # type: Optional[threading.Thread]
        self._ready = threading.Event()
        self._pending = threading.BoundedSemaphore(max(1, int(max_pending)))
        self.dropped = 0
        self.session_factory = None
        self._engine = None

    @property
    def running(self) -> bool:
        return self._loop is not None and self._loop.is_running()

    def start(self, with_database: bool = True) -> "AsyncBridge":
        if self.running:
            return self
        self._ready.clear()
        self._thread = threading.Thread(target=self._run, name=self._name, daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=10):
            raise RuntimeError("async bridge loop did not start")
        if with_database:
            self.call(self._init_database(), timeout=60)
        return self

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        loop.call_soon(self._ready.set)
        try:
            loop.run_forever()
        finally:
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                pass
            loop.close()

    async def _init_database(self) -> None:
        from sagedral_ml.database import connection

        self._engine, self.session_factory = connection.create_session_factory()
        await connection.create_schema(self._engine)

    def submit(
        self,
        coro_factory: Callable[[], Awaitable[Any]],
        description: str = "task",
    ) -> Optional[concurrent.futures.Future]:
        """Schedule work without waiting. Drops work when the backlog is full."""
        if not self.running:
            return None
        if not self._pending.acquire(blocking=False):
            self.dropped += 1
            if self.dropped % 100 == 1:
                logger.warning("Async bridge backlog full; dropped %d task(s).", self.dropped)
            return None
        try:
            future = asyncio.run_coroutine_threadsafe(coro_factory(), self._loop)
        except Exception:
            self._pending.release()
            raise

        def _done(fut: concurrent.futures.Future) -> None:
            self._pending.release()
            if fut.cancelled():
                return
            exc = fut.exception()
            if exc is not None:
                logger.error("Async bridge %s failed: %s", description, exc)

        future.add_done_callback(_done)
        return future

    def call(self, coro: Awaitable[Any], timeout: Optional[float] = 30) -> Any:
        """Run a coroutine on the bridge loop and wait for its result."""
        if not self.running:
            raise RuntimeError("async bridge is not running")
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout)

    def stop(self, timeout: float = 10) -> None:
        if self._loop is None:
            return
        if self._engine is not None and self.running:
            try:
                self.call(self._engine.dispose(), timeout=timeout)
            except Exception as exc:
                logger.debug("Bridge engine dispose failed: %s", exc)
        self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread is not None:
            self._thread.join(timeout)
        self._loop = None
        self._thread = None
