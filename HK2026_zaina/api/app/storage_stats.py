"""Inventaire léger des trois MinIO pour GET /storage/status."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

from .archive import BUCKET, NODES


def _inventory(client) -> tuple[int, int]:
    count = 0
    size = 0
    for item in client.list_objects(BUCKET, recursive=True):
        count += 1
        size += int(getattr(item, "size", 0) or 0)
    return count, size


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class StorageStats:
    def __init__(self, clients: dict) -> None:
        self._clients = clients
        self.object_count: dict[str, int] = {node: 0 for node in NODES}
        self.size_bytes: dict[str, int] = {node: 0 for node in NODES}
        self.last_sync_at: dict[str, str | None] = {node: None for node in NODES}
        self._last_refresh = 0.0
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()

    def start(self, interval: float = 15.0) -> list[asyncio.Task]:
        self._tasks.append(asyncio.create_task(self._run(interval), name="storage-stats"))
        return list(self._tasks)

    async def stop(self) -> None:
        self._stop.set()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def refresh_all(self) -> None:
        await asyncio.gather(*(self._refresh(node) for node in NODES))
        self._last_refresh = time.monotonic()

    async def refresh_if_stale(self, max_age: float = 2.0) -> None:
        """Rafraîchit l'inventaire si la dernière lecture date de plus de max_age.

        GET /storage/status doit refléter les objets tout juste répliqués ; le
        cache de 15 s du collecteur de fond ne suffit pas pour la vitrine jury.
        """
        if time.monotonic() - self._last_refresh > max_age:
            await self.refresh_all()

    async def _refresh(self, node: str) -> None:
        try:
            count, size = await asyncio.to_thread(_inventory, self._clients[node])
        except Exception:  # noqa: BLE001
            return
        self.object_count[node] = count
        self.size_bytes[node] = size
        self.last_sync_at[node] = _iso_now()

    async def _run(self, interval: float) -> None:
        while not self._stop.is_set():
            await self.refresh_all()
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass
