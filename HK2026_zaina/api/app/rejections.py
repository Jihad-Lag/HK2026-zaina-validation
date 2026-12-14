"""Preuves minimales des lots refusés, écrites en petits lots.

Le client attend le commit de sa ligne avant de recevoir son code 4xx : les
compteurs Prometheus et la table ``rejections`` restent ainsi exactement égaux
(c'est ce que vérifie le tableau de bord D).
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass

from . import hklib, metrics


@dataclass
class _Item:
    future: asyncio.Future
    batch_id: str | None
    sender_pseudo: str
    cause: str
    http_code: int
    n_events: int


class RejectionWriter:
    def __init__(self, pool, settings) -> None:
        self._pool = pool
        self._settings = settings
        self._queue: asyncio.Queue[_Item] = asyncio.Queue(maxsize=4096)
        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()

    def start(self) -> asyncio.Task:
        self._task = asyncio.create_task(self._run(), name="rejections")
        return self._task

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    async def drain(self, timeout: float = 2.0) -> None:
        try:
            await asyncio.wait_for(self._queue.join(), timeout=timeout)
        except asyncio.TimeoutError:
            pass

    def sender_pseudo(self, source_module: str | None, client_ip: str | None) -> str:
        value = f"{source_module or ''}|{client_ip or ''}"
        return hklib.pseudonym(self._settings.hmac_key, value, length=16)

    async def record(
        self,
        *,
        batch_id: str | None,
        source_module: str | None,
        cause: str,
        http_code: int,
        client_ip: str | None,
        n_events: int,
    ) -> bool:
        future = asyncio.get_running_loop().create_future()
        item = _Item(
            future=future,
            batch_id=(batch_id or None),
            sender_pseudo=self.sender_pseudo(source_module, client_ip),
            cause=cause,
            http_code=int(http_code),
            n_events=max(0, int(n_events)),
        )
        await self._queue.put(item)
        return await future

    async def _run(self) -> None:
        while not self._stop.is_set():
            try:
                first = await self._queue.get()
            except asyncio.CancelledError:
                raise
            batch = [first]
            # Regrouper tout ce qui est déjà en file, sans délai artificiel :
            # un refus est rendu au client seulement après le commit de sa
            # ligne, donc la latence des épreuves D et B reste faible.
            while len(batch) < 200:
                try:
                    batch.append(self._queue.get_nowait())
                except asyncio.QueueEmpty:
                    break
            try:
                await self._flush(batch)
            finally:
                for _ in batch:
                    self._queue.task_done()

    async def _flush(self, batch: list[_Item]) -> None:
        try:
            async with self._pool.connection() as conn:
                async with conn.transaction():
                    for item in batch:
                        # Seul un UUID canonique est conservé : un lot
                        # malformé ne doit pas pouvoir injecter une adresse,
                        # un identifiant ou un secret dans la preuve de refus.
                        batch_id = None
                        if item.batch_id:
                            try:
                                batch_id = str(uuid.UUID(item.batch_id))
                            except (ValueError, AttributeError, TypeError):
                                batch_id = None
                        await conn.execute(
                            "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code, n_events)"
                            " VALUES (%s, %s, %s, %s, %s)",
                            (
                                batch_id,
                                item.sender_pseudo,
                                item.cause,
                                item.http_code,
                                item.n_events,
                            ),
                        )
        except Exception:  # noqa: BLE001
            for item in batch:
                if not item.future.done():
                    item.future.set_result(False)
            await asyncio.sleep(0.1)
            return

        for item in batch:
            if not item.future.done():
                item.future.set_result(True)
            metrics.metrics.batches.labels(result="rejected").inc()
            metrics.metrics.rejections.labels(cause=item.cause).inc()
