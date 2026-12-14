"""Réplication asynchrone des archives vers N1/N2/N3.

Les écritures sont découplées de la réponse 202 : le lot est durable dans Hot
et dans l'outbox ``archive_objects``, puis trois boucles indépendantes copient
objet + manifeste. Un arrêt de N2 ne bloque donc jamais l'ingestion.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import time
from dataclasses import dataclass

from minio.error import S3Error
from psycopg.types.json import Jsonb

from . import metrics
from .archive import BUCKET, NODES, cleanup_spool, read_spool

NODE_ORDER = ("n1", "n2", "n3")
CONCURRENCY_PER_NODE = 8
CLAIM_ROWS = 16


class WormConflict(Exception):
    """Un objet WORM existant ne correspond pas à l'attendu : on ne le touche pas."""


@dataclass(frozen=True)
class ReplicaTask:
    batch_id: str
    object_key: str
    manifest_key: str
    object_sha256: str
    manifest_sha256: str
    object_size: int
    manifest_size: int


def _stat(client, key: str):
    try:
        return client.stat_object(BUCKET, key)
    except S3Error as exc:
        if exc.code in ("NoSuchKey", "NoSuchObject", "NoSuchVersion", "NoSuchBucket"):
            return None
        raise


def _read(client, key: str) -> bytes | None:
    try:
        response = client.get_object(BUCKET, key)
    except S3Error as exc:
        if exc.code in ("NoSuchKey", "NoSuchObject", "NoSuchVersion", "NoSuchBucket"):
            return None
        raise
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


def _meta_sha256(stat) -> str | None:
    metadata = getattr(stat, "metadata", None) or {}
    for name in ("x-amz-meta-sha256", "sha256", "X-Amz-Meta-Sha256"):
        try:
            value = metadata.get(name)
        except AttributeError:
            value = None
        if value:
            return str(value)
    return None


def _ensure_file(
    client,
    *,
    key: str,
    expected_sha256: str,
    expected_size: int,
    data: bytes,
    worm: bool,
) -> str | None:
    stat = _stat(client, key)
    if stat is not None and int(stat.size) == int(expected_size):
        meta_hash = _meta_sha256(stat)
        if meta_hash == expected_sha256:
            return getattr(stat, "version_id", None)
        existing = _read(client, key)
        if existing is not None and hashlib.sha256(existing).hexdigest() == expected_sha256:
            return getattr(stat, "version_id", None)
        if worm:
            raise WormConflict(key)
        # N1 est versionné : une nouvelle version corrige un état incohérent.
    elif stat is not None and worm:
        raise WormConflict(key)

    result = client.put_object(
        BUCKET,
        key,
        io.BytesIO(data),
        length=len(data),
        content_type="application/json",
        metadata={"sha256": expected_sha256},
    )
    return getattr(result, "version_id", None)


class Replicator:
    def __init__(self, pool, clients: dict, settings) -> None:
        self._pool = pool
        self._clients = clients
        self._retention_days = settings.worm_retention_days
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()
        self.lag: dict[str, float] = {node: 0.0 for node in NODES}
        self.pending: dict[str, int] = {node: 0 for node in NODES}

    def start(self) -> list[asyncio.Task]:
        for node in NODES:
            self._tasks.append(asyncio.create_task(self._worker(node), name=f"replicate-{node}"))
        self._tasks.append(asyncio.create_task(self._monitor(), name="replication-monitor"))
        self._tasks.append(asyncio.create_task(self._janitor(), name="spool-janitor"))
        return list(self._tasks)

    async def stop(self) -> None:
        self._stop.set()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _claim(self, node: str) -> list[ReplicaTask]:
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT batch_id, object_key, manifest_key, sha256, manifest_sha256,"
                " size_bytes, manifest_size FROM archive_objects"
                " WHERE node = %s AND status = 'pending'"
                " ORDER BY created_at ASC LIMIT %s",
                (node, CLAIM_ROWS),
            )
            rows = await cur.fetchall()
        return [
            ReplicaTask(
                batch_id=str(row[0]),
                object_key=row[1],
                manifest_key=row[2],
                object_sha256=row[3],
                manifest_sha256=row[4],
                object_size=int(row[5]),
                manifest_size=int(row[6]),
            )
            for row in rows
        ]

    async def _load_pair(self, task: ReplicaTask, target: str) -> tuple[bytes, bytes]:
        object_bytes, manifest_bytes = await asyncio.to_thread(read_spool, task.batch_id)
        if object_bytes is not None and hashlib.sha256(object_bytes).hexdigest() != task.object_sha256:
            object_bytes = None
        if manifest_bytes is not None and hashlib.sha256(manifest_bytes).hexdigest() != task.manifest_sha256:
            manifest_bytes = None

        for node in NODE_ORDER:
            if node == target:
                continue
            if object_bytes is None:
                data = await asyncio.to_thread(_read, self._clients[node], task.object_key)
                if data is not None and hashlib.sha256(data).hexdigest() == task.object_sha256:
                    object_bytes = data
            if manifest_bytes is None:
                data = await asyncio.to_thread(_read, self._clients[node], task.manifest_key)
                if data is not None and hashlib.sha256(data).hexdigest() == task.manifest_sha256:
                    manifest_bytes = data
            if object_bytes is not None and manifest_bytes is not None:
                break

        if object_bytes is None or manifest_bytes is None:
            raise FileNotFoundError(f"source archive incomplète: {task.batch_id}")
        return object_bytes, manifest_bytes

    async def _replicate(self, node: str, task: ReplicaTask) -> bool:
        ok = True
        try:
            object_bytes, manifest_bytes = await self._load_pair(task, node)
        except Exception:  # noqa: BLE001
            await self._mark_attempt(task.batch_id, node, "source_indisponible")
            # Aucune écriture n'a été tentée : une seule tentative de
            # réplication échouée, pas une par fichier.
            metrics.metrics.replication_writes.labels(node=node, result="failed").inc()
            return False

        client = self._clients[node]
        version_id: str | None = None
        try:
            version_id = await asyncio.to_thread(
                _ensure_file,
                client,
                key=task.object_key,
                expected_sha256=task.object_sha256,
                expected_size=task.object_size,
                data=object_bytes,
                worm=node in ("n2", "n3"),
            )
            metrics.metrics.replication_writes.labels(node=node, result="ok").inc()
        except Exception:  # noqa: BLE001
            ok = False
            metrics.metrics.replication_writes.labels(node=node, result="failed").inc()

        if ok:
            try:
                await asyncio.to_thread(
                    _ensure_file,
                    client,
                    key=task.manifest_key,
                    expected_sha256=task.manifest_sha256,
                    expected_size=task.manifest_size,
                    data=manifest_bytes,
                    worm=node in ("n2", "n3"),
                )
                metrics.metrics.replication_writes.labels(node=node, result="ok").inc()
            except Exception:  # noqa: BLE001
                ok = False
                metrics.metrics.replication_writes.labels(node=node, result="failed").inc()

        if not ok:
            await self._mark_attempt(task.batch_id, node, "copie_echouee")
            return False

        async with self._pool.connection() as conn:
            async with conn.transaction():
                await conn.execute(
                    "UPDATE archive_objects SET status='uploaded', version_id=%s,"
                    " uploaded_at=now(), last_error=NULL WHERE batch_id=%s AND node=%s",
                    (version_id, task.batch_id, node),
                )
                storage_value = {
                    "key": task.object_key,
                    "version_id": version_id,
                    "sha256": task.object_sha256,
                    "size": task.object_size,
                }
                await conn.execute(
                    "UPDATE custody SET storage = jsonb_set(coalesce(storage, '{}'::jsonb),"
                    " ARRAY[%s], %s::jsonb, true) WHERE batch_id=%s",
                    (node, Jsonb(storage_value), task.batch_id),
                )
        return True

    async def _mark_attempt(self, batch_id: str, node: str, error: str) -> None:
        try:
            async with self._pool.connection() as conn:
                await conn.execute(
                    "UPDATE archive_objects SET attempts=attempts+1, last_error=%s"
                    " WHERE batch_id=%s AND node=%s AND status='pending'",
                    (error[:200], batch_id, node),
                )
        except Exception:  # noqa: BLE001
            pass

    async def _worker(self, node: str) -> None:
        semaphore = asyncio.Semaphore(CONCURRENCY_PER_NODE)
        delay = 0.15
        while not self._stop.is_set():
            try:
                tasks = await self._claim(node)
            except Exception:  # noqa: BLE001
                await asyncio.sleep(0.5)
                continue
            if not tasks:
                await asyncio.sleep(0.15)
                continue

            async def run(task: ReplicaTask) -> bool:
                async with semaphore:
                    return await self._replicate(node, task)

            results = await asyncio.gather(*(run(task) for task in tasks), return_exceptions=True)
            successes = sum(1 for item in results if item is True)
            if successes == 0:
                delay = min(5.0, max(0.5, delay * 2))
                await asyncio.sleep(delay)
            else:
                delay = 0.15
                await asyncio.sleep(0.02)

    async def _monitor(self) -> None:
        while not self._stop.is_set():
            try:
                async with self._pool.connection() as conn:
                    cur = await conn.execute(
                        "SELECT node, count(*),"
                        " coalesce(EXTRACT(EPOCH FROM now() - min(created_at)), 0)"
                        " FROM archive_objects WHERE status='pending' GROUP BY node"
                    )
                    rows = await cur.fetchall()
                found = {node: (int(total), float(age)) for node, total, age in rows}
                for node in NODES:
                    total, age = found.get(node, (0, 0.0))
                    self.pending[node] = total
                    self.lag[node] = age
                    metrics.metrics.replication_pending.labels(node=node).set(total)
                    metrics.metrics.replication_lag.labels(node=node).set(age)
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(2.0)

    async def _janitor(self) -> None:
        while not self._stop.is_set():
            try:
                async with self._pool.connection() as conn:
                    cur = await conn.execute(
                        "SELECT batch_id FROM archive_objects GROUP BY batch_id"
                        " HAVING count(*) = 3 AND bool_and(status = 'uploaded')"
                        " ORDER BY max(uploaded_at) DESC NULLS LAST LIMIT 200"
                    )
                    batch_ids = [str(row[0]) for row in await cur.fetchall()]
                for batch_id in batch_ids:
                    await asyncio.to_thread(cleanup_spool, batch_id)
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(5.0)
