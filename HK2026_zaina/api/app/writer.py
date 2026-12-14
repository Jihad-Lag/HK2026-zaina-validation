"""Writer unique : groupe les lots et les rend durables en une transaction.

Un seul processus API écrit ``events`` et ``custody``. Le verrou consultatif
PostgreSQL et la contrainte ``UNIQUE(previous_hash)`` garantissent qu'aucune
branche ne peut apparaître, même si plusieurs tâches soumettent en parallèle.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

from psycopg import errors as pg_errors

from . import metrics
from .archive import PreparedBatch
from .locks import CUSTODY_LOCK
from .settings import Settings
from .validation import IngestReject

MAX_GROUP = 8
QUEUE_MAX = 128


class WriterUnavailable(Exception):
    """Échec d'infrastructure : le lot n'a pas été accepté."""


@dataclass(frozen=True)
class WriteJob:
    prepared: PreparedBatch
    t_received: float


@dataclass(frozen=True)
class Accepted:
    batch_id: str
    seq: int
    event_count: int
    merkle_root: str
    current_hash: str


@dataclass
class _Queued:
    job: WriteJob
    future: asyncio.Future


class Writer:
    def __init__(self, pool, keyring, settings: Settings) -> None:
        self._pool = pool
        self._keyring = keyring
        self._settings = settings
        self._queue: asyncio.Queue[_Queued] = asyncio.Queue(maxsize=QUEUE_MAX)
        self._stopping = False

    async def submit(self, job: WriteJob) -> Accepted:
        if self._stopping:
            raise WriterUnavailable("writer arrêté")
        future = asyncio.get_running_loop().create_future()
        await self._queue.put(_Queued(job, future))
        return await future

    async def drain(self, timeout: float = 5.0) -> None:
        try:
            await asyncio.wait_for(self._queue.join(), timeout=timeout)
        except asyncio.TimeoutError:
            pass

    def stop(self) -> None:
        self._stopping = True

    async def run(self) -> None:
        while True:
            try:
                item = await self._queue.get()
            except asyncio.CancelledError:
                raise
            group = [item]
            while len(group) < MAX_GROUP:
                try:
                    group.append(self._queue.get_nowait())
                except asyncio.QueueEmpty:
                    break
            try:
                await self._dispatch(group)
            finally:
                for queued in group:
                    self._queue.task_done()

    async def _dispatch(self, group: list[_Queued]) -> None:
        try:
            results = await self._commit_group([queued.job for queued in group])
        except pg_errors.UniqueViolation:
            # Un rejeu a glissé dans le groupe. On rejoue chaque lot seul pour
            # ne pas perdre les lots valides qui l'accompagnaient.
            await self._dispatch_individually(group)
            return
        except Exception:  # noqa: BLE001 - on retente une fois en isolant
            await self._dispatch_individually(group)
            return

        for queued, accepted in zip(group, results):
            if not queued.future.done():
                queued.future.set_result(accepted)

    async def _dispatch_individually(self, group: list[_Queued]) -> None:
        for queued in group:
            accepted: Accepted | None = None
            error: Exception | None = None
            for attempt in range(2):
                try:
                    accepted = (await self._commit_group([queued.job]))[0]
                    error = None
                    break
                except pg_errors.UniqueViolation as exc:
                    constraint = getattr(getattr(exc, "diag", None), "constraint_name", "") or ""
                    if "batch_id" in constraint:
                        error = IngestReject(
                            409,
                            "replay",
                            batch_id=queued.job.prepared.batch_id,
                            source_module=queued.job.prepared.source_module,
                            n_events=queued.job.prepared.event_count,
                            detail="lot déjà accepté",
                        )
                        break
                    error = exc
                    await asyncio.sleep(0.005)
                except Exception as exc:  # noqa: BLE001
                    error = exc
                    await asyncio.sleep(0.01)

            if not queued.future.done():
                if accepted is not None:
                    queued.future.set_result(accepted)
                elif isinstance(error, IngestReject):
                    queued.future.set_exception(error)
                else:
                    queued.future.set_exception(WriterUnavailable(type(error).__name__ if error else "inconnu"))

    async def _commit_group(self, jobs: list[WriteJob]) -> list[Accepted]:
        async with self._pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await cur.execute("SELECT pg_advisory_xact_lock(%s)", (CUSTODY_LOCK,))
                    await cur.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
                    row = await cur.fetchone()
                    previous = row[0] if row else "0" * 64
                    # La base est l'autorité, pas le cache mémoire : un
                    # effacement commité avant l'obtention du verrou a marqué
                    # le sujet, et ses événements ne doivent pas déposer de
                    # texte chaud même si le lot a été préparé plus tôt.
                    subjects = {
                        event["subject_pseudo"]
                        for job in jobs
                        for event in job.prepared.events
                    }
                    destroyed: set[str] = set()
                    if subjects:
                        await cur.execute(
                            "SELECT subject_pseudo FROM subject_keys"
                            " WHERE destroyed_at IS NOT NULL"
                            " AND subject_pseudo = ANY(%s)",
                            (list(subjects),),
                        )
                        destroyed = {item[0] for item in await cur.fetchall()}

                    copy_sql = (
                        "COPY events (log_id, batch_id, event_ts, source_type, source_node,"
                        " src_ip_pseudo, dst_ip_pseudo, subject_pseudo, actor_pseudo, action,"
                        " status, event_type, content_masked, leaf_index, leaf_hash) FROM STDIN"
                    )
                    async with cur.copy(copy_sql) as copy:
                        for job in jobs:
                            prepared = job.prepared
                            for event in prepared.events:
                                await copy.write_row(
                                    (
                                        event["log_id"],
                                        prepared.batch_id,
                                        event["event_ts"],
                                        event["source_type"],
                                        event["source_node"],
                                        event["src_ip_pseudo"],
                                        event["dst_ip_pseudo"],
                                        event["subject_pseudo"],
                                        event["actor_pseudo"],
                                        event["action"],
                                        event["status"],
                                        event["event_type"],
                                        "[EFFACÉ]"
                                        if event["subject_pseudo"] in destroyed
                                        else event["content_masked"],
                                        event["leaf_index"],
                                        event["leaf_hash"],
                                    )
                                )

                    pending_keys: dict[str, bytes] = {}
                    for job in jobs:
                        for pseudo, wrapped in job.prepared.new_wrapped_keys.items():
                            if pseudo in destroyed or pseudo in self._keyring.destroyed:
                                continue
                            pending_keys[pseudo] = wrapped
                    for pseudo, wrapped in pending_keys.items():
                        await cur.execute(
                            "INSERT INTO subject_keys (subject_pseudo, wrapped_key)"
                            " VALUES (%s, %s) ON CONFLICT (subject_pseudo) DO NOTHING",
                            (pseudo, wrapped),
                        )

                    accepted: list[Accepted] = []
                    for job in jobs:
                        prepared = job.prepared
                        current = _custody_hash(previous, prepared)
                        await cur.execute(
                            "INSERT INTO custody (batch_id, source_module, key_fingerprint,"
                            " created_at, event_count, payload_hash, merkle_root, previous_hash,"
                            " current_hash, signature_valid, pow_nonce, pow_difficulty,"
                            " integrity_status) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                            " RETURNING seq",
                            (
                                prepared.batch_id,
                                prepared.source_module,
                                self._settings.generator_key_fingerprint,
                                prepared.created_at,
                                prepared.event_count,
                                prepared.payload_hash,
                                prepared.merkle_root,
                                previous,
                                current,
                                True,
                                prepared.pow_nonce,
                                prepared.pow_difficulty,
                                "pending",
                            ),
                        )
                        seq = (await cur.fetchone())[0]
                        await cur.executemany(
                            "INSERT INTO archive_objects (batch_id, node, object_key,"
                            " manifest_key, size_bytes, sha256, manifest_size, manifest_sha256)"
                            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                            [
                                (
                                    prepared.batch_id,
                                    node,
                                    prepared.object_key,
                                    prepared.manifest_key,
                                    len(prepared.object_bytes),
                                    prepared.object_sha256,
                                    len(prepared.manifest_bytes),
                                    prepared.manifest_sha256,
                                )
                                for node in ("n1", "n2", "n3")
                            ],
                        )
                        accepted.append(
                            Accepted(
                                batch_id=prepared.batch_id,
                                seq=seq,
                                event_count=prepared.event_count,
                                merkle_root=prepared.merkle_root,
                                current_hash=current,
                            )
                        )
                        previous = current

        for pseudo in destroyed:
            self._keyring.mark_destroyed(pseudo)
        self._keyring.mark_persisted(list(pending_keys))
        now = time.perf_counter()
        for job in jobs:
            metrics.metrics.batches.labels(result="accepted").inc()
            metrics.metrics.logs_accepted.inc(job.prepared.event_count)
            metrics.metrics.ingestion_seconds.observe(max(0.0, now - job.t_received))
            for kind, total in job.prepared.redactions.items():
                metrics.metrics.secret_redactions.labels(kind=kind).inc(total)
        if accepted:
            metrics.metrics.custody_chain_length.set(accepted[-1].seq)
        return accepted


def _custody_hash(previous: str, prepared: PreparedBatch) -> str:
    from . import hklib

    return hklib.custody_hash(
        previous,
        prepared.batch_id,
        prepared.payload_hash,
        prepared.merkle_root,
        prepared.created_at,
        prepared.source_module,
        prepared.pow_nonce,
        prepared.pow_difficulty,
    )
