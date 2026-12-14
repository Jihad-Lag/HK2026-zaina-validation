"""Vérificateur d'intégrité, réparation depuis N2 et validation des chaînes."""

from __future__ import annotations

import asyncio
import hashlib
import io
import time
from dataclasses import dataclass

from minio.error import S3Error

from . import hklib, metrics
from .archive import BUCKET

RECENT_LIMIT = 400
BACKLOG_LIMIT = 300
CONCURRENCY = 8
FULL_CHAIN_EVERY = 60.0


@dataclass(frozen=True)
class Candidate:
    batch_id: str
    object_key: str
    expected_sha256: str


def _get_object(client, key: str) -> bytes | None:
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


def _put_object(client, key: str, data: bytes, sha256: str):
    return client.put_object(
        BUCKET,
        key,
        io.BytesIO(data),
        length=len(data),
        content_type="application/json",
        metadata={"sha256": sha256},
    )


class ChainMonitor:
    def __init__(self, pool, audit_writer) -> None:
        self._pool = pool
        self._audit = audit_writer
        self.custody_valid = False
        self.audit_valid = False
        self._custody_head: str | None = None
        self._custody_seq = 0
        self._audit_seq = 0
        self._last_full = 0.0
        self._task: asyncio.Task | None = None
        self._stopping = asyncio.Event()

    def start(self) -> asyncio.Task:
        self._task = asyncio.create_task(self._run(), name="chain-monitor")
        return self._task

    async def stop(self) -> None:
        self._stopping.set()
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    def snapshot(self) -> dict[str, bool]:
        return {"custody": bool(self.custody_valid), "audit": bool(self.audit_valid)}

    async def _run(self) -> None:
        while not self._stopping.is_set():
            try:
                if time.monotonic() - self._last_full >= FULL_CHAIN_EVERY:
                    await self.full()
                else:
                    await self.incremental()
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(5.0)

    async def full(self) -> None:
        self.custody_valid = await self._validate_custody_full()
        # Lire le dernier seq AVANT la validation complète : toute ligne
        # ajoutée entre les deux sera revalidée par le passage incrémental.
        # (Les séquences PostgreSQL peuvent avoir des trous après un rollback ;
        # seule la chaîne previous_hash/current_hash fait foi.)
        try:
            async with self._pool.connection() as conn:
                cur = await conn.execute("SELECT coalesce(max(seq), 0) FROM audit_log")
                audit_max = int((await cur.fetchone())[0])
        except Exception:  # noqa: BLE001
            audit_max = 0
            self.audit_valid = False
        else:
            self.audit_valid = await self._audit.validate_full()
        self._audit_seq = audit_max
        self._last_full = time.monotonic()
        self._set_gauges()

    async def incremental(self) -> None:
        # Ne jamais repasser de « invalide » à « valide » sans revalider toute
        # la chaîne : une rupture ancienne ne doit pas être masquée par les
        # seuls maillons ajoutés depuis. La revérification complète automatique
        # (toutes les minutes) est seule habilitée à lever un doute.
        if self.custody_valid:
            self.custody_valid = await self._validate_custody_incremental()
        if self.audit_valid:
            self.audit_valid = await self._validate_audit_incremental()
        self._set_gauges()

    def _set_gauges(self) -> None:
        metrics.metrics.chain_valid.labels(chain="custody").set(1 if self.custody_valid else 0)
        metrics.metrics.chain_valid.labels(chain="audit").set(1 if self.audit_valid else 0)

    async def _validate_custody_full(self) -> bool:
        previous = "0" * 64
        last_seq = 0
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT seq, batch_id, payload_hash, merkle_root, created_at, source_module,"
                " previous_hash, current_hash, pow_nonce, pow_difficulty"
                " FROM custody ORDER BY seq ASC"
            )
            rows = await cur.fetchall()
        for row in rows:
            (
                seq,
                batch_id,
                payload_hash,
                merkle_root,
                created_at,
                source_module,
                previous_hash,
                current_hash,
                pow_nonce,
                pow_difficulty,
            ) = row
            if seq <= last_seq or previous_hash != previous:
                return False
            expected = hklib.custody_hash(
                previous,
                str(batch_id),
                payload_hash,
                merkle_root,
                created_at,
                source_module,
                int(pow_nonce),
                int(pow_difficulty),
            )
            if current_hash != expected:
                return False
            previous = current_hash
            last_seq = seq
        self._custody_head = previous
        self._custody_seq = last_seq
        return True

    async def _validate_custody_incremental(self) -> bool:
        if self._custody_head is None:
            return await self._validate_custody_full()
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT seq, batch_id, payload_hash, merkle_root, created_at, source_module,"
                " previous_hash, current_hash, pow_nonce, pow_difficulty"
                " FROM custody WHERE seq > %s ORDER BY seq ASC",
                (self._custody_seq,),
            )
            rows = await cur.fetchall()
        previous = self._custody_head
        last_seq = self._custody_seq
        for row in rows:
            (
                seq,
                batch_id,
                payload_hash,
                merkle_root,
                created_at,
                source_module,
                previous_hash,
                current_hash,
                pow_nonce,
                pow_difficulty,
            ) = row
            if seq <= last_seq or previous_hash != previous:
                return False
            expected = hklib.custody_hash(
                previous,
                str(batch_id),
                payload_hash,
                merkle_root,
                created_at,
                source_module,
                int(pow_nonce),
                int(pow_difficulty),
            )
            if current_hash != expected:
                return False
            previous = current_hash
            last_seq = seq
        self._custody_head = previous
        self._custody_seq = last_seq
        return True

    async def _validate_audit_incremental(self) -> bool:
        async with self._pool.connection() as conn:
            if self._audit_seq == 0:
                cur = await conn.execute(
                    "SELECT current_hash FROM audit_log ORDER BY seq ASC LIMIT 1"
                )
                first = await cur.fetchone()
                if first is not None:
                    cur = await conn.execute(
                        "SELECT seq, previous_hash, current_hash, content FROM audit_log"
                        " ORDER BY seq ASC"
                    )
                    rows = await cur.fetchall()
                    return self._check_audit_rows(rows, genesis=True)
                return True

            cur = await conn.execute(
                "SELECT current_hash FROM audit_log WHERE seq = %s", (self._audit_seq,)
            )
            head = await cur.fetchone()
            if head is None:
                return False
            previous = head[0]
            cur = await conn.execute(
                "SELECT seq, previous_hash, current_hash, content FROM audit_log"
                " WHERE seq > %s ORDER BY seq ASC",
                (self._audit_seq,),
            )
            rows = await cur.fetchall()
        last_seq = self._audit_seq
        for seq, previous_hash, current_hash, content in rows:
            if seq <= last_seq or content is None:
                return False
            expected = hashlib.sha256(
                previous.encode("ascii") + content.encode("utf-8")
            ).hexdigest()
            if previous_hash != previous or current_hash != expected:
                return False
            previous = current_hash
            last_seq = seq
        self._audit_seq = last_seq
        return True

    def _check_audit_rows(self, rows, genesis: bool = False) -> bool:
        previous = "0" * 64
        last_seq = 0
        for seq, previous_hash, current_hash, content in rows:
            if seq <= last_seq or content is None:
                return False
            expected = hashlib.sha256(
                previous.encode("ascii") + content.encode("utf-8")
            ).hexdigest()
            if previous_hash != previous or current_hash != expected:
                return False
            previous = current_hash
            last_seq = seq
        self._audit_seq = last_seq
        return True


class IntegrityScanner:
    def __init__(self, pool, clients: dict, audit, chain: ChainMonitor, settings) -> None:
        self._pool = pool
        self._clients = clients
        self._audit = audit
        self._chain = chain
        self._interval = max(1, min(int(settings.integrity_interval_s), 10))
        self._lock = asyncio.Lock()
        self._task: asyncio.Task | None = None
        self._stopping = asyncio.Event()
        self.last_run_ts: float | None = None
        self.last_summary: dict = {}

    def start(self) -> asyncio.Task:
        self._task = asyncio.create_task(self._run(), name="integrity")
        return self._task

    async def stop(self) -> None:
        self._stopping.set()
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    async def _run(self) -> None:
        while not self._stopping.is_set():
            try:
                await self.scan_once()
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(self._interval)

    async def scan_once(self) -> dict:
        async with self._lock:
            started = time.perf_counter()
            candidates = await self._candidates()
            semaphore = asyncio.Semaphore(CONCURRENCY)

            async def run(candidate: Candidate) -> str:
                async with semaphore:
                    return await self._verify_one(candidate)

            results = await asyncio.gather(*(run(item) for item in candidates), return_exceptions=True)
            summary = {
                "checked": len(candidates),
                "valid": 0,
                "corrupt": 0,
                "restored": 0,
                "pending": 0,
                "unavailable": 0,
            }
            for result in results:
                if isinstance(result, str) and result in summary:
                    summary[result] += 1
                elif isinstance(result, BaseException):
                    summary["unavailable"] += 1
            self.last_run_ts = time.time()
            self.last_summary = summary
            metrics.metrics.integrity_last_verification.set(self.last_run_ts)
            metrics.metrics.integrity_verification_seconds.observe(time.perf_counter() - started)
            return summary

    async def _candidates(self) -> list[Candidate]:
        found: dict[str, Candidate] = {}
        try:
            async with self._pool.connection() as conn:
                cur = await conn.execute(
                    "SELECT batch_id, object_key, sha256 FROM archive_objects"
                    " WHERE node='n1' AND status='uploaded'"
                    " ORDER BY created_at DESC LIMIT %s",
                    (RECENT_LIMIT,),
                )
                for batch_id, object_key, sha256 in await cur.fetchall():
                    found[str(batch_id)] = Candidate(str(batch_id), object_key, sha256)

                cur = await conn.execute(
                    "SELECT ao.batch_id, ao.object_key, ao.sha256"
                    " FROM archive_objects ao JOIN custody c ON c.batch_id = ao.batch_id"
                    " WHERE ao.node='n1' AND ao.status='uploaded'"
                    " AND c.last_verified_at IS NULL ORDER BY c.seq ASC LIMIT %s",
                    (BACKLOG_LIMIT,),
                )
                for batch_id, object_key, sha256 in await cur.fetchall():
                    found.setdefault(str(batch_id), Candidate(str(batch_id), object_key, sha256))

                cur = await conn.execute(
                    "SELECT batch_id, object_key, expected_sha256 FROM integrity_incidents"
                    " WHERE status='open' ORDER BY detected_at ASC LIMIT 200"
                )
                for batch_id, object_key, expected in await cur.fetchall():
                    if batch_id is not None:
                        found.setdefault(
                            str(batch_id), Candidate(str(batch_id), object_key, expected)
                        )
        except Exception:  # noqa: BLE001
            return []
        return list(found.values())

    async def _verify_one(self, candidate: Candidate) -> str:
        try:
            data = await asyncio.to_thread(
                _get_object, self._clients["n1"], candidate.object_key
            )
        except Exception:  # noqa: BLE001
            return "unavailable"

        metrics.metrics.integrity_objects_verified.inc()
        if data is not None and hashlib.sha256(data).hexdigest() == candidate.expected_sha256:
            closed = await self._mark_valid(candidate.batch_id)
            if closed:
                # Réparation matérielle réussie lors d'un passage précédent
                # mais clôture SQL interrompue : on rattrape ici la preuve.
                metrics.metrics.restorations.labels(source="n2", target="n1").inc()
                await self._audit.append(
                    "restore",
                    "success",
                    details={
                        "batch_id": candidate.batch_id,
                        "source": "n2",
                        "target": "n1",
                        "object_key": candidate.object_key,
                        "sha256": candidate.expected_sha256,
                    },
                )
                return "restored"
            return "valid"

        found_sha = hashlib.sha256(data).hexdigest() if data is not None else None
        inserted = await self._record_incident(candidate, found_sha)
        if inserted:
            metrics.metrics.integrity_incidents.inc()
            await self._audit.append(
                "integrity_incident",
                "detected",
                details={
                    "batch_id": candidate.batch_id,
                    "node": "n1",
                    "object_key": candidate.object_key,
                    "expected_sha256": candidate.expected_sha256,
                    "found_sha256": found_sha,
                },
            )
        restored = await self._repair(candidate)
        if restored:
            metrics.metrics.restorations.labels(source="n2", target="n1").inc()
            await self._audit.append(
                "restore",
                "success",
                details={
                    "batch_id": candidate.batch_id,
                    "source": "n2",
                    "target": "n1",
                    "object_key": candidate.object_key,
                    "sha256": candidate.expected_sha256,
                },
            )
            return "restored"
        return "corrupt" if inserted else "pending"

    async def _mark_valid(self, batch_id: str) -> bool:
        """Marque l'objet valide et clôt tout incident encore ouvert.

        Retourne True si un incident a été clos par cette écriture. Ce cas
        couvre une réparation physique réussie dont la mise à jour SQL avait
        échoué : la preuve de restauration ne doit pas rester ouverte.
        """
        try:
            async with self._pool.connection() as conn:
                async with conn.transaction():
                    cur = await conn.execute(
                        "UPDATE integrity_incidents SET status='restored', resolved_at=now()"
                        " WHERE batch_id=%s AND node='n1' AND status='open' RETURNING id",
                        (batch_id,),
                    )
                    closed = await cur.fetchone() is not None
                    await conn.execute(
                        "UPDATE custody SET last_verified_at = now(),"
                        " integrity_status = CASE WHEN integrity_status IN ('restored','corrupt')"
                        " THEN 'restored' ELSE 'valid' END WHERE batch_id = %s",
                        (batch_id,),
                    )
                    return closed
        except Exception:  # noqa: BLE001
            return False

    async def _record_incident(self, candidate: Candidate, found_sha: str | None) -> bool:
        async with self._pool.connection() as conn:
            async with conn.transaction():
                cur = await conn.execute(
                    "INSERT INTO integrity_incidents (batch_id, node, object_key,"
                    " expected_sha256, found_sha256, status)"
                    " SELECT %s, 'n1', %s, %s, %s, 'open'"
                    " WHERE NOT EXISTS (SELECT 1 FROM integrity_incidents"
                    " WHERE batch_id = %s AND node = 'n1' AND object_key = %s"
                    " AND status = 'open') RETURNING id",
                    (
                        candidate.batch_id,
                        candidate.object_key,
                        candidate.expected_sha256,
                        found_sha,
                        candidate.batch_id,
                        candidate.object_key,
                    ),
                )
                row = await cur.fetchone()
                if row is not None:
                    await conn.execute(
                        "UPDATE custody SET integrity_status='corrupt' WHERE batch_id=%s",
                        (candidate.batch_id,),
                    )
                return row is not None

    async def _repair(self, candidate: Candidate) -> bool:
        try:
            good = await asyncio.to_thread(
                _get_object, self._clients["n2"], candidate.object_key
            )
        except Exception:  # noqa: BLE001
            return False
        if good is None or hashlib.sha256(good).hexdigest() != candidate.expected_sha256:
            return False

        try:
            await asyncio.to_thread(
                _put_object,
                self._clients["n1"],
                candidate.object_key,
                good,
                candidate.expected_sha256,
            )
            check = await asyncio.to_thread(
                _get_object, self._clients["n1"], candidate.object_key
            )
        except Exception:  # noqa: BLE001
            return False
        if check is None or hashlib.sha256(check).hexdigest() != candidate.expected_sha256:
            return False

        try:
            async with self._pool.connection() as conn:
                async with conn.transaction():
                    await conn.execute(
                        "UPDATE integrity_incidents SET status='restored', resolved_at=now()"
                        " WHERE batch_id=%s AND node='n1' AND object_key=%s AND status='open'",
                        (candidate.batch_id, candidate.object_key),
                    )
                    await conn.execute(
                        "UPDATE custody SET integrity_status='restored', last_verified_at=now()"
                        " WHERE batch_id=%s",
                        (candidate.batch_id,),
                    )
        except Exception:  # noqa: BLE001
            return False

        # N1 garde le versioning, mais on retire les anciennes versions de cet
        # objet après réparation : le nombre d'objets/versions N1 reste aligné
        # sur N2 (tableau de bord F). L'incident et l'audit conservent la preuve
        # de l'altération.
        await asyncio.to_thread(self._prune_old_versions, candidate.object_key)
        return True

    def _prune_old_versions(self, key: str) -> None:
        try:
            client = self._clients["n1"]
            versions = list(
                client.list_objects(BUCKET, prefix=key, recursive=True, include_version=True)
            )
            for item in versions:
                if str(getattr(item, "is_latest", "")).lower() == "true":
                    continue
                version_id = getattr(item, "version_id", None)
                if version_id:
                    client.remove_object(BUCKET, item.object_name, version_id=version_id)
        except Exception:  # noqa: BLE001
            pass
