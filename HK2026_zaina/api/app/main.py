"""API HK 2026 — Chronique de confiance.

Point d'entrée : routes, cycle de vie et tâches de fond. Les calculs et les
écritures sont dans les modules ``validation``, ``writer``, ``replication``,
``integrity``, ``forensics`` et ``privacy``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import time
import urllib3
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse, Response
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from psycopg_pool import AsyncConnectionPool

from . import archive, hklib, metrics, validation
from .archive import ArchiveReader, cleanup_spool, prepare_batch
from .audit import AuditUnavailable, AuditWriter
from .crypto import SubjectKeyring
from .forensics import ForensicError, ForensicService
from .integrity import ChainMonitor, IntegrityScanner
from .pow_window import PowWindow
from .privacy import PrivacyError, PrivacyService
from .rejections import RejectionWriter
from .replication import Replicator
from .settings import MAX_BODY_BYTES, Settings
from .storage_stats import StorageStats
from .validation import IngestReject
from .writer import Accepted, WriteJob, Writer, WriterUnavailable

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _iso(value) -> str | None:
    if value is None:
        return None
    return value.isoformat().replace("+00:00", "Z")


def _minio_client(settings: Settings, host: str) -> Minio:
    http_client = urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=1.0, read=10.0),
        retries=False,
        maxsize=24,
    )
    return Minio(
        host,
        access_key=settings.minio_user,
        secret_key=settings.minio_password,
        secure=False,
        http_client=http_client,
    )


async def _read_body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > MAX_BODY_BYTES:
                raise IngestReject(422, "structure", detail="corps trop volumineux")
        except ValueError:
            raise IngestReject(422, "structure", detail="content-length invalide") from None
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_BODY_BYTES:
            raise IngestReject(422, "structure", detail="corps trop volumineux")
        chunks.append(chunk)
    return b"".join(chunks)


async def _check_hot(app: FastAPI) -> dict:
    started = time.perf_counter()
    try:
        async def probe():
            async with app.state.db.connection() as conn:
                await conn.execute("SELECT 1")

        await asyncio.wait_for(probe(), timeout=1.0)
        return {
            "status": "healthy",
            "latency_ms": round((time.perf_counter() - started) * 1000, 2),
        }
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def _probe_storage(app: FastAPI, node: str) -> dict:
    started = time.perf_counter()
    try:
        ok = await asyncio.wait_for(
            asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET), timeout=2.0
        )
        status = "healthy" if ok else "degraded"
    except Exception as exc:  # noqa: BLE001
        status = "unhealthy"
        app.state.storage_health[node] = {
            "status": status,
            "detail": type(exc).__name__,
        }
        metrics.metrics.storage_healthy.labels(node=node).set(0)
        return app.state.storage_health[node]
    app.state.storage_health[node] = {
        "status": status,
        "latency_ms": round((time.perf_counter() - started) * 1000, 2),
    }
    metrics.metrics.storage_healthy.labels(node=node).set(1 if status == "healthy" else 0)
    return app.state.storage_health[node]


async def _storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(_probe_storage(app, node) for node in NODES))
        await asyncio.sleep(5)


async def _db_watch_once(app: FastAPI) -> None:
    try:
        async with app.state.db.connection() as conn:
            cur = await conn.execute(
                "SELECT (SELECT count(*) FROM custody),"
                " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                " (SELECT count(*) FROM integrity_incidents WHERE status='open')"
            )
            links, active, erased, open_incidents = await cur.fetchone()
        metrics.metrics.custody_chain_length.set(links)
        metrics.metrics.privacy_subjects.labels(state="active").set(active)
        metrics.metrics.privacy_subjects.labels(state="erased").set(erased)
        metrics.metrics.integrity_incidents_open.set(open_incidents)
    except Exception:  # noqa: BLE001
        pass


async def _db_watch(app: FastAPI) -> None:
    while True:
        await _db_watch_once(app)
        await asyncio.sleep(10)


async def _pow_tick(window: PowWindow) -> None:
    while True:
        window.tick()
        await asyncio.sleep(0.2)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.storage_health = {node: {"status": "unhealthy"} for node in NODES}
    app.state.inflight_batches: set[str] = set()

    pool = AsyncConnectionPool(settings.db_dsn, min_size=2, max_size=12, open=False)
    await pool.open(wait=True, timeout=30)
    app.state.db = pool
    app.state.minio = {node: _minio_client(settings, MINIO_HOSTS[node]) for node in NODES}

    metrics.init_label_sets()
    try:
        await metrics.reconcile_from_db(pool)
    except Exception:  # noqa: BLE001
        # Une base vide ou en cours d'initialisation ne doit pas empêcher le
        # démarrage : les compteurs seront réconciliés au prochain redémarrage.
        pass

    keyring = SubjectKeyring(settings)
    await keyring.load_destroyed(pool)
    audit = AuditWriter(pool)
    reader = ArchiveReader(app.state.minio)
    rejection_writer = RejectionWriter(pool, settings)
    writer = Writer(pool, keyring, settings)
    chain = ChainMonitor(pool, audit)
    scanner = IntegrityScanner(pool, app.state.minio, audit, chain, settings)
    stats = StorageStats(app.state.minio)
    replicator = Replicator(pool, app.state.minio, settings)
    forensics = ForensicService(pool, settings, keyring, reader, audit, chain)
    privacy = PrivacyService(pool, settings, keyring, audit)
    pow_window = PowWindow()

    app.state.keyring = keyring
    app.state.audit = audit
    app.state.reader = reader
    app.state.rejection_writer = rejection_writer
    app.state.writer = writer
    app.state.chain = chain
    app.state.scanner = scanner
    app.state.storage_stats = stats
    app.state.replicator = replicator
    app.state.forensics = forensics
    app.state.privacy = privacy
    app.state.pow_window = pow_window

    await _probe_storage(app, "n1")
    await _probe_storage(app, "n2")
    await _probe_storage(app, "n3")
    await _db_watch_once(app)
    await chain.full()
    await stats.refresh_all()
    try:
        await scanner.scan_once()
    except Exception:  # noqa: BLE001
        pass

    tasks: list[asyncio.Task] = [
        asyncio.create_task(_storage_watch(app), name="storage-watch"),
        asyncio.create_task(_db_watch(app), name="db-watch"),
        asyncio.create_task(_pow_tick(pow_window), name="pow-tick"),
        asyncio.create_task(writer.run(), name="writer"),
    ]
    rejection_writer.start()
    tasks.extend(replicator.start())
    tasks.append(scanner.start())
    tasks.append(chain.start())
    tasks.extend(stats.start())
    app.state.tasks = tasks

    try:
        yield
    finally:
        await rejection_writer.drain(2.0)
        await rejection_writer.stop()
        await writer.drain(5.0)
        writer.stop()
        await replicator.stop()
        await scanner.stop()
        await chain.stop()
        await stats.stop()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await pool.close()


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    started = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.metrics.http_requests.labels(
            route=route, method=request.method, code=str(code)
        ).inc()
        metrics.metrics.http_duration.labels(route=route).observe(
            time.perf_counter() - started
        )


@app.get("/health")
async def health(request: Request):
    hot = await _check_hot(request.app)
    dependencies = {"hot": hot}
    for node in NODES:
        cached = request.app.state.storage_health.get(node, {"status": "unhealthy"})
        dependencies[node] = cached
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(dep.get("status") == "healthy" for dep in dependencies.values()):
        status = "healthy"
    else:
        status = "degraded"
    body = {"status": status, "timestamp": _iso_now(), "dependencies": dependencies}
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    settings = request.app.state.settings
    envelope: dict | None = None
    prepared = None
    reserved: str | None = None
    n_events = 0
    received_counted = False
    try:
        body = await _read_body(request)
        t_received = time.perf_counter()
        envelope = validation.parse_batch(body)
        n_events = len(envelope["logs"])
        # Compteur « reçus » : tout lot structurellement lisible est compté,
        # qu'il soit ensuite accepté ou refusé. La réconciliation au démarrage
        # reconstruit la même valeur à partir des lots acceptés et refusés.
        metrics.metrics.logs_received.inc(n_events)
        received_counted = True

        window: PowWindow = request.app.state.pow_window
        window.add(n_events)
        required_bits = window.required_bits()
        if not hklib.pow_ok(
            envelope["pow_challenge"],
            envelope["payload_hash"],
            envelope["pow_nonce"],
            required_bits,
        ):
            metrics.metrics.pow_validations.labels(result="rejected").inc()
            raise IngestReject(
                429,
                "pow",
                batch_id=envelope["batch_id"],
                source_module=envelope["source_module"],
                n_events=n_events,
                detail="preuve de travail insuffisante",
            )
        metrics.metrics.pow_validations.labels(result="accepted").inc()

        # Les octets canoniques servent au hash annoncé puis à la signature :
        # une seule canonicalisation du tableau logs par lot.
        canonical_logs = hklib.canonical_json(envelope["logs"])
        if hashlib.sha256(canonical_logs).hexdigest() != envelope["payload_hash"]:
            raise IngestReject(
                422,
                "hash",
                batch_id=envelope["batch_id"],
                source_module=envelope["source_module"],
                n_events=n_events,
                detail="payload_hash invalide",
            )

        try:
            fingerprint = hklib.key_fingerprint(envelope["public_key"])
        except Exception:  # noqa: BLE001
            raise IngestReject(
                403,
                "key",
                batch_id=envelope["batch_id"],
                source_module=envelope["source_module"],
                n_events=n_events,
                detail="clé non autorisée",
            ) from None
        if not hmac.compare_digest(
            fingerprint.lower(), settings.generator_key_fingerprint
        ):
            raise IngestReject(
                403,
                "key",
                batch_id=envelope["batch_id"],
                source_module=envelope["source_module"],
                n_events=n_events,
                detail="clé non autorisée",
            )

        try:
            public_key = hklib.load_public_key(envelope["public_key"])
            public_key.verify(
                base64.b64decode(envelope["signature"], validate=True),
                canonical_logs,
                ec.ECDSA(hashes.SHA256()),
            )
            signature_ok = True
        except Exception:  # noqa: BLE001
            signature_ok = False
        if not signature_ok:
            raise IngestReject(
                403,
                "signature",
                batch_id=envelope["batch_id"],
                source_module=envelope["source_module"],
                n_events=n_events,
                detail="signature invalide",
            )

        if not validation.is_fresh(envelope["created_at"]):
            raise IngestReject(
                422,
                "clock",
                batch_id=envelope["batch_id"],
                source_module=envelope["source_module"],
                n_events=n_events,
                detail="horodatage hors de la fenêtre de 120 s",
            )

        batch_id = envelope["batch_id"]
        async with request.app.state.db.connection() as conn:
            cur = await conn.execute(
                "SELECT 1 FROM custody WHERE batch_id = %s LIMIT 1", (batch_id,)
            )
            if await cur.fetchone() is not None:
                raise IngestReject(
                    409,
                    "replay",
                    batch_id=batch_id,
                    source_module=envelope["source_module"],
                    n_events=n_events,
                    detail="lot déjà accepté",
                )
        if batch_id in request.app.state.inflight_batches:
            raise IngestReject(
                409,
                "replay",
                batch_id=batch_id,
                source_module=envelope["source_module"],
                n_events=n_events,
                detail="lot déjà en cours",
            )
        request.app.state.inflight_batches.add(batch_id)
        reserved = batch_id

        prepared = await prepare_batch(
            request.app.state.db,
            settings,
            request.app.state.keyring,
            envelope["logs"],
            batch_id=batch_id,
            created_at=envelope["created_at"],
            source_module=envelope["source_module"],
            payload_hash=envelope["payload_hash"],
            pow_nonce=envelope["pow_nonce"],
            pow_difficulty=envelope["pow_difficulty"],
        )
        accepted: Accepted = await request.app.state.writer.submit(
            WriteJob(prepared=prepared, t_received=t_received)
        )
        return JSONResponse(
            {
                "batch_id": accepted.batch_id,
                "accepted": True,
                "events": accepted.event_count,
                "merkle_root": accepted.merkle_root,
                "custody_seq": accepted.seq,
            },
            status_code=202,
        )

    except IngestReject as exc:
        if prepared is not None and exc.cause != "replay":
            cleanup_spool(prepared.batch_id)
        # Un lot refusé au contrôle de structure n'a pas encore été compté :
        # ses événements restent des événements reçus. Les refus postérieurs au
        # parse ne sont jamais recomptés (pas de double comptage).
        if not received_counted and exc.n_events:
            metrics.metrics.logs_received.inc(exc.n_events)
        sender_module = exc.source_module
        await _record_rejection(request, exc, sender_module)
        body = {
            "batch_id": exc.batch_id,
            "accepted": False,
            "cause": exc.cause,
            "detail": exc.detail,
        }
        return JSONResponse(body, status_code=exc.code)

    except (WriterUnavailable, AuditUnavailable):
        if prepared is not None:
            cleanup_spool(prepared.batch_id)
        return JSONResponse(
            {"accepted": False, "detail": "service temporairement indisponible"},
            status_code=503,
        )

    except Exception as exc:  # noqa: BLE001
        if prepared is not None:
            cleanup_spool(prepared.batch_id)
        # Aucun contenu, aucune IP, aucune valeur de champ dans les logs.
        _ = type(exc).__name__
        return JSONResponse(
            {"accepted": False, "detail": "erreur interne"},
            status_code=500,
        )

    finally:
        if reserved is not None:
            request.app.state.inflight_batches.discard(reserved)


async def _record_rejection(request: Request, exc: IngestReject, source_module: str | None) -> None:
    client_ip = request.client.host if request.client else None
    try:
        committed = await request.app.state.rejection_writer.record(
            batch_id=exc.batch_id,
            source_module=source_module,
            cause=exc.cause,
            http_code=exc.code,
            client_ip=client_ip,
            n_events=exc.n_events,
        )
    except Exception:  # noqa: BLE001
        return
    if not committed:
        return


@app.get("/storage/status")
async def storage_status(request: Request):
    stats: StorageStats = request.app.state.storage_stats
    # Les compteurs d'objets sont rafraîchis au plus toutes les 2 s : une
    # réplication qui vient d'aboutir est visible immédiatement côté jury.
    await stats.refresh_if_stale(2.0)
    replicator: Replicator = request.app.state.replicator
    settings: Settings = request.app.state.settings
    retention = datetime.now(timezone.utc) + timedelta(days=settings.worm_retention_days)
    nodes: dict[str, dict] = {}
    for node in NODES:
        health = request.app.state.storage_health.get(node, {})
        nodes[node] = {
            "healthy": health.get("status") == "healthy",
            "object_count": int(stats.object_count.get(node, 0)),
            "size_bytes": int(stats.size_bytes.get(node, 0)),
            "replication_lag_seconds": round(float(replicator.lag.get(node, 0.0)), 3),
            "last_sync_at": stats.last_sync_at.get(node),
            "object_lock_mode": "COMPLIANCE" if node in ("n2", "n3") else None,
            "retention_until": retention.isoformat().replace("+00:00", "Z")
            if node in ("n2", "n3")
            else None,
        }
    return {"timestamp": _iso_now(), "nodes": nodes}


@app.get("/integrity/status")
async def integrity_status(request: Request):
    scanner: IntegrityScanner = request.app.state.scanner
    chain: ChainMonitor = request.app.state.chain
    open_incidents = 0
    restored = 0
    try:
        async with request.app.state.db.connection() as conn:
            cur = await conn.execute(
                "SELECT count(*) FILTER (WHERE status='open'),"
                " count(*) FILTER (WHERE status='restored') FROM integrity_incidents"
            )
            open_incidents, restored = await cur.fetchone()
    except Exception:  # noqa: BLE001
        pass
    last = scanner.last_run_ts
    return {
        "timestamp": _iso_now(),
        "last_verification": _iso(datetime.fromtimestamp(last, timezone.utc)) if last else None,
        "last_verification_age_seconds": round(time.time() - last, 3) if last else None,
        "open_incidents": int(open_incidents),
        "restored_incidents": int(restored),
        "restorations_total": int(restored),
        "chain_valid": chain.snapshot(),
        "storage_healthy": {
            node: request.app.state.storage_health.get(node, {}).get("status") == "healthy"
            for node in NODES
        },
        "last_scan": scanner.last_summary,
    }


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    settings: Settings = request.app.state.settings
    authorization = request.headers.get("Authorization", "")
    if not settings.jury_token or not hmac.compare_digest(
        authorization, f"Bearer {settings.jury_token}"
    ):
        return JSONResponse({"detail": "jeton jury requis"}, status_code=403)
    summary = await request.app.state.scanner.scan_once()
    await request.app.state.chain.full()
    return {"summary": summary, "chain_valid": request.app.state.chain.snapshot()}


@app.get("/forensics/search")
async def forensics_search(
    request: Request,
    q: str = Query(..., min_length=1),
    limit: int = Query(20),
    offset: int = Query(0),
):
    try:
        return await request.app.state.forensics.search(request, q, limit, offset)
    except ForensicError as exc:
        return JSONResponse(
            {"detail": exc.detail, "cause": exc.cause}, status_code=exc.status_code
        )
    except AuditUnavailable:
        return JSONResponse({"detail": "journal d'audit indisponible"}, status_code=503)


@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(request: Request, subject_id: str):
    try:
        return await request.app.state.privacy.erase(request, subject_id)
    except PrivacyError as exc:
        return JSONResponse(
            {"detail": exc.detail, "cause": exc.cause}, status_code=exc.status_code
        )
    except AuditUnavailable:
        return JSONResponse({"detail": "journal d'audit indisponible"}, status_code=503)


@app.get("/privacy/status/{subject_id}")
async def privacy_status(request: Request, subject_id: str):
    return await request.app.state.privacy.status(subject_id)


@app.get("/audit/access")
async def audit_access(
    request: Request,
    action: str | None = Query(None),
    result: str | None = Query(None),
    case_id: str | None = Query(None),
    since: str | None = Query(None),
    until: str | None = Query(None),
    limit: int = Query(50),
    offset: int = Query(0),
):
    role = request.headers.get("X-HK-Role")
    audit: AuditWriter = request.app.state.audit
    if role != "investigator":
        try:
            await audit.append(
                "audit_access",
                "denied",
                role=role,
                details={"reason": "role"},
            )
        except AuditUnavailable:
            pass
        return JSONResponse({"detail": "rôle investigator requis"}, status_code=403)
    if limit < 1:
        limit = 1
    if limit > 100:
        limit = 100
    if offset < 0:
        offset = 0
    for value in (since, until):
        if value:
            try:
                validation.parse_datetime(value)
            except ValueError:
                return JSONResponse({"detail": "date invalide"}, status_code=422)
    entries = await audit.list_entries(
        action=action,
        result=result,
        case_id=case_id,
        since=since,
        until=until,
        limit=limit,
        offset=offset,
    )
    await audit.append(
        "audit_access",
        "allowed",
        role=role,
        details={"count": len(entries), "limit": limit, "offset": offset},
    )
    return {
        "entries": entries,
        "count": len(entries),
        "limit": limit,
        "offset": offset,
        "chain_valid": request.app.state.chain.audit_valid,
    }


@app.exception_handler(Exception)
async def unhandled_exception(request: Request, exc: Exception):
    _ = (request, type(exc).__name__)
    return JSONResponse({"detail": "erreur interne"}, status_code=500)
