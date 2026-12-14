"""Format d'archive, arbre de Merkle, chiffrement par sujet, spool local."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import tempfile
from collections import OrderedDict
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import hklib
from .cleaning import CleanedEvent, clean_logs
from .crypto import KeyMaterial, SubjectKeyring, b64, encrypt_blob
from .settings import SPOOL_DIR

BUCKET = "logs"
NODES = ("n1", "n2", "n3")


@dataclass
class PreparedBatch:
    batch_id: str
    created_at: str
    source_module: str
    payload_hash: str
    merkle_root: str
    pow_nonce: int
    pow_difficulty: int
    events: list[dict[str, Any]]
    object_bytes: bytes
    manifest_bytes: bytes
    object_key: str
    manifest_key: str
    object_sha256: str
    manifest_sha256: str
    new_wrapped_keys: dict[str, bytes]
    redactions: dict[str, int]

    @property
    def event_count(self) -> int:
        return len(self.events)


def _spool_root() -> Path:
    root = Path(SPOOL_DIR)
    try:
        root.mkdir(parents=True, exist_ok=True)
        return root
    except OSError:
        # Utile uniquement pour les tests hors conteneur. En production, le
        # volume nommé api-spool fournit le répertoire persistant.
        fallback = Path(tempfile.gettempdir()) / "hk2026-spool"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def spool_paths(batch_id: str) -> tuple[Path, Path]:
    root = _spool_root()
    return root / f"{batch_id}.json", root / f"{batch_id}.manifest.json"


def write_spool(batch_id: str, object_bytes: bytes, manifest_bytes: bytes) -> None:
    object_path, manifest_path = spool_paths(batch_id)
    for path, data in ((object_path, object_bytes), (manifest_path, manifest_bytes)):
        tmp = path.with_suffix(path.suffix + ".tmp")
        with open(tmp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)


def read_spool(batch_id: str) -> tuple[bytes | None, bytes | None]:
    object_path, manifest_path = spool_paths(batch_id)
    object_bytes = object_path.read_bytes() if object_path.exists() else None
    manifest_bytes = manifest_path.read_bytes() if manifest_path.exists() else None
    return object_bytes, manifest_bytes


def cleanup_spool(batch_id: str) -> None:
    for path in spool_paths(batch_id):
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


async def prepare_batch(
    pool,
    settings,
    keyring: SubjectKeyring,
    logs: list[dict[str, Any]],
    *,
    batch_id: str,
    created_at: str,
    source_module: str,
    payload_hash: str,
    pow_nonce: int,
    pow_difficulty: int,
) -> PreparedBatch:
    leaves = hklib.merkle_leaves(logs)
    root = hklib.merkle_root(leaves)
    leaf_hashes = [leaf.hex() for leaf in leaves]

    cleaned, redactions = clean_logs(logs, settings.hmac_key)

    material: KeyMaterial = await keyring.prepare(pool, {event.subject_pseudo for event in cleaned})

    # Un sujet déjà effacé ne doit jamais retrouver une clé. Ses nouvelles
    # données sont chiffrées avec une clé jetable, jamais stockée, et le champ
    # chaud est immédiatement frappé du sceau d'effacement.
    for index, event in enumerate(cleaned):
        if event.subject_pseudo in material.destroyed:
            cleaned[index] = replace(
                event,
                content_masked="[EFFACÉ]",
                pii={**event.pii, "free_text": "[EFFACÉ]"},
            )

    # Un blob par sujet ; la clé d'entrée est l'index de la feuille, pour ne
    # dépendre d'aucun identifiant fourni par le client.
    per_subject: dict[str, dict[str, dict[str, str]]] = {}
    for index, event in enumerate(cleaned):
        per_subject.setdefault(event.subject_pseudo, {})[str(index)] = event.pii

    blobs: dict[str, dict[str, str]] = {}
    for pseudo, entries in per_subject.items():
        key = material.key_for(pseudo)
        if key is None:
            # Sujet effacé : chiffrement jetable, clé jamais conservée.
            key = os.urandom(32)
        aad = f"{batch_id}:{pseudo}".encode("utf-8")
        blobs[pseudo] = {"c": b64(encrypt_blob(key, hklib.canonical_json(entries), aad))}

    archive_events: list[dict[str, Any]] = []
    prepared_events: list[dict[str, Any]] = []
    for index, (event, leaf_hash) in enumerate(zip(cleaned, leaf_hashes)):
        archive_event = {
            "log_id": event.log_id,
            "event_ts": _iso(event.event_ts),
            "source_type": event.source_type,
            "source_node": event.source_node,
            "status": event.status,
            "event_type": event.event_type,
            "action": event.action,
            "src_ip_pseudo": event.src_ip_pseudo,
            "dst_ip_pseudo": event.dst_ip_pseudo,
            "subject_pseudo": event.subject_pseudo,
            "actor_pseudo": event.actor_pseudo,
            "leaf_index": index,
            "leaf_hash": leaf_hash,
            "pii_ref": event.subject_pseudo,
        }
        archive_events.append(archive_event)
        # Le texte masqué n'est nécessaire que pour la ligne chaude ; il ne doit
        # pas entrer dans l'objet archivé, où seuls les blobs chiffrés portent
        # les données personnelles.
        prepared_events.append({**archive_event, "content_masked": event.content_masked})

    object_key = f"batches/{batch_id}.json"
    manifest_key = f"manifests/{batch_id}.json"

    obj = {
        "hk_version": 1,
        "batch_id": batch_id,
        "created_at": created_at,
        "source_module": source_module,
        "payload_hash": payload_hash,
        "merkle_root": root,
        "event_count": len(logs),
        "leaf_hashes": leaf_hashes,
        "events": archive_events,
        "blobs": blobs,
    }
    object_bytes = hklib.canonical_json(obj)
    object_sha256 = hashlib.sha256(object_bytes).hexdigest()
    manifest = {
        "batch_id": batch_id,
        "payload_hash": payload_hash,
        "merkle_root": root,
        "event_count": len(logs),
        "object_key": object_key,
        "object_sha256": object_sha256,
        "object_size": len(object_bytes),
        "created_at": created_at,
        "source_module": source_module,
        "leaf_hashes": leaf_hashes,
    }
    manifest_bytes = hklib.canonical_json(manifest)
    # L'écriture du spool est bloquante (fsync) : on la sort de la boucle
    # asyncio pour ne pas retarder les autres lots pendant l'attente disque.
    await asyncio.to_thread(write_spool, batch_id, object_bytes, manifest_bytes)

    return PreparedBatch(
        batch_id=batch_id,
        created_at=created_at,
        source_module=source_module,
        payload_hash=payload_hash,
        merkle_root=root,
        pow_nonce=pow_nonce,
        pow_difficulty=pow_difficulty,
        events=prepared_events,
        object_bytes=object_bytes,
        manifest_bytes=manifest_bytes,
        object_key=object_key,
        manifest_key=manifest_key,
        object_sha256=object_sha256,
        manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        new_wrapped_keys=material.new_wrapped,
        redactions=redactions,
    )


def parse_archive(object_bytes: bytes) -> dict[str, Any]:
    return json.loads(object_bytes.decode("utf-8"))


def _spool_and_verify(batch_id: str, expected_sha256: str | None) -> bytes | None:
    object_bytes, _ = read_spool(batch_id)
    if object_bytes is None:
        return None
    if expected_sha256 and hashlib.sha256(object_bytes).hexdigest() != expected_sha256:
        return None
    return object_bytes


def _read_minio(minio, key: str) -> bytes | None:
    from minio.error import S3Error

    try:
        response = minio.get_object(BUCKET, key)
    except S3Error as exc:
        if exc.code in ("NoSuchKey", "NoSuchObject", "NoSuchVersion"):
            return None
        raise
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


class ArchiveReader:
    """Lecture d'objets archive avec cache LRU et repli N1 -> N2 -> N3."""

    def __init__(self, clients: dict[str, Any], max_cached: int = 32) -> None:
        self._clients = clients
        self._cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._max_cached = max_cached
        self._locks: dict[str, asyncio.Lock] = {}

    async def load(self, batch_id: str, expected_sha256: str | None = None) -> dict[str, Any]:
        cached = self._cache.get(batch_id)
        if cached is not None:
            self._cache.move_to_end(batch_id)
            return cached

        lock = self._locks.setdefault(batch_id, asyncio.Lock())
        async with lock:
            cached = self._cache.get(batch_id)
            if cached is not None:
                return cached

            object_bytes = await asyncio.to_thread(_spool_and_verify, batch_id, expected_sha256)
            if object_bytes is None:
                last_error: Exception | None = None
                for node in NODES:
                    try:
                        data = await asyncio.to_thread(
                            _read_minio, self._clients[node], f"batches/{batch_id}.json"
                        )
                    except Exception as exc:  # noqa: BLE001
                        last_error = exc
                        continue
                    if data is None:
                        continue
                    if expected_sha256 and hashlib.sha256(data).hexdigest() != expected_sha256:
                        continue
                    object_bytes = data
                    break
                if object_bytes is None:
                    if last_error is not None:
                        raise last_error
                    raise FileNotFoundError(f"archive introuvable: {batch_id}")

            parsed = parse_archive(object_bytes)
            self._cache[batch_id] = parsed
            self._cache.move_to_end(batch_id)
            while len(self._cache) > self._max_cached:
                self._cache.popitem(last=False)
            return parsed
