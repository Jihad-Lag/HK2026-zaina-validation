"""Validation stricte d'un lot, dans l'ordre du sujet (contrôle n°1).

Validation manuelle : plus rapide que jsonschema sous charge, et surtout on ne
touche JAMAIS aux objets ``logs`` (le hash, la signature et les feuilles Merkle
portent sur les octets reçus). Seul ``batch_id`` est normalisé en UUID
minuscule pour que la chaîne de garde soit recalculable.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from .settings import MAX_BODY_BYTES, MAX_EVENTS

ENVELOPE_KEYS = {
    "batch_id",
    "created_at",
    "source_module",
    "public_key",
    "payload_hash",
    "signature",
    "pow_challenge",
    "pow_nonce",
    "pow_difficulty",
    "logs",
}
EVENT_KEYS = {
    "log_id",
    "timestamp",
    "source_type",
    "source_node",
    "src_ip",
    "dst_ip",
    "subject_id",
    "actor",
    "action",
    "status",
    "free_text",
    "event_type",
}
SOURCE_TYPES = {"http", "ssh", "db"}
EVENT_TYPES = {"normal", "ddos", "brute_force", "sqli", "secret_leak"}
BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
MAX_POW_NONCE = 2**63 - 1


class IngestReject(Exception):
    """Refus d'ingestion : code HTTP + cause + preuve minimale."""

    def __init__(
        self,
        code: int,
        cause: str,
        *,
        batch_id: str | None = None,
        source_module: str | None = None,
        n_events: int = 0,
        detail: str = "",
    ) -> None:
        super().__init__(detail or cause)
        self.code = code
        self.cause = cause
        self.batch_id = batch_id
        self.source_module = source_module
        self.n_events = n_events
        self.detail = detail or cause


def _reject_json(detail: str = "structure invalide") -> IngestReject:
    return IngestReject(422, "structure", detail=detail)


def _best_effort(raw: Any) -> tuple[str | None, str | None, int]:
    batch_id = raw.get("batch_id") if isinstance(raw, dict) and isinstance(raw.get("batch_id"), str) else None
    source_module = (
        raw.get("source_module") if isinstance(raw, dict) and isinstance(raw.get("source_module"), str) else None
    )
    logs = raw.get("logs") if isinstance(raw, dict) else None
    n_events = len(logs) if isinstance(logs, list) else 0
    return batch_id, source_module, n_events


def _fail(raw: Any, detail: str, cause: str = "structure", code: int = 422) -> None:
    batch_id, source_module, n_events = _best_effort(raw)
    raise IngestReject(code, cause, batch_id=batch_id, source_module=source_module, n_events=n_events, detail=detail)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_str(value: Any, minimum: int, maximum: int) -> bool:
    return isinstance(value, str) and minimum <= len(value) <= maximum


def _parse_dt(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        text = value[:-1] + "+00:00" if value.endswith("Z") else value
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def parse_datetime(value: str) -> datetime:
    parsed = _parse_dt(value)
    if parsed is None:
        raise ValueError("date invalide")
    return parsed


def validate_event(event: Any) -> None:
    if not isinstance(event, dict):
        _fail({}, "événement non objet")
    if set(event) != EVENT_KEYS:
        _fail({}, "champs d'événement invalides")
    if not isinstance(event["log_id"], str) or not UUID_RE.fullmatch(event["log_id"]):
        _fail({}, "log_id invalide")
    if _parse_dt(event["timestamp"]) is None:
        _fail({}, "timestamp invalide")
    if event["source_type"] not in SOURCE_TYPES:
        _fail({}, "source_type invalide")
    if not _is_str(event["source_node"], 1, 64):
        _fail({}, "source_node invalide")
    if not _is_str(event["src_ip"], 2, 45) or not _is_str(event["dst_ip"], 2, 45):
        _fail({}, "adresse IP invalide")
    if not _is_str(event["subject_id"], 1, 128) or not _is_str(event["actor"], 1, 128):
        _fail({}, "identité invalide")
    if not _is_str(event["action"], 1, 512):
        _fail({}, "action invalide")
    if not _is_int(event["status"]) or not 0 <= event["status"] <= 599:
        _fail({}, "status invalide")
    if not _is_str(event["free_text"], 0, 4096):
        _fail({}, "free_text invalide")
    if event["event_type"] not in EVENT_TYPES:
        _fail({}, "event_type invalide")


def parse_batch(body: bytes) -> dict[str, Any]:
    """Valide le lot complet. Lève IngestReject(422/''structure'') sinon."""
    if len(body) > MAX_BODY_BYTES:
        raise IngestReject(422, "structure", detail="corps trop volumineux")
    try:
        raw = json.loads(body, parse_constant=lambda token: (_ for _ in ()).throw(ValueError(token)))
    except (ValueError, UnicodeDecodeError, TypeError):
        raise IngestReject(422, "structure", detail="JSON invalide") from None

    if not isinstance(raw, dict):
        _fail(raw, "lot non objet")
    if set(raw) != ENVELOPE_KEYS:
        _fail(raw, "champs d'enveloppe invalides")

    if not isinstance(raw["batch_id"], str) or not UUID_RE.fullmatch(raw["batch_id"]):
        _fail(raw, "batch_id invalide")
    canonical_batch_id = str(uuid.UUID(raw["batch_id"]))
    if not _is_str(raw["created_at"], 1, 64) or _parse_dt(raw["created_at"]) is None:
        _fail(raw, "created_at invalide")
    if not _is_str(raw["source_module"], 1, 64):
        _fail(raw, "source_module invalide")
    if not _is_str(raw["public_key"], 80, 1024) or not BASE64_RE.fullmatch(raw["public_key"]):
        _fail(raw, "public_key invalide")
    if not _is_str(raw["payload_hash"], 64, 64) or not HASH_RE.fullmatch(raw["payload_hash"]):
        _fail(raw, "payload_hash invalide")
    if not _is_str(raw["signature"], 80, 256) or not BASE64_RE.fullmatch(raw["signature"]):
        _fail(raw, "signature invalide")
    if not _is_str(raw["pow_challenge"], 8, 128):
        _fail(raw, "pow_challenge invalide")
    if (
        not _is_int(raw["pow_nonce"])
        or raw["pow_nonce"] < 0
        or raw["pow_nonce"] > MAX_POW_NONCE
    ):
        _fail(raw, "pow_nonce invalide")
    if raw["pow_difficulty"] not in (6, 8) or not _is_int(raw["pow_difficulty"]):
        _fail(raw, "pow_difficulty invalide")
    logs = raw["logs"]
    if not isinstance(logs, list) or not 1 <= len(logs) <= MAX_EVENTS:
        _fail(raw, "logs invalides")
    for event in logs:
        try:
            validate_event(event)
        except IngestReject as exc:
            batch_id, source_module, n_events = _best_effort(raw)
            raise IngestReject(
                exc.code,
                exc.cause,
                batch_id=batch_id,
                source_module=source_module,
                n_events=n_events,
                detail=exc.detail,
            ) from None

    # Copie de travail : on ne modifie QUE batch_id (UUID canonique).
    envelope = dict(raw)
    envelope["batch_id"] = canonical_batch_id
    return envelope


def is_fresh(created_at: str, now: datetime | None = None, window_seconds: int = 120) -> bool:
    try:
        created = parse_datetime(created_at)
    except ValueError:
        return False
    now = now or datetime.now(timezone.utc)
    return abs((now - created).total_seconds()) <= window_seconds
