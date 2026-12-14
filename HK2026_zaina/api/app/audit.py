"""Journal d'audit chaîné.

Formule documentée et vérifiable : ``current_hash = SHA256(previous_hash +
content)`` où ``previous_hash`` est l'hexadécimal ASCII du maillon précédent et
``content`` est le JSON canonique UTF-8 des champs de la ligne
``{at, action, role, case_id, reason, result, details}``. La colonne ``content``
ajoutée par la migration 002 conserve exactement ces octets.
"""

from __future__ import annotations

import asyncio
import hashlib
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from . import hklib, metrics
from .locks import AUDIT_LOCK


class AuditUnavailable(Exception):
    pass


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class AuditWriter:
    def __init__(self, pool) -> None:
        self._pool = pool

    async def append(
        self,
        action: str,
        result: str,
        *,
        role: str | None = None,
        case_id: str | None = None,
        reason: str | None = None,
        details: dict | None = None,
    ) -> dict:
        at = _iso_now()
        details = details or {}
        content_obj = {
            "at": at,
            "action": action,
            "role": role,
            "case_id": case_id,
            "reason": reason,
            "result": result,
            "details": details,
        }
        content = hklib.canonical_json(content_obj).decode("utf-8")

        try:
            async with self._pool.connection() as conn:
                async with conn.transaction():
                    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK,))
                    cur = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                    row = await cur.fetchone()
                    previous = row[0] if row else "0" * 64
                    current = hashlib.sha256(
                        previous.encode("ascii") + content.encode("utf-8")
                    ).hexdigest()
                    cur = await conn.execute(
                        "INSERT INTO audit_log (at, action, role, case_id, reason, result,"
                        " details, previous_hash, current_hash, content)"
                        " VALUES (%s::timestamptz, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
                        " RETURNING seq",
                        (
                            at,
                            action,
                            role,
                            case_id,
                            reason,
                            result,
                            Jsonb(details),
                            previous,
                            current,
                            content,
                        ),
                    )
                    seq = (await cur.fetchone())[0]
        except Exception as exc:  # noqa: BLE001
            raise AuditUnavailable(type(exc).__name__) from exc

        metrics.metrics.audit_entries.labels(action=action, result=result).inc()
        return {
            "seq": seq,
            "at": at,
            "action": action,
            "role": role,
            "case_id": case_id,
            "reason": reason,
            "result": result,
            "details": details,
            "previous_hash": previous,
            "current_hash": current,
        }

    async def validate_full(self) -> bool:
        previous = "0" * 64
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT seq, previous_hash, current_hash, content FROM audit_log ORDER BY seq ASC"
            )
            rows = await cur.fetchall()
        last_seq = 0
        for seq, previous_hash, current_hash, content in rows:
            if seq <= last_seq:
                return False
            if content is None:
                return False
            expected = hashlib.sha256(
                previous.encode("ascii") + content.encode("utf-8")
            ).hexdigest()
            if previous_hash != previous or current_hash != expected:
                return False
            previous = current_hash
            last_seq = seq
        return True

    async def list_entries(
        self,
        *,
        action: str | None,
        result: str | None,
        case_id: str | None,
        since: str | None,
        until: str | None,
        limit: int,
        offset: int,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[object] = []
        if action:
            clauses.append("action = %s")
            params.append(action)
        if result:
            clauses.append("result = %s")
            params.append(result)
        if case_id:
            clauses.append("case_id = %s")
            params.append(case_id)
        if since:
            clauses.append("at >= %s::timestamptz")
            params.append(since)
        if until:
            clauses.append("at <= %s::timestamptz")
            params.append(until)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.extend([limit, offset])
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT seq, at, action, role, case_id, reason, result, details,"
                " previous_hash, current_hash FROM audit_log"
                + where
                + " ORDER BY seq DESC LIMIT %s OFFSET %s",
                params,
            )
            rows = await cur.fetchall()
        return [
            {
                "seq": seq,
                "at": at.isoformat().replace("+00:00", "Z"),
                "action": action_,
                "role": role,
                "case_id": case,
                "reason": reason,
                "result": result_,
                "details": details,
                "previous_hash": previous,
                "current_hash": current,
            }
            for seq, at, action_, role, case, reason, result_, details, previous, current in rows
        ]
