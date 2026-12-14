"""Crypto-effacement d'un sujet : destruction de clé et preuve d'effacement."""

from __future__ import annotations

import hashlib
import hmac

from . import metrics
from .cleaning import pseudo
from .locks import CUSTODY_LOCK


class PrivacyError(Exception):
    def __init__(self, status_code: int, detail: str, cause: str = "") -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.cause = cause


def _iso(value) -> str | None:
    if value is None:
        return None
    return value.isoformat().replace("+00:00", "Z")


class PrivacyService:
    def __init__(self, pool, settings, keyring, audit) -> None:
        self._pool = pool
        self._settings = settings
        self._keyring = keyring
        self._audit = audit

    def _authorized(self, request) -> tuple[bool, str]:
        authorization = request.headers.get("Authorization", "")
        expected = f"Bearer {self._settings.jury_token}"
        if not self._settings.jury_token or not hmac.compare_digest(authorization, expected):
            return False, "auth"
        a = request.headers.get("X-HK-Approval-A", "")
        b = request.headers.get("X-HK-Approval-B", "")
        if not (
            self._settings.approval_a
            and self._settings.approval_b
            and hmac.compare_digest(a, self._settings.approval_a)
            and hmac.compare_digest(b, self._settings.approval_b)
        ):
            return False, "approval"
        return True, ""

    async def erase(self, request, subject_id: str) -> dict:
        subject_pseudo = pseudo(self._settings.hmac_key, "subject", subject_id)
        allowed, cause = self._authorized(request)
        if not allowed:
            try:
                await self._audit.append(
                    "erase",
                    "failed",
                    details={"subject_pseudo": subject_pseudo, "reason": cause},
                )
            except Exception:  # noqa: BLE001
                pass
            metrics.metrics.privacy_erasure.labels(result="failed").inc()
            raise PrivacyError(403, "effacement refusé", cause)

        destroyed_at = None
        key_ref = None
        async with self._pool.connection() as conn:
            async with conn.transaction():
                # Même verrou que le writer : après notre commit, aucun lot
                # préparé avant l'effacement ne peut encore déposer du texte
                # chaud pour ce sujet.
                await conn.execute("SELECT pg_advisory_xact_lock(%s)", (CUSTODY_LOCK,))
                cur = await conn.execute(
                    "SELECT wrapped_key, key_ref, destroyed_at FROM subject_keys"
                    " WHERE subject_pseudo = %s FOR UPDATE",
                    (subject_pseudo,),
                )
                row = await cur.fetchone()
                if row is None:
                    await conn.execute(
                        "INSERT INTO subject_keys (subject_pseudo, wrapped_key, destroyed_at)"
                        " VALUES (%s, NULL, now()) ON CONFLICT (subject_pseudo) DO NOTHING",
                        (subject_pseudo,),
                    )
                else:
                    wrapped, existing_ref, existing_destroyed = row
                    if existing_ref:
                        key_ref = existing_ref
                    elif wrapped is not None:
                        key_ref = hashlib.sha256(bytes(wrapped)).hexdigest()[:16]
                    await conn.execute(
                        "UPDATE subject_keys SET wrapped_key = NULL,"
                        " destroyed_at = COALESCE(destroyed_at, now()), key_ref = %s"
                        " WHERE subject_pseudo = %s",
                        (key_ref, subject_pseudo),
                    )
                cur = await conn.execute(
                    "SELECT destroyed_at, key_ref FROM subject_keys WHERE subject_pseudo = %s",
                    (subject_pseudo,),
                )
                destroyed_at, stored_ref = await cur.fetchone()
                key_ref = key_ref or stored_ref
                await conn.execute(
                    "UPDATE events SET content_masked = '[EFFACÉ]' WHERE subject_pseudo = %s",
                    (subject_pseudo,),
                )

        self._keyring.mark_destroyed(subject_pseudo)
        await self._audit.append(
            "erase",
            "success",
            details={
                "subject_pseudo": subject_pseudo,
                "key_ref": key_ref,
                "destroyed_at": _iso(destroyed_at),
            },
        )
        metrics.metrics.privacy_erasure.labels(result="success").inc()
        return {
            "erased": True,
            "subject_pseudo": subject_pseudo,
            "destroyed_at": _iso(destroyed_at),
            "key_ref": key_ref,
        }

    async def status(self, subject_id: str) -> dict:
        subject_pseudo = pseudo(self._settings.hmac_key, "subject", subject_id)
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT destroyed_at FROM subject_keys WHERE subject_pseudo = %s",
                (subject_pseudo,),
            )
            row = await cur.fetchone()
        destroyed_at = row[0] if row else None
        # La route de statut ne révèle que le fait demandé ; la date et la
        # référence de clé restent dans la preuve d'audit.
        return {"erased": destroyed_at is not None}
