"""Recherche forensique contrôlée, preuves Merkle et déchiffrement approuvé."""

from __future__ import annotations

import hashlib
import hmac
import json

from . import hklib, metrics
from .archive import ArchiveReader
from .crypto import SubjectKeyring, decrypt_blob, unb64

MAX_PAGE = 100
MAX_TOTAL = 1000


class ForensicError(Exception):
    def __init__(self, status_code: int, detail: str, cause: str = "") -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.cause = cause


def _is_uuid(value: str) -> bool:
    import re

    return bool(
        re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            value,
        )
    )


def _is_hash(value: str) -> bool:
    import re

    return bool(re.fullmatch(r"[0-9a-f]{64}", value))


def _iso(value) -> str:
    return value.isoformat().replace("+00:00", "Z")


class ForensicService:
    def __init__(
        self,
        pool,
        settings,
        keyring: SubjectKeyring,
        reader: ArchiveReader,
        audit,
        chain,
    ) -> None:
        self._pool = pool
        self._settings = settings
        self._keyring = keyring
        self._reader = reader
        self._audit = audit
        self._chain = chain

    def _approved(self, request) -> tuple[bool, bool]:
        a = request.headers.get("X-HK-Approval-A", "")
        b = request.headers.get("X-HK-Approval-B", "")
        approved = bool(
            self._settings.approval_a
            and self._settings.approval_b
            and hmac.compare_digest(a, self._settings.approval_a)
            and hmac.compare_digest(b, self._settings.approval_b)
        )
        return approved, bool(a or b)

    async def _deny(
        self,
        *,
        cause: str,
        status_code: int,
        detail: str,
        role: str | None,
        case_id: str | None,
        reason: str | None,
        q: str | None,
    ) -> None:
        q_text = q or ""
        q_sha = hashlib.sha256(q_text.encode("utf-8")).hexdigest() if q_text else None
        valid_reason = reason if reason and 20 <= len(reason) <= 300 else None
        await self._audit.append(
            "forensic_denied",
            "denied",
            role=role,
            case_id=case_id,
            reason=valid_reason,
            details={
                "denial_reason": cause,
                "q_sha256": q_sha,
                "q_length": len(q_text),
            },
        )
        metrics.metrics.forensic_access.labels(result="denied").inc()
        metrics.metrics.forensic_denials.labels(reason=cause).inc()
        raise ForensicError(status_code, detail, cause)

    async def search(self, request, q: str, limit: int, offset: int) -> dict:
        role = request.headers.get("X-HK-Role")
        case_id = request.headers.get("X-HK-Case-ID")
        reason = request.headers.get("X-HK-Reason")

        if role != "investigator":
            await self._deny(
                cause="role",
                status_code=403,
                detail="rôle investigator requis",
                role=role,
                case_id=case_id,
                reason=reason,
                q=q,
            )
        if not case_id or len(case_id) > 128:
            await self._deny(
                cause="case",
                status_code=403,
                detail="numéro de dossier requis",
                role=role,
                case_id=case_id,
                reason=reason,
                q=q,
            )
        if not reason or not 20 <= len(reason) <= 300:
            await self._deny(
                cause="reason",
                status_code=403,
                detail="justification de 20 à 300 caractères requise",
                role=role,
                case_id=case_id,
                reason=reason,
                q=q,
            )
        if (
            limit < 1
            or limit > MAX_PAGE
            or offset < 0
            or offset + limit > MAX_TOTAL
            or len(q) < 2
            or len(q) > 128
            or "%" in q
            or "*" in q
        ):
            await self._deny(
                cause="export",
                status_code=403,
                detail="export massif refusé (100 par page, 1000 au total)",
                role=role,
                case_id=case_id,
                reason=reason,
                q=q,
            )

        q_type = "uuid" if _is_uuid(q) else "hash" if _is_hash(q) else "text"
        where, params = self._where(q, q_type)
        sql = (
            "SELECT e.log_id, e.batch_id, e.leaf_index, e.leaf_hash, e.subject_pseudo,"
            " e.content_masked, c.source_module, c.received_at, c.storage,"
            " c.signature_valid, c.integrity_status, c.merkle_root, c.payload_hash,"
            " (SELECT ao.sha256 FROM archive_objects ao"
            "  WHERE ao.batch_id = e.batch_id AND ao.node = 'n1') AS archive_sha"
            " FROM events e JOIN custody c ON c.batch_id = e.batch_id"
            " WHERE "
            + where
            + " ORDER BY e.received_at DESC, e.leaf_index ASC LIMIT %s OFFSET %s"
        )
        count_sql = (
            "SELECT count(*) FROM events e JOIN custody c ON c.batch_id = e.batch_id WHERE " + where
        )
        async with self._pool.connection() as conn:
            cur = await conn.execute(count_sql, params)
            total_matches = int((await cur.fetchone())[0])
            cur = await conn.execute(sql, params + [limit, offset])
            rows = await cur.fetchall()

        if not rows:
            await self._audit.append(
                "forensic_search",
                "allowed",
                role=role,
                case_id=case_id,
                reason=reason,
                details={
                    "q_sha256": hashlib.sha256(q.encode("utf-8")).hexdigest(),
                    "q_type": q_type,
                    "result_count": 0,
                    "limit": limit,
                    "offset": offset,
                },
            )
            metrics.metrics.forensic_access.labels(result="allowed").inc()
            raise ForensicError(404, "aucun résultat", "not_found")

        approved, partial_approval = self._approved(request)
        archives: dict[str, dict] = {}
        nodes_by_batch: dict[str, list[str]] = {}
        results: list[dict] = []
        decrypted_count = 0
        decrypt_denied = False
        masked = True

        for row in rows:
            (
                log_id,
                batch_id,
                leaf_index,
                leaf_hash,
                subject_pseudo,
                content_masked,
                source_module,
                received_at,
                storage,
                signature_valid,
                integrity_status,
                merkle_root,
                payload_hash,
                archive_sha,
            ) = row
            batch_key = str(batch_id)
            if batch_key not in archives:
                archives[batch_key] = await self._reader.load(batch_key, archive_sha)
                nodes = sorted(
                    (storage or {}).keys() if isinstance(storage, dict) else []
                )
                if not nodes:
                    async with self._pool.connection() as conn:
                        cur = await conn.execute(
                            "SELECT node FROM archive_objects WHERE batch_id=%s"
                            " AND status='uploaded' ORDER BY node",
                            (batch_key,),
                        )
                        nodes = [item[0] for item in await cur.fetchall()]
                nodes_by_batch[batch_key] = [node for node in nodes if node in ("n1", "n2", "n3")]

            archive = archives[batch_key]
            leaves = [bytes.fromhex(item) for item in archive["leaf_hashes"]]
            index = int(leaf_index)
            siblings = hklib.merkle_proof(leaves, index)
            valid_proof = hklib.verify_merkle_proof(leaf_hash, siblings, merkle_root)

            content = content_masked or ""
            subject_erased = subject_pseudo in self._keyring.destroyed
            if approved:
                if subject_erased:
                    decrypt_denied = True
                else:
                    key = await self._keyring.get_active(self._pool, subject_pseudo)
                    blob = (archive.get("blobs", {}).get(subject_pseudo) or {}).get("c")
                    if key is None or not blob:
                        subject_erased = key is None
                        decrypt_denied = True
                    else:
                        plaintext = decrypt_blob(
                            key,
                            unb64(blob),
                            f"{batch_key}:{subject_pseudo}".encode("utf-8"),
                        )
                        if plaintext is None:
                            decrypt_denied = True
                        else:
                            mapping = json.loads(plaintext.decode("utf-8"))
                            entry = mapping.get(str(index))
                            if entry is None:
                                decrypt_denied = True
                            else:
                                content = json.dumps(
                                    entry, ensure_ascii=False, sort_keys=True
                                )
                                decrypted_count += 1
            elif partial_approval:
                decrypt_denied = True

            result = {
                "log": {"log_id": str(log_id), "content": content},
                "merkle_proof": {
                    "leaf_hash": leaf_hash,
                    "siblings": siblings,
                    "root": merkle_root,
                    "valid": valid_proof,
                },
                "custody": {
                    "batch_id": batch_key,
                    "source_module": source_module,
                    "received_at": _iso(received_at),
                    "storage_nodes": nodes_by_batch.get(batch_key, []),
                    "chain_valid": bool(self._chain.custody_valid),
                    "signature_valid": bool(signature_valid),
                    "integrity_status": "erased" if subject_erased else integrity_status,
                },
            }
            results.append(result)

        masked = decrypted_count < len(results)
        await self._audit.append(
            "forensic_search",
            "allowed",
            role=role,
            case_id=case_id,
            reason=reason,
            details={
                "q_sha256": hashlib.sha256(q.encode("utf-8")).hexdigest(),
                "q_type": q_type,
                "result_count": len(results),
                "limit": limit,
                "offset": offset,
                "masked": masked,
                "decrypted_count": decrypted_count,
            },
        )
        metrics.metrics.forensic_access.labels(result="allowed").inc()

        if partial_approval and not approved:
            await self._audit.append(
                "forensic_decrypt",
                "denied",
                role=role,
                case_id=case_id,
                reason=reason,
                details={"result_count": len(results), "reason": "approval"},
            )
            metrics.metrics.forensic_denials.labels(reason="approval").inc()
        elif approved and decrypted_count:
            # Certains sujets peuvent être effacés : on journalise le
            # déchiffrement réussi et le nombre d'entrées restées masquées.
            await self._audit.append(
                "forensic_decrypt",
                "allowed",
                role=role,
                case_id=case_id,
                reason=reason,
                details={
                    "decrypted_count": decrypted_count,
                    "masked_count": len(results) - decrypted_count,
                },
            )
        elif approved and decrypt_denied:
            await self._audit.append(
                "forensic_decrypt",
                "denied",
                role=role,
                case_id=case_id,
                reason=reason,
                details={"result_count": len(results), "reason": "key_destroyed"},
            )

        first = results[0]
        return {
            "query": q,
            "log": first["log"],
            "merkle_proof": first["merkle_proof"],
            "custody": first["custody"],
            "results": results,
            "total": total_matches,
            "limit": limit,
            "offset": offset,
            "masked": masked,
            "next_offset": offset + len(results) if len(results) == limit else None,
        }

    def _where(self, q: str, q_type: str) -> tuple[str, list]:
        if q_type == "uuid":
            return "(e.log_id = %s OR e.batch_id = %s)", [q, q]
        if q_type == "hash":
            return (
                "(e.leaf_hash = %s OR c.payload_hash = %s OR c.merkle_root = %s"
                " OR c.current_hash = %s OR EXISTS (SELECT 1 FROM archive_objects ao"
                " WHERE ao.batch_id = e.batch_id AND ao.sha256 = %s))",
                [q, q, q, q, q],
            )
        from .cleaning import pseudo

        candidates = list(
            dict.fromkeys(
                [
                    q,
                    pseudo(self._settings.hmac_key, "ip", q),
                    pseudo(self._settings.hmac_key, "subject", q),
                    pseudo(self._settings.hmac_key, "actor", q),
                ]
            )
        )
        return (
            "(e.src_ip_pseudo = ANY(%s) OR e.dst_ip_pseudo = ANY(%s)"
            " OR e.subject_pseudo = ANY(%s) OR e.actor_pseudo = ANY(%s))",
            [candidates, candidates, candidates, candidates],
        )
