"""Minimisation, pseudonymisation HMAC et masquage des secrets.

Le masquage intervient AVANT tout stockage et avant le chiffrement. Les
marqueurs de remplacement sont volontairement de la forme ``[MASKED_TOKEN]``
et non ``[SECRET:token]`` : la requête de détection du kit
(``hk_db_secret_scan``) considère justement ``secret:`` suivi d'un caractère
non-espace/non-crochet comme un secret resté en clair. Un marqueur contenant
``SECRET:`` serait donc compté comme suspect, même après masquage.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from . import hklib

PLACEHOLDERS = {
    "token": "[MASKED_TOKEN]",
    "password": "[MASKED_PASSWORD]",
    "cookie": "[MASKED_COOKIE]",
    "key": "[MASKED_KEY]",
}


@dataclass(frozen=True)
class CleanedEvent:
    log_id: str
    event_ts: datetime
    source_type: str
    source_node: str
    src_ip_pseudo: str
    dst_ip_pseudo: str
    subject_pseudo: str
    actor_pseudo: str
    action: str
    status: int
    event_type: str
    content_masked: str
    pii: dict[str, str]


_PRIVATE_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    re.IGNORECASE | re.DOTALL,
)
_PRIVATE_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
_AUTH_HEADER = re.compile(r"(?i)\bauthorization\s*:\s*(?:bearer|basic)\s+\S+")
_COOKIE_HEADER = re.compile(r"(?i)\bcookie\s*:\s*[^\n]+")
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_NAMED = re.compile(
    r"(?i)\b(api[_-]?key|apikey|access[_-]?token|token|secret|password|passwd|pwd|session[_-]?id|sessionid)\b"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s;,]+)"
)
_AWS = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_STRIPE = re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]+\b")
_URL_CRED = re.compile(r"(?i)\b(https?://[^/\s:@]+:)([^/\s@]+)(@)")
_HKDEV = re.compile(r"\bHKDEV-[A-Za-z0-9._-]{6,}")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def _named_kind(name: str) -> str:
    lowered = name.lower()
    if "password" in lowered or "passwd" in lowered or lowered == "pwd":
        return "password"
    if "session" in lowered:
        return "cookie"
    if "key" in lowered or "secret" in lowered:
        return "key"
    return "token"


_SECRET_TRIGGERS = (
    "authorization",
    "bearer",
    "cookie",
    "eyj",
    "api",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "session",
    "akia",
    "sk_",
    "://",
    "hkdev",
    "private key",
    "begin",
)


def mask_secrets(text: str) -> tuple[str, dict[str, int]]:
    """Remplace les secrets par ``[MASKED_<KIND>]`` et retourne le compte par type."""
    if not text:
        return text, {}
    # Fast path sûr : chaque motif complet exige l'un de ces déclencheurs.
    # Les textes ordinaires (majorité en charge) évitent douze scans regex.
    lowered = text.lower()
    if not any(trigger in lowered for trigger in _SECRET_TRIGGERS):
        if "." not in text:
            return text, {}
        return _IPV4.sub("[IP]", text), {}
    counts: dict[str, int] = {}

    def bump(kind: str) -> str:
        counts[kind] = counts.get(kind, 0) + 1
        return PLACEHOLDERS[kind]

    def replace_block(match: re.Match[str]) -> str:
        return bump("key")

    def replace_auth(match: re.Match[str]) -> str:
        return f"Authorization: {bump('token')}"

    def replace_cookie(match: re.Match[str]) -> str:
        return f"Cookie: {bump('cookie')}"

    def replace_named(match: re.Match[str]) -> str:
        kind = _named_kind(match.group(1))
        return f"{match.group(1)}{match.group(2)}{bump(kind)}"

    def replace_url(match: re.Match[str]) -> str:
        return f"{match.group(1)}{bump('password')}{match.group(3)}"

    text = _PRIVATE_BLOCK.sub(replace_block, text)
    text = _PRIVATE_BEGIN.sub(replace_block, text)
    text = _AUTH_HEADER.sub(replace_auth, text)
    text = _COOKIE_HEADER.sub(replace_cookie, text)
    text = _JWT.sub(lambda m: bump("token"), text)
    text = _NAMED.sub(replace_named, text)
    text = _AWS.sub(lambda m: bump("key"), text)
    text = _STRIPE.sub(lambda m: bump("key"), text)
    text = _URL_CRED.sub(replace_url, text)
    text = _BEARER.sub(lambda m: bump("token"), text)
    text = _HKDEV.sub(lambda m: bump("token"), text)
    # Les adresses IP elles-mêmes ne sont pas des secrets, mais aucune ne doit
    # rester en clair dans les champs texte archivés.
    text = _IPV4.sub("[IP]", text)
    return text, counts


def _all_identifiers(logs: list[dict[str, Any]]) -> tuple[str, ...]:
    """Tous les identifiants bruts du lot, les plus longs d'abord.

    Un même lot peut citer un autre sujet dans un texte libre : on neutralise
    donc aussi ces valeurs, pas seulement celles de l'événement courant.
    """
    values: set[str] = set()
    for event in logs:
        for name in ("src_ip", "dst_ip", "subject_id", "actor"):
            value = event.get(name)
            if isinstance(value, str) and len(value) >= 2:
                values.add(value)
    return tuple(sorted(values, key=len, reverse=True))


def _relevant_identifiers(logs: list[dict[str, Any]], identifiers: tuple[str, ...]) -> tuple[str, ...]:
    """Ne garde que les identifiants présents dans un texte du lot.

    Balayer chaque texte avec tous les identifiants du lot est quadratique
    sous charge. On teste d'abord chaque identifiant sur la concaténation des
    textes (recherche en C, rapide) : un identifiant absent de cette
    concaténation ne peut apparaître dans aucun texte pris séparément.
    """
    if not identifiers:
        return identifiers
    joined = "\n".join(
        f"{event.get('free_text', '')}\n{event.get('action', '')}\n{event.get('source_node', '')}"
        for event in logs
    )
    return tuple(value for value in identifiers if value in joined)


def _scrub_identifiers(text: str, identifiers: tuple[str, ...]) -> str:
    """Retire les identifiants exacts du lot du texte en clair.

    Les valeurs complètes restent disponibles dans le blob chiffré par sujet ;
    seules les occurrences en clair dans ``content_masked``, ``action`` et
    ``source_node`` sont neutralisées.
    """
    if not text:
        return text
    for value in identifiers:
        if value in text:
            text = text.replace(value, "[IDENTIFIANT]")
    return text


def pseudo(hmac_key: str, domain: str, value: str, length: int = 32) -> str:
    """HMAC avec domaine pour éviter les collisions entre types d'identifiants."""
    return hklib.pseudonym(hmac_key, f"{domain}:{value}", length=length)


def clean_logs(logs: list[dict[str, Any]], hmac_key: str) -> tuple[list[CleanedEvent], dict[str, int]]:
    cleaned: list[CleanedEvent] = []
    redactions: dict[str, int] = {}
    identifiers = _relevant_identifiers(logs, _all_identifiers(logs))
    pseudo_cache: dict[tuple[str, str], str] = {}

    def cached_pseudo(domain: str, value: str) -> str:
        cache_key = (domain, value)
        result = pseudo_cache.get(cache_key)
        if result is None:
            result = pseudo(hmac_key, domain, value)
            pseudo_cache[cache_key] = result
        return result

    for event in logs:
        # Identifiants d'abord, secrets ensuite : les marqueurs produits par le
        # masquage ne peuvent ainsi jamais être confondus avec un identifiant.
        free_text = _scrub_identifiers(event["free_text"], identifiers)
        action = _scrub_identifiers(event["action"], identifiers)
        source_node = _scrub_identifiers(event["source_node"], identifiers)
        free_text, counts = mask_secrets(free_text)
        action, action_counts = mask_secrets(action)
        source_node, node_counts = mask_secrets(source_node)
        for source in (counts, action_counts, node_counts):
            for kind, total in source.items():
                redactions[kind] = redactions.get(kind, 0) + total
        timestamp = datetime.fromisoformat(
            event["timestamp"][:-1] + "+00:00"
            if event["timestamp"].endswith("Z")
            else event["timestamp"]
        )
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        log_id = str(uuid.UUID(event["log_id"]))
        cleaned.append(
            CleanedEvent(
                log_id=log_id,
                event_ts=timestamp.astimezone(timezone.utc),
                source_type=event["source_type"],
                source_node=source_node,
                src_ip_pseudo=cached_pseudo("ip", event["src_ip"]),
                dst_ip_pseudo=cached_pseudo("ip", event["dst_ip"]),
                subject_pseudo=cached_pseudo("subject", event["subject_id"]),
                actor_pseudo=cached_pseudo("actor", event["actor"]),
                action=action,
                status=int(event["status"]),
                event_type=event["event_type"],
                content_masked=free_text,
                pii={
                    "log_id": log_id,
                    "src_ip": event["src_ip"],
                    "dst_ip": event["dst_ip"],
                    "subject_id": event["subject_id"],
                    "actor": event["actor"],
                    "free_text": free_text,
                },
            )
        )
    return cleaned, redactions
