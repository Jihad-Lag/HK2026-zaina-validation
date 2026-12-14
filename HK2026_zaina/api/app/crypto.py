"""Clés de données par sujet et chiffrement AES-GCM.

La KEK est dérivée de ``HK_MASTER_KEY`` par HKDF. Chaque sujet possède une clé
aléatoire de 32 octets, stockée chiffrée dans ``subject_keys``. Détruire cette
ligne (crypto-effacement) rend tous les blobs du sujet illisibles, y compris
dans les archives WORM.

Les clés nouvelles sont d'abord gardées en mémoire (jamais en base avant le
commit du lot) : un lot refusé ne laisse donc aucune trace dans ``subject_keys``.
Le writer insère les clés en même temps que les événements et ``custody``.
"""

from __future__ import annotations

import asyncio
import base64
import os
from dataclasses import dataclass, field
from typing import Iterable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .settings import Settings


def _kek(master_key: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"hk2026-subject-kek",
        info=b"v1",
    ).derive(master_key.encode("utf-8"))


@dataclass
class KeyMaterial:
    keys: dict[str, bytes] = field(default_factory=dict)
    new_wrapped: dict[str, bytes] = field(default_factory=dict)
    destroyed: set[str] = field(default_factory=set)

    def key_for(self, pseudo: str) -> bytes | None:
        return self.keys.get(pseudo)


class SubjectKeyring:
    """Cache de clés par sujet, avec sérialisation des créations.

    Une seule boucle asyncio sert l'API. Le verrou évite que deux lots
    concurrents créent deux clés différentes pour le même sujet avant que la
    première ne soit écrite en base.
    """

    def __init__(self, settings: Settings) -> None:
        self._kek = _kek(settings.master_key)
        self._lock = asyncio.Lock()
        self._cache: dict[str, bytes] = {}
        self._wrapped_pending: dict[str, bytes] = {}
        self._persisted: set[str] = set()
        self._destroyed: set[str] = set()

    @property
    def destroyed(self) -> set[str]:
        return self._destroyed

    async def load_destroyed(self, pool) -> None:
        async with pool.connection() as conn:
            cur = await conn.execute(
                "SELECT subject_pseudo FROM subject_keys WHERE destroyed_at IS NOT NULL"
            )
            for (pseudo,) in await cur.fetchall():
                self._destroyed.add(pseudo)

    def wrap(self, pseudo: str, key: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + AESGCM(self._kek).encrypt(nonce, key, pseudo.encode("utf-8"))

    def unwrap(self, pseudo: str, wrapped: bytes) -> bytes | None:
        if len(wrapped) < 13:
            return None
        try:
            return AESGCM(self._kek).decrypt(wrapped[:12], wrapped[12:], pseudo.encode("utf-8"))
        except (InvalidTag, ValueError):
            return None

    def mark_destroyed(self, pseudo: str) -> None:
        self._destroyed.add(pseudo)
        self._cache.pop(pseudo, None)
        self._wrapped_pending.pop(pseudo, None)
        self._persisted.discard(pseudo)

    def mark_persisted(self, pseudos: Iterable[str]) -> None:
        for pseudo in pseudos:
            if pseudo in self._destroyed:
                continue
            self._persisted.add(pseudo)
            self._wrapped_pending.pop(pseudo, None)

    async def prepare(self, pool, pseudos: Iterable[str]) -> KeyMaterial:
        """Prépare les clés d'un lot sans écrire de ligne en base."""
        wanted = set(pseudos)
        material = KeyMaterial()

        async with self._lock:
            # Re-vérifier après chaque point d'attente : un effacement peut
            # arriver pendant la requête SQL.
            for pseudo in wanted:
                if pseudo in self._destroyed:
                    material.destroyed.add(pseudo)
                    continue
                cached = self._cache.get(pseudo)
                if cached is not None:
                    material.keys[pseudo] = cached

            missing = {
                pseudo
                for pseudo in wanted
                if pseudo not in material.keys and pseudo not in material.destroyed
            }
            if missing:
                async with pool.connection() as conn:
                    cur = await conn.execute(
                        "SELECT subject_pseudo, wrapped_key, destroyed_at FROM subject_keys"
                        " WHERE subject_pseudo = ANY(%s)",
                        (list(missing),),
                    )
                    rows = await cur.fetchall()

                found: set[str] = set()
                for pseudo, wrapped, destroyed_at in rows:
                    found.add(pseudo)
                    if pseudo in self._destroyed:
                        material.destroyed.add(pseudo)
                        continue
                    if destroyed_at is not None or wrapped is None:
                        self.mark_destroyed(pseudo)
                        material.destroyed.add(pseudo)
                        continue
                    key = self.unwrap(pseudo, bytes(wrapped))
                    if key is None:
                        self.mark_destroyed(pseudo)
                        material.destroyed.add(pseudo)
                        continue
                    self._cache[pseudo] = key
                    self._persisted.add(pseudo)
                    material.keys[pseudo] = key

                for pseudo in missing - found:
                    if pseudo in self._destroyed:
                        material.destroyed.add(pseudo)
                        continue
                    key = os.urandom(32)
                    wrapped = self.wrap(pseudo, key)
                    self._cache[pseudo] = key
                    self._wrapped_pending[pseudo] = wrapped
                    material.keys[pseudo] = key

            # Re-vérification finale avant de rendre les clés au préparateur.
            for pseudo in list(material.keys):
                if pseudo in self._destroyed:
                    material.keys.pop(pseudo, None)
                    material.destroyed.add(pseudo)

            material.new_wrapped = {
                pseudo: self._wrapped_pending[pseudo]
                for pseudo in wanted
                if pseudo in self._wrapped_pending
                and pseudo in self._cache
                and pseudo not in self._destroyed
            }
        return material

    async def get_active(self, pool, pseudo: str) -> bytes | None:
        async with self._lock:
            if pseudo in self._destroyed:
                return None
            cached = self._cache.get(pseudo)
            if cached is not None:
                return cached
            async with pool.connection() as conn:
                cur = await conn.execute(
                    "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s",
                    (pseudo,),
                )
                row = await cur.fetchone()
            if row is None:
                return None
            wrapped, destroyed_at = row
            if pseudo in self._destroyed or destroyed_at is not None or wrapped is None:
                self.mark_destroyed(pseudo)
                return None
            key = self.unwrap(pseudo, bytes(wrapped))
            if key is None:
                self.mark_destroyed(pseudo)
                return None
            self._cache[pseudo] = key
            self._persisted.add(pseudo)
            return key


def encrypt_blob(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt_blob(key: bytes, payload: bytes, aad: bytes) -> bytes | None:
    if len(payload) < 13:
        return None
    try:
        return AESGCM(key).decrypt(payload[:12], payload[12:], aad)
    except (InvalidTag, ValueError):
        return None


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(data: str) -> bytes:
    return base64.b64decode(data, validate=True)
