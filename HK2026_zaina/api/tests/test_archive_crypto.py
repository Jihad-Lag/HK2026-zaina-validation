"""Objet archivé : aucun identifiant en clair, blobs déchiffrables par sujet."""

import asyncio
import hashlib
import json
import sys
from pathlib import Path
from unittest import SkipTest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import archive as archive_mod  # noqa: E402
from app.crypto import SubjectKeyring, decrypt_blob, unb64  # noqa: E402
from app.settings import Settings
from app.validation import parse_batch  # noqa: E402


class _Cursor:
    async def fetchall(self):
        return []

    async def fetchone(self):
        return None


class _Conn:
    async def execute(self, sql, params=None):
        return _Cursor()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class _Pool:
    def connection(self):
        return _Conn()


def _normal_envelope():
    for parent in Path(__file__).resolve().parents:
        for candidate in parent.glob("*/KIT/sample-corpus/01-normal-batch.json"):
            return parse_batch(candidate.read_bytes())
    raise SkipTest("sample-corpus introuvable : test ignoré hors du kit")


def test_archive_object_has_no_plaintext_identifiers(tmp_path, monkeypatch):
    monkeypatch.setenv("HK_HMAC_KEY", "test-hmac-key")
    monkeypatch.setenv("HK_MASTER_KEY", "test-master-key")
    monkeypatch.setattr(archive_mod, "SPOOL_DIR", str(tmp_path))
    settings = Settings()
    keyring = SubjectKeyring(settings)
    envelope = _normal_envelope()

    async def run():
        return await archive_mod.prepare_batch(
            _Pool(), settings, keyring, envelope["logs"],
            batch_id=envelope["batch_id"], created_at=envelope["created_at"],
            source_module=envelope["source_module"], payload_hash=envelope["payload_hash"],
            pow_nonce=envelope["pow_nonce"], pow_difficulty=envelope["pow_difficulty"],
        )

    prepared = asyncio.run(run())
    text = prepared.object_bytes.decode("utf-8")
    assert hashlib.sha256(prepared.object_bytes).hexdigest() == prepared.object_sha256
    manifest = json.loads(prepared.manifest_bytes.decode("utf-8"))
    assert manifest["object_sha256"] == prepared.object_sha256
    assert '"content_masked"' not in text
    for event in envelope["logs"]:
        for field in ("src_ip", "dst_ip", "subject_id", "actor"):
            assert event[field] not in text
    # Le texte masqué est présent pour la ligne chaude, pas dans l'objet.
    assert prepared.events and all("content_masked" in e for e in prepared.events)


def test_blob_decrypts_then_key_destruction(tmp_path, monkeypatch):
    monkeypatch.setenv("HK_HMAC_KEY", "test-hmac-key")
    monkeypatch.setenv("HK_MASTER_KEY", "test-master-key")
    monkeypatch.setattr(archive_mod, "SPOOL_DIR", str(tmp_path))
    settings = Settings()
    keyring = SubjectKeyring(settings)
    envelope = _normal_envelope()

    async def run():
        prepared = await archive_mod.prepare_batch(
            _Pool(), settings, keyring, envelope["logs"],
            batch_id=envelope["batch_id"], created_at=envelope["created_at"],
            source_module=envelope["source_module"], payload_hash=envelope["payload_hash"],
            pow_nonce=envelope["pow_nonce"], pow_difficulty=envelope["pow_difficulty"],
        )
        pseudo = prepared.events[0]["subject_pseudo"]
        key = await keyring.get_active(_Pool(), pseudo)
        assert key is not None
        obj = json.loads(prepared.object_bytes.decode("utf-8"))
        blob = obj["blobs"][pseudo]["c"]
        plaintext = decrypt_blob(key, unb64(blob), f"{envelope['batch_id']}:{pseudo}".encode())
        assert plaintext is not None
        keyring.mark_destroyed(pseudo)
        assert await keyring.get_active(_Pool(), pseudo) is None

    asyncio.run(run())
