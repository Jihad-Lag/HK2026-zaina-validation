"""Minimisation, pseudonymisation et masquage des secrets."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.cleaning import clean_logs, mask_secrets  # noqa: E402


def test_mask_named_and_headers():
    text = (
        "Authorization: Bearer abcdefghijklmnop password=hunter2 "
        "Cookie: session=xyz api_key=AKIAIOSFODNN7EXAMPLE"
    )
    masked, counts = mask_secrets(text)
    assert "[MASKED_TOKEN]" in masked
    assert "[MASKED_PASSWORD]" in masked
    assert "[MASKED_COOKIE]" in masked
    assert "hunter2" not in masked and "xyz" not in masked
    assert counts["token"] >= 1 and counts["password"] >= 1 and counts["cookie"] >= 1


def test_mask_private_key_and_hkdev():
    text = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY----- HKDEV-abc123456"
    masked, counts = mask_secrets(text)
    assert "MIIB" not in masked and "HKDEV-" not in masked
    assert counts["key"] >= 1 and counts["token"] >= 1


def test_clean_logs_scrubs_identifiers_and_pseudonymises():
    logs = [
        {
            "log_id": "9f053821-8646-48ad-8f52-e577e2cbb9ab",
            "timestamp": "2026-01-15T10:00:00Z",
            "source_type": "http",
            "source_node": "node-01",
            "src_ip": "198.51.100.23",
            "dst_ip": "203.0.113.9",
            "subject_id": "subject-001",
            "actor": "user-001",
            "action": "login subject-001",
            "status": 200,
            "free_text": "user-001 depuis 198.51.100.23 password=secret123",
            "event_type": "normal",
        }
    ]
    cleaned, redactions = clean_logs(logs, "test-hmac-key")
    event = cleaned[0]
    assert event.src_ip_pseudo != "198.51.100.23" and len(event.src_ip_pseudo) == 32
    assert event.subject_pseudo != "subject-001"
    for value in ("subject-001", "user-001", "198.51.100.23", "secret123"):
        assert value not in event.content_masked
        assert value not in event.action
    assert redactions.get("password") == 1


def _sample_secret_batch():
    for parent in Path(__file__).resolve().parents:
        for candidate in parent.glob("*/KIT/sample-corpus/03-secret-leak-batch.json"):
            return json.loads(candidate.read_text(encoding="utf-8"))
    return None


def test_sample_secret_batch_redacted():
    batch = _sample_secret_batch()
    if batch is None:
        return
    cleaned, redactions = clean_logs(batch["logs"], "test-hmac-key")
    joined = "\n".join(event.content_masked for event in cleaned)
    assert "HKDEV-" not in joined
    assert redactions == {"token": 2, "password": 2, "cookie": 2, "key": 2}
