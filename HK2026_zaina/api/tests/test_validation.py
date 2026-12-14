"""Validation structurelle des lots (contrôle n°1) et fraîcheur."""

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.validation import IngestReject, is_fresh, parse_batch  # noqa: E402


def _sample(name):
    for parent in Path(__file__).resolve().parents:
        for candidate in parent.glob(f"*/KIT/sample-corpus/{name}"):
            return candidate.read_bytes()
    pytest.skip("sample-corpus introuvable")


def test_parse_valid_sample():
    envelope = parse_batch(_sample("01-normal-batch.json"))
    assert len(envelope["logs"]) == 10
    assert set(envelope) == {
        "batch_id", "created_at", "source_module", "public_key", "payload_hash",
        "signature", "pow_challenge", "pow_nonce", "pow_difficulty", "logs",
    }


@pytest.mark.parametrize("mutate", [
    lambda e: e.update(extra=1),
    lambda e: e.pop("signature"),
    lambda e: e["logs"][0].update(status=True),
    lambda e: e["logs"][0].pop("actor"),
    lambda e: e.update(pow_difficulty=7),
    lambda e: e.update(payload_hash="xyz"),
])
def test_parse_structure_rejects(mutate):
    raw = json.loads(_sample("01-normal-batch.json"))
    mutate(raw)
    with pytest.raises(IngestReject) as exc:
        parse_batch(json.dumps(raw).encode())
    assert exc.value.code == 422 and exc.value.cause == "structure"


def test_freshness_window():
    now = datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
    assert is_fresh("2026-01-15T09:58:30Z", now=now)
    assert is_fresh("2026-01-15T10:01:30Z", now=now)
    assert not is_fresh("2026-01-15T09:55:00Z", now=now)
    assert not is_fresh((now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"), now=now)
