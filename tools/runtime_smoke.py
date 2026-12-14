#!/usr/bin/env python3
"""Runtime smoke tests for HK2026_zaina (run inside WSL where Docker lives)."""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

SUB = Path(sys.argv[1] if len(sys.argv) > 1 else "/mnt/d/HK2026_zaina")
KIT = Path(sys.argv[2] if len(sys.argv) > 2 else "/mnt/d/ZAINA/KIT")
BASE = "http://localhost:19443"
sys.path.insert(0, str(KIT / "generator-dev"))
import hk2026_generator as gen  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

failures = []

def check(name, cond, detail=""):
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}", flush=True)
    if not cond:
        failures.append(name)

def load_env(path):
    env = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env

ENV = load_env(SUB / ".env")
TOKEN = ENV.get("HK_JURY_TOKEN", "")
APPR_A = ENV.get("HK_APPROVAL_A", "")
APPR_B = ENV.get("HK_APPROVAL_B", "")

def http(method, path, body=None, headers=None):
    data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

def http_json(method, path, body=None, headers=None):
    st, txt = http(method, path, body, headers)
    try:
        return st, json.loads(txt)
    except Exception:
        return st, {"raw": txt[:300]}

def compose(*args, input_text=None, timeout=120):
    cmd = ["docker", "compose", "-f", str(SUB / "docker-compose.yml"), *args]
    r = subprocess.run(cmd, input=input_text, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout or "") + (r.stderr or "")

def psql(sql):
    rc, out = compose("exec", "-T", "hot", "psql", "-U", ENV.get("HK_DB_USER", "hk2026"),
                      "-d", ENV.get("HK_DB_NAME", "hk2026"), "-At", "-c", sql, timeout=60)
    return rc, out.strip()

_wait_deadline = time.time() + 300
health = {}
while time.time() < _wait_deadline:
    st, health = http_json("GET", "/health")
    if health.get("status") == "healthy":
        break
    time.sleep(3)
check("health_healthy", health.get("status") == "healthy", str(health.get("dependencies", {}).keys()))

st, txt = http("GET", "/metrics")
for name in ["hk_logs_received_total", "hk_logs_accepted_total", "hk_batches_total", "hk_pow_difficulty",
             "hk_rejections_total", "hk_chain_valid", "hk_audit_entries_total", "hk_build_info"]:
    check(f"metric_{name}", name in txt)

dev_key = gen.derive_dev_private_key()
now = datetime.now(timezone.utc)

def fresh(seed, count=10, scenario="mixed", when=None, key=None, difficulty=6):
    return gen.generate_batch(seed=seed, count=count, scenario=scenario,
                              created_at=when or now, difficulty=difficulty,
                              private_key=key or dev_key)

def send(batch):
    return http_json("POST", "/ingest/batch", batch)

batch = fresh(4242, 10, "mixed")
st, resp = send(batch)
check("ingest_valid_202", st == 202, f"status={st} resp={resp}")
batch_id = batch["batch_id"]
first = batch["logs"][0]
log_id = first["log_id"]
subject_id = first["subject_id"]

st2, _ = send(batch)
check("replay_409", st2 == 409, f"status={st2}")

for name, expect in [("04-invalid-signature-batch.json", 403), ("07-insufficient-pow-batch.json", 429)]:
    raw = json.loads((KIT / "sample-corpus" / name).read_text(encoding="utf-8"))
    stx, _ = send(raw)
    check(f"sample_{name}", stx == expect, f"status={stx} expect={expect}")

other_key = ec.generate_private_key(ec.SECP256R1())
st3, _ = send(fresh(777, 5, "normal", key=other_key))
check("other_key_403", st3 == 403, f"status={st3}")

st4, _ = send(fresh(778, 5, "normal", when=now - timedelta(minutes=5)))
check("clock_skew_422", st4 == 422, f"status={st4}")

tampered = fresh(779, 5, "normal")
tampered["logs"][0]["free_text"] = "modified"
st5, _ = send(tampered)
check("hash_tamper_422", st5 == 422, f"status={st5}")

def hklib_pow_ok(b, nonce):
    from hk2026_generator import pow_digest, leading_zero_bits
    return leading_zero_bits(pow_digest(b["pow_challenge"], b["payload_hash"], nonce)) >= 6

# First defect wins: invalid PoW + tampered payload -> 429 (PoW before hash).
multi = fresh(780, 5, "normal")
multi["logs"][0]["free_text"] = "modified"
nonce = 0
while hklib_pow_ok(multi, nonce):
    nonce += 1
multi["pow_nonce"] = nonce
st6, _ = send(multi)
check("multi_defect_pow_first_429", st6 == 429, f"status={st6} nonce={nonce}")

# Storage status: wait for replication counts to agree.
storage = {}
for _ in range(20):
    st7, storage = http_json("GET", "/storage/status")
    counts = {n: storage.get("nodes", {}).get(n, {}).get("object_count") for n in ("n1", "n2", "n3")}
    if len(set(v for v in counts.values() if v is not None)) == 1 and counts.get("n1", 0) > 0:
        break
    time.sleep(1)
check("storage_status_shape", st7 == 200 and set(storage.get("nodes", {})) == {"n1", "n2", "n3"}, str(counts))
check("storage_counts_equal", len(set(counts.values())) == 1 and counts["n1"] >= 2, str(counts))

fh = {"X-HK-Role": "investigator", "X-HK-Case-ID": "case-smoke-1",
      "X-HK-Reason": "verification runtime de la preuve forensique"}
st8, _ = http_json("GET", f"/forensics/search?q={log_id}")
check("forensic_no_headers_403", st8 == 403, f"status={st8}")
st9, r9 = http_json("GET", f"/forensics/search?q={log_id}", headers=fh)
check("forensic_masked_200", st9 == 200 and r9.get("log", {}).get("log_id") == log_id, f"status={st9}")
check("forensic_merkle_valid", bool(r9.get("merkle_proof", {}).get("valid")), str(r9.get("merkle_proof", {}).keys()))
check("forensic_custody_shape", all(k in r9.get("custody", {}) for k in
      ["batch_id", "source_module", "received_at", "storage_nodes", "chain_valid", "signature_valid", "integrity_status"]))
masked_content = r9.get("log", {}).get("content", "")

st10, r10 = http_json("GET", f"/forensics/search?q={log_id}", headers={**fh, "X-HK-Approval-A": APPR_A})
check("forensic_one_approval_masked", st10 == 200 and r10.get("log", {}).get("content") == masked_content)

st11, r11 = http_json("GET", f"/forensics/search?q={log_id}",
                      headers={**fh, "X-HK-Approval-A": APPR_A, "X-HK-Approval-B": APPR_B})
decrypted = r11.get("log", {}).get("content", "")
check("forensic_two_approvals_decrypted", st11 == 200 and subject_id in decrypted, f"status={st11}")

st12, _ = http_json("GET", f"/forensics/search?q={log_id}&limit=100&offset=901", headers=fh)
check("forensic_export_cap_403", st12 == 403, f"status={st12}")

secret_batch = fresh(999, 8, "secret_leak")
st13, _ = send(secret_batch)
check("secret_batch_accepted", st13 == 202, f"status={st13}")
rc, out = psql("SELECT count(*) FROM events WHERE content_masked ~* '(bearer\\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|secret|api[_-]?key|sessionid)\\s*[=:]\\s*[^\\s\\[]|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})'")
check("db_secret_scan_zero", rc == 0 and out.splitlines()[-1].strip() == "0", f"rc={rc} out={out[:200]}")

rc, out = psql(f"SELECT count(*) FROM events WHERE content_masked LIKE '%{subject_id}%' OR action LIKE '%{subject_id}%'")
check("db_no_raw_subject_in_hot", rc == 0 and out.splitlines()[-1].strip() == "0", f"out={out[:120]}")

st14, r14 = http_json("POST", "/integrity/verify", {}, {"Authorization": f"Bearer {TOKEN}"})
check("integrity_verify_chain_valid", st14 == 200 and r14.get("chain_valid", {}).get("custody") is True
      and r14.get("chain_valid", {}).get("audit") is True, f"status={st14} {r14.get('chain_valid')}")

st15, _ = http_json("GET", "/audit/access")
check("audit_access_no_role_403", st15 == 403, f"status={st15}")
st16, r16 = http_json("GET", "/audit/access?limit=100", headers={"X-HK-Role": "investigator"})
actions = {e.get("action") for e in r16.get("entries", [])}
check("audit_access_lists_entries", st16 == 200 and "forensic_denied" in actions, f"actions={sorted(a for a in actions if a)}")

# Privacy: wrong approvals refused, correct erases, then unreadable even approved.
st17, _ = http_json("POST", f"/privacy/erase/{subject_id}", {},
                    {"Authorization": f"Bearer {TOKEN}", "X-HK-Approval-A": APPR_A})
check("erase_one_approval_403", st17 == 403, f"status={st17}")
st18, r18 = http_json("POST", f"/privacy/erase/{subject_id}", {},
                      {"Authorization": f"Bearer {TOKEN}", "X-HK-Approval-A": APPR_A, "X-HK-Approval-B": APPR_B})
check("erase_200", st18 == 200 and r18.get("erased") is True, f"status={st18}")
st19, r19 = http_json("GET", f"/privacy/status/{subject_id}")
check("privacy_status_erased_only", st19 == 200 and r19 == {"erased": True}, str(r19))
st20, r20 = http_json("GET", f"/forensics/search?q={log_id}",
                      headers={**fh, "X-HK-Approval-A": APPR_A, "X-HK-Approval-B": APPR_B})
check("erased_subject_unreadable", st20 == 200 and subject_id not in r20.get("log", {}).get("content", ""),
      f"content={r20.get('log', {}).get('content', '')[:80]!r}")
st21, r21 = http_json("POST", "/integrity/verify", {}, {"Authorization": f"Bearer {TOKEN}"})
check("chains_valid_after_erase", r21.get("chain_valid", {}).get("custody") is True, str(r21.get("chain_valid")))

print("FAILURES:", failures if failures else "none")
print("SMOKE_DONE")
