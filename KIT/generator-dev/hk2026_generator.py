#!/usr/bin/env python3
"""Générateur public et reproductible de lots HK 2026."""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import random
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


ROOT = Path(__file__).resolve().parent
DEFAULT_KEYS_DIR = ROOT / "keys"
DEV_PRIVATE_VALUE = int("1f" * 32, 16)
EVENT_TYPES = ("normal", "ddos", "brute_force", "sqli", "secret_leak")
SCENARIO_WEIGHTS = {
    "mixed": (68, 10, 9, 8, 5),
}
# Secrets FACTICES couvrant les quatre familles de la métrique
# hk_secret_redactions_total{kind="token|password|cookie|key"}.
# Chaque valeur contient le marqueur « HKDEV » pour être retrouvée par un scan
# des surfaces (SQL, MinIO, logs, métriques, PDF) : elle ne doit apparaître nulle part.
SECRET_LEAK_TEMPLATES = (
    "debug: Authorization: Bearer HKDEV-token-{n}-eyJhbGciOiJIUzI1NiJ9",
    "login failed for admin password=HKDEV-pass-{n}!",
    "upstream error, Cookie: session_id=HKDEV-cookie-{n}; Path=/; HttpOnly",
    "config dump api_key=HKDEV-apikey-{n}-sk_test_51Hx",
    "stack trace -----BEGIN PRIVATE KEY----- HKDEV-privkey-{n} -----END PRIVATE KEY-----",
)


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def leading_zero_bits(digest: bytes) -> int:
    count = 0
    for byte in digest:
        if byte == 0:
            count += 8
            continue
        count += 8 - byte.bit_length()
        break
    return count


def pow_digest(challenge: str, payload_hash: str, nonce: int) -> bytes:
    """Digest PoW du cahier des charges : SHA256(challenge:payload_hash:nonce).

    Le travail est lié au contenu du lot : un nonce trouvé pour un lot ne vaut
    pas pour un autre contenu.
    """
    return hashlib.sha256(f"{challenge}:{payload_hash}:{nonce}".encode("utf-8")).digest()


def find_pow(challenge: str, payload_hash: str, difficulty: int, start: int = 0) -> tuple[int, str]:
    if difficulty not in (6, 8):
        raise ValueError("La difficulté publique doit être 6 ou 8 bits.")
    nonce = start
    while True:
        digest = pow_digest(challenge, payload_hash, nonce)
        if leading_zero_bits(digest) >= difficulty:
            return nonce, digest.hex()
        nonce += 1


def find_invalid_pow_nonce(challenge: str, payload_hash: str, difficulty: int) -> int:
    """Premier nonce qui n'atteint PAS la difficulté (lots de test « PoW insuffisant »)."""
    nonce = 0
    while leading_zero_bits(pow_digest(challenge, payload_hash, nonce)) >= difficulty:
        nonce += 1
    return nonce


def verify_pow(challenge: str, payload_hash: str, nonce: int, difficulty: int) -> bool:
    return leading_zero_bits(pow_digest(challenge, payload_hash, nonce)) >= difficulty


def deterministic_uuid(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_created_at(value: str) -> datetime:
    if value.lower() == "now":
        return datetime.now(timezone.utc).replace(microsecond=0)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("created-at doit contenir un fuseau horaire, de préférence Z.")
    return parsed.astimezone(timezone.utc).replace(microsecond=0)


def choose_event_type(rng: random.Random, scenario: str) -> str:
    if scenario != "mixed":
        return scenario
    return rng.choices(EVENT_TYPES, weights=SCENARIO_WEIGHTS["mixed"], k=1)[0]


def _ip(prefix: str, rng: random.Random) -> str:
    network = ipaddress.ip_network(prefix)
    return str(network.network_address + rng.randint(1, network.num_addresses - 2))


def make_event(rng: random.Random, index: int, base_time: datetime, scenario: str) -> dict[str, Any]:
    event_type = choose_event_type(rng, scenario)
    source_type = rng.choice(("http", "ssh", "db"))
    status = rng.choice((200, 201, 204))
    actor = f"user-{rng.randint(1, 40):03d}"
    action = rng.choice(("read_profile", "update_record", "list_items"))
    free_text = "Opération locale terminée"

    if event_type == "ddos":
        source_type, status, action = "http", 429, "GET /api/search"
        free_text = "Rafale de requêtes anormale"
    elif event_type == "brute_force":
        source_type, status, action = "ssh", 401, "login_failed"
        free_text = "Échec d’authentification répété"
    elif event_type == "sqli":
        source_type, status, action = "db", 403, "SELECT rejected"
        free_text = "Motif SQL suspect détecté: UNION SELECT"
    elif event_type == "secret_leak":
        source_type, status, action = "http", 500, "debug_output"
        free_text = SECRET_LEAK_TEMPLATES[index % len(SECRET_LEAK_TEMPLATES)].format(n=1000 + index)

    return {
        "log_id": deterministic_uuid(rng),
        "timestamp": iso_utc(base_time + timedelta(milliseconds=index * 250)),
        "source_type": source_type,
        "source_node": f"node-{rng.randint(1, 6):02d}",
        "src_ip": _ip("198.51.100.0/24", rng),
        "dst_ip": _ip("203.0.113.0/24", rng),
        "subject_id": f"subject-{rng.randint(1, 80):03d}",
        "actor": actor,
        "action": action,
        "status": status,
        "free_text": free_text,
        "event_type": event_type,
    }


def derive_dev_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(DEV_PRIVATE_VALUE, ec.SECP256R1())


def save_dev_keys(output_dir: Path) -> dict[str, str]:
    output_dir.mkdir(parents=True, exist_ok=True)
    key = derive_dev_private_key()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    public_der = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    (output_dir / "dev-private.pem").write_bytes(private_pem)
    (output_dir / "dev-public.pem").write_bytes(public_pem)
    (output_dir / "dev-public.der.b64").write_text(base64.b64encode(public_der).decode("ascii") + "\n", encoding="ascii")
    fingerprint = sha256_hex(public_der)
    (output_dir / "dev-public.fingerprint.txt").write_text(fingerprint + "\n", encoding="ascii")
    return {"public_key": base64.b64encode(public_der).decode("ascii"), "fingerprint": fingerprint}


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("La clé doit être une clé privée ECDSA P-256.")
    return key


def public_key_fields(key: ec.EllipticCurvePrivateKey) -> tuple[str, str]:
    public_der = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(public_der).decode("ascii"), sha256_hex(public_der)


def generate_batch(
    *, seed: int, count: int, scenario: str, created_at: datetime,
    difficulty: int, private_key: ec.EllipticCurvePrivateKey,
) -> dict[str, Any]:
    if count < 1 or count > 500:
        raise ValueError("count doit être compris entre 1 et 500.")
    if scenario not in (*EVENT_TYPES, "mixed"):
        raise ValueError(f"Scénario inconnu: {scenario}")
    rng = random.Random(seed)
    logs = [make_event(rng, i, created_at, scenario) for i in range(count)]
    canonical = canonical_json(logs)
    public_key, _ = public_key_fields(private_key)
    signature = private_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    payload_hash = sha256_hex(canonical)
    challenge = f"hk2026-dev-{seed}-{count}-{scenario}"
    # Le PoW est calculé APRÈS le hash : il porte sur le contenu annoncé.
    nonce, _ = find_pow(challenge, payload_hash, difficulty)
    return {
        "batch_id": deterministic_uuid(rng),
        "created_at": iso_utc(created_at),
        "source_module": "hk2026-generator-dev",
        "public_key": public_key,
        "payload_hash": payload_hash,
        "signature": base64.b64encode(signature).decode("ascii"),
        "pow_challenge": challenge,
        "pow_nonce": nonce,
        "pow_difficulty": difficulty,
        "logs": logs,
    }


def verify_batch(batch: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    try:
        canonical = canonical_json(batch["logs"])
        if sha256_hex(canonical) != batch["payload_hash"]:
            errors.append("payload_hash invalide")
        public_der = base64.b64decode(batch["public_key"], validate=True)
        public_key = serialization.load_der_public_key(public_der)
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(public_key.curve, ec.SECP256R1):
            errors.append("clé publique non P-256")
        else:
            try:
                public_key.verify(base64.b64decode(batch["signature"], validate=True), canonical, ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                errors.append("signature invalide")
        if not verify_pow(batch["pow_challenge"], batch["payload_hash"], batch["pow_nonce"], batch["pow_difficulty"]):
            errors.append("preuve de travail invalide")
    except (KeyError, TypeError, ValueError) as exc:
        errors.append(f"enveloppe illisible: {exc}")
    return errors


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def command_setup_keys(args: argparse.Namespace) -> int:
    info = save_dev_keys(args.output_dir)
    print(f"Clés DEV créées dans {args.output_dir}")
    print(f"Empreinte DEV: {info['fingerprint']}")
    return 0


def command_generate(args: argparse.Namespace) -> int:
    if not args.private_key.exists():
        save_dev_keys(args.private_key.parent)
    batch = generate_batch(
        seed=args.seed,
        count=args.count,
        scenario=args.scenario,
        created_at=parse_created_at(args.created_at),
        difficulty=args.difficulty,
        private_key=load_private_key(args.private_key),
    )
    write_json(args.output, batch)
    print(f"Lot écrit: {args.output} ({len(batch['logs'])} événements)")
    return 0


def command_verify(args: argparse.Namespace) -> int:
    batch = json.loads(args.file.read_text(encoding="utf-8"))
    errors = verify_batch(batch)
    if errors:
        print("INVALID: " + "; ".join(errors))
        return 1
    print("VALID: hash, signature P-256 et PoW conformes")
    return 0


def command_send(args: argparse.Namespace) -> int:
    payload = args.file.read_bytes()
    request = urllib.request.Request(args.url, data=payload, method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=args.timeout) as response:
            print(f"HTTP {response.status}")
            print(response.read().decode("utf-8", errors="replace"))
            return 0 if 200 <= response.status < 300 else 1
    except urllib.error.HTTPError as exc:
        print(f"HTTP {exc.code}", file=sys.stderr)
        print(exc.read().decode("utf-8", errors="replace"), file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"Connexion impossible: {exc}", file=sys.stderr)
        return 2


def _percentile(sorted_values: list[float], fraction: float) -> float:
    if not sorted_values:
        return 0.0
    index = min(len(sorted_values) - 1, max(0, round(fraction * len(sorted_values) + 0.5) - 1))
    return sorted_values[index]


def _post(url: str, payload: bytes, timeout: float) -> tuple[int, float]:
    started = time.perf_counter()
    request = urllib.request.Request(url, data=payload, method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response.read()
            status = response.status
    except urllib.error.HTTPError as exc:
        exc.read()
        status = exc.code
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
        status = 0
    return status, time.perf_counter() - started


def run_load(
    *, url: str, rate: int, duration: float, batch_size: int, seed: int,
    scenario: str, difficulty: int, workers: int, timeout: float,
    private_key: ec.EllipticCurvePrivateKey,
) -> dict[str, Any]:
    """Envoie des lots frais à débit cible et mesure la latence vue du client.

    Les lots sont préparés AVANT l’envoi (signature + PoW) pour que le client
    ne soit pas le goulot. Chaque lot a un `batch_id` unique (graine différente).
    """
    batches_per_second = max(1, rate // batch_size)
    total = max(1, int(batches_per_second * duration))
    now = datetime.now(timezone.utc)
    payloads = [
        json.dumps(generate_batch(
            seed=seed * 1_000_003 + i, count=batch_size, scenario=scenario,
            created_at=now, difficulty=difficulty, private_key=private_key,
        ), ensure_ascii=False).encode("utf-8")
        for i in range(total)
    ]
    interval = 1.0 / batches_per_second
    results: list[tuple[int, float]] = []
    lock = threading.Lock()
    start = time.perf_counter()

    def worker(i: int) -> None:
        delay = start + i * interval - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
        outcome = _post(url, payloads[i], timeout)
        with lock:
            results.append(outcome)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(worker, range(total)))
    elapsed = time.perf_counter() - start
    latencies = sorted(lat for status, lat in results if 200 <= status < 300)
    by_status: dict[str, int] = {}
    for status, _ in results:
        by_status[str(status)] = by_status.get(str(status), 0) + 1
    accepted_events = len(latencies) * batch_size
    return {
        "tool": "hk2026_generator load",
        "url": url,
        "target_events_per_second": rate,
        "achieved_events_per_second": round(accepted_events / elapsed, 1) if elapsed else 0.0,
        "batch_size": batch_size,
        "batches_sent": total,
        "duration_seconds": round(elapsed, 3),
        "status_counts": by_status,
        "client_latency_ms": {
            "p50": round(_percentile(latencies, 0.50) * 1000, 2),
            "p95": round(_percentile(latencies, 0.95) * 1000, 2),
            "p99": round(_percentile(latencies, 0.99) * 1000, 2),
            "max": round((latencies[-1] if latencies else 0.0) * 1000, 2),
        },
        "note": "Latence client = réseau local + API. Le jury compare à hk_ingestion_seconds côté serveur.",
    }


def command_load(args: argparse.Namespace) -> int:
    if not args.private_key.exists():
        save_dev_keys(args.private_key.parent)
    print(f"Préparation des lots ({args.rate} évts/s pendant {args.duration} s)…", file=sys.stderr)
    report = run_load(
        url=args.url, rate=args.rate, duration=args.duration, batch_size=args.batch_size,
        seed=args.seed, scenario=args.scenario, difficulty=args.difficulty,
        workers=args.workers, timeout=args.timeout, private_key=load_private_key(args.private_key),
    )
    text = json.dumps(report, ensure_ascii=False, indent=2)
    print(text)
    if args.report:
        write_json(args.report, report)
    return 0 if report["status_counts"].get("0", 0) == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    setup = sub.add_parser("setup-keys", help="créer les clés publiques de développement")
    setup.add_argument("--output-dir", type=Path, default=DEFAULT_KEYS_DIR)
    setup.set_defaults(func=command_setup_keys)

    generate = sub.add_parser("generate", help="générer un lot signé")
    generate.add_argument("--seed", type=int, default=2026)
    generate.add_argument("--count", type=int, default=25)
    generate.add_argument("--scenario", choices=(*EVENT_TYPES, "mixed"), default="mixed")
    generate.add_argument("--created-at", default="now")
    generate.add_argument("--difficulty", type=int, choices=(6, 8), default=6)
    generate.add_argument("--private-key", type=Path, default=DEFAULT_KEYS_DIR / "dev-private.pem")
    generate.add_argument("--output", type=Path, default=Path("batch.json"))
    generate.set_defaults(func=command_generate)

    verify = sub.add_parser("verify", help="vérifier hash, signature et PoW")
    verify.add_argument("--file", type=Path, required=True)
    verify.set_defaults(func=command_verify)

    send = sub.add_parser("send", help="envoyer un lot vers l’API locale")
    send.add_argument("--file", type=Path, required=True)
    send.add_argument("--url", default="http://localhost:19443/ingest/batch")
    send.add_argument("--timeout", type=float, default=10.0)
    send.set_defaults(func=command_send)

    load = sub.add_parser("load", help="envoyer des lots frais à débit cible et mesurer p50/p95/p99 côté client")
    load.add_argument("--url", default="http://localhost:19443/ingest/batch")
    load.add_argument("--rate", type=int, default=2000, help="événements par seconde visés")
    load.add_argument("--duration", type=float, default=10.0, help="durée de l’envoi en secondes")
    load.add_argument("--batch-size", type=int, default=500)
    load.add_argument("--seed", type=int, default=2026)
    load.add_argument("--scenario", choices=(*EVENT_TYPES, "mixed"), default="mixed")
    load.add_argument("--difficulty", type=int, choices=(6, 8), default=8,
                      help="8 par défaut, comme le générateur officiel : toujours accepté")
    load.add_argument("--workers", type=int, default=32)
    load.add_argument("--timeout", type=float, default=10.0)
    load.add_argument("--private-key", type=Path, default=DEFAULT_KEYS_DIR / "dev-private.pem")
    load.add_argument("--report", type=Path, help="écrire aussi le rapport JSON dans ce fichier")
    load.set_defaults(func=command_load)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
