#!/usr/bin/env python3
"""Validateur public local du kit et des rendus HK 2026."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


HERE = Path(__file__).resolve().parent
KIT_ROOT = HERE.parent
REQUIRED_ROLES = {"gateway", "hot", "warm-n1", "cold-n2", "cold-n3"}
REQUIRED_PATHS = (
    "README.md", "PREUVES.md", "docker-compose.yml", ".env.example",
    "api/Dockerfile", "api/requirements.txt", "api/app/main.py", "db/migrations",
    "monitoring/prometheus/prometheus.yml", "monitoring/grafana/provisioning",
    "monitoring/grafana/dashboards", "monitoring/grafana/jury", "monitoring/exporters",
    "vendor/wheels",
)
# Ports publiés autorisés : l'API (rôle gateway, port 8080) et Grafana (rôle grafana, port 3000).
ALLOWED_PUBLISHED = {"gateway": "8080", "grafana": "3000"}


@dataclass
class Check:
    name: str
    status: str
    detail: str


class Report:
    def __init__(self, mode: str, target: Path):
        self.mode = mode
        self.target = target
        self.checks: list[Check] = []

    def add(self, name: str, passed: bool, detail: str) -> None:
        self.checks.append(Check(name, "PASS" if passed else "FAIL", detail))

    @property
    def passed(self) -> bool:
        return all(item.status == "PASS" for item in self.checks)

    def payload(self) -> dict[str, Any]:
        return {
            "validator": "HK2026-PUBLIC-VALIDATOR/1.0.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "mode": self.mode,
            "target": self.target.name,
            "result": "PASS" if self.passed else "FAIL",
            "summary": {
                "passed": sum(c.status == "PASS" for c in self.checks),
                "failed": sum(c.status == "FAIL" for c in self.checks),
                "total": len(self.checks),
            },
            "checks": [asdict(item) for item in self.checks],
            "notice": "Un PASS public ne garantit pas un PASS aux scénarios privés du jury.",
        }


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def leading_zero_bits(digest: bytes) -> int:
    count = 0
    for byte in digest:
        if byte == 0:
            count += 8
        else:
            count += 8 - byte.bit_length()
            break
    return count


def check_crypto(batch: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    canonical = canonical_json(batch["logs"])
    if hashlib.sha256(canonical).hexdigest() != batch.get("payload_hash"):
        errors.append("hash")
    digest = hashlib.sha256(
        f"{batch['pow_challenge']}:{batch['payload_hash']}:{batch['pow_nonce']}".encode()
    ).digest()
    if leading_zero_bits(digest) < batch["pow_difficulty"]:
        errors.append("pow")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        key = serialization.load_der_public_key(base64.b64decode(batch["public_key"], validate=True))
        key.verify(base64.b64decode(batch["signature"], validate=True), canonical, ec.ECDSA(hashes.SHA256()))
    except ImportError:
        errors.append("cryptography_absent")
    except (InvalidSignature, ValueError, TypeError):
        errors.append("signature")
    return errors


def recompute_merkle(events: list[dict[str, Any]]) -> str:
    nodes = [hashlib.sha256(canonical_json(event)).digest() for event in events]
    while len(nodes) > 1:
        if len(nodes) % 2:
            nodes.append(nodes[-1])
        nodes = [hashlib.sha256(nodes[i] + nodes[i + 1]).digest() for i in range(0, len(nodes), 2)]
    return nodes[0].hex()


def self_test(report: Report) -> None:
    contract_dir = KIT_ROOT / "contracts"
    contract_files = sorted(contract_dir.glob("*.schema.json"))
    try:
        schemas = [load_json(path) for path in contract_files]
        valid = len(schemas) == 5 and all(schema.get("$schema", "").endswith("2020-12/schema") for schema in schemas)
        report.add("contracts_json_schema", valid, f"{len(schemas)} schémas JSON lisibles")
    except Exception as exc:
        report.add("contracts_json_schema", False, str(exc))

    manifest_path = KIT_ROOT / "sample-corpus" / "manifest.json"
    try:
        manifest = load_json(manifest_path)
        missing = [case["file"] for case in manifest["cases"] if not (manifest_path.parent / case["file"]).is_file()]
        report.add("sample_corpus_manifest", not missing and len(manifest["cases"]) == 8, f"8 cas; absents={missing}")
    except Exception as exc:
        report.add("sample_corpus_manifest", False, str(exc))

    for filename, expected_errors in {
        "01-normal-batch.json": set(),
        "02-mixed-security-batch.json": set(),
        "03-secret-leak-batch.json": set(),
        "04-invalid-signature-batch.json": {"signature"},
        "05-replay-first.json": set(),
        "06-replay-copy.json": set(),
        "07-insufficient-pow-batch.json": {"pow"},
        "08-clock-skew-future.json": set(),
    }.items():
        try:
            errors = set(check_crypto(load_json(KIT_ROOT / "sample-corpus" / filename)))
            report.add(f"corpus:{filename}", errors == expected_errors, f"erreurs cryptographiques={sorted(errors)}")
        except Exception as exc:
            report.add(f"corpus:{filename}", False, str(exc))

    try:
        vector = load_json(KIT_ROOT / "test-vectors" / "canonicalization.json")
        actual = canonical_json(vector["input"])
        passed = actual.hex() == vector["canonical_hex"] and hashlib.sha256(actual).hexdigest() == vector["payload_hash"]
        report.add("vector_canonicalization", passed, vector["payload_hash"])
    except Exception as exc:
        report.add("vector_canonicalization", False, str(exc))

    try:
        vector = load_json(KIT_ROOT / "test-vectors" / "pow.json")
        checks = []
        for level in (6, 8):
            item = vector[f"valid_{level}_bits"]
            digest = hashlib.sha256(f"{vector['challenge']}:{vector['payload_hash']}:{item['nonce']}".encode()).digest()
            checks.append(digest.hex() == item["digest_hex"] and leading_zero_bits(digest) >= level)
        invalid = vector["invalid_6_bits"]
        invalid_digest = hashlib.sha256(
            f"{vector['challenge']}:{vector['payload_hash']}:{invalid['nonce']}".encode()
        ).digest()
        checks.append(leading_zero_bits(invalid_digest) < 6)
        report.add("vector_pow", all(checks), "niveaux 6/8 valides et témoin invalide")
    except Exception as exc:
        report.add("vector_pow", False, str(exc))

    try:
        vector = load_json(KIT_ROOT / "test-vectors" / "merkle.json")
        actual_root = recompute_merkle(vector["events"])
        report.add("vector_merkle", actual_root == vector["root_hex"], actual_root)
    except Exception as exc:
        report.add("vector_merkle", False, str(exc))

    try:
        vector = load_json(KIT_ROOT / "test-vectors" / "custody.json")
        concatenated = ":".join(str(vector["fields"][name]) for name in vector["field_order"])
        digest = hashlib.sha256(concatenated.encode()).hexdigest()
        report.add("vector_custody", concatenated == vector["concatenated_utf8"] and digest == vector["current_hash"], digest)
    except Exception as exc:
        report.add("vector_custody", False, str(exc))

    expected_metrics = [line.strip() for line in (contract_dir / "metrics-required.txt").read_text(encoding="utf-8").splitlines() if line.strip()]
    report.add("metrics_contract", len(expected_metrics) == 14 and len(set(expected_metrics)) == 14, f"{len(expected_metrics)} noms uniques")
    dashboard_metrics = read_names(contract_dir / "metrics-dashboard.txt")
    report.add(
        "metrics_dashboard_contract",
        len(dashboard_metrics) == 15 and len(set(dashboard_metrics)) == 15 and not set(dashboard_metrics) & set(expected_metrics),
        f"{len(dashboard_metrics)} noms uniques",
    )


def read_names(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def normalize_labels(service: dict[str, Any]) -> dict[str, str]:
    labels = service.get("labels", {})
    if isinstance(labels, dict):
        return {str(k): str(v) for k, v in labels.items()}
    result: dict[str, str] = {}
    for item in labels or []:
        key, _, value = str(item).partition("=")
        result[key] = value
    return result


def check_compose(report: Report, submission: Path) -> None:
    compose = submission / "docker-compose.yml"
    env = os.environ.copy()
    env.setdefault("HK_PUBLIC_PORT", "19443")
    placeholders = {
        "HK_GENERATOR_PUBLIC_KEY_B64": "PUBLIC_DEV_PLACEHOLDER",
        "HK_GENERATOR_KEY_FINGERPRINT": "0" * 64,
        "HK_JURY_TOKEN": "LOCAL_VALIDATOR_PLACEHOLDER",
    }
    for key, value in placeholders.items():
        env.setdefault(key, value)
    try:
        process = subprocess.run(
            ["docker", "compose", "-f", str(compose), "config", "--format", "json"],
            cwd=submission, env=env, capture_output=True, text=True, timeout=45,
        )
        if process.returncode != 0:
            report.add("docker_compose_config", False, process.stderr.strip()[-1000:])
            return
        config = json.loads(process.stdout)
        report.add("docker_compose_config", True, f"{len(config.get('services', {}))} services")
    except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        report.add("docker_compose_config", False, str(exc))
        return

    role_services: dict[str, list[str]] = {role: [] for role in REQUIRED_ROLES}
    published: list[tuple[str, Any, Any]] = []
    service_roles: dict[str, str | None] = {}
    for name, service in config.get("services", {}).items():
        role = normalize_labels(service).get("hk2026.role")
        service_roles[name] = role
        if role in role_services:
            role_services[role].append(name)
        for port in service.get("ports", []) or []:
            if isinstance(port, dict):
                published.append((name, port.get("published"), port.get("target")))
            else:
                published.append((name, str(port), "unknown"))
    exact_roles = all(len(names) == 1 for names in role_services.values())
    report.add("compose_five_unique_roles", exact_roles, json.dumps(role_services, ensure_ascii=False))
    ports_ok = bool(published) and all(
        ALLOWED_PUBLISHED.get(service_roles.get(name) or "") == str(target) for name, _, target in published
    ) and any(service_roles.get(name) == "gateway" for name, _, _ in published)
    report.add("compose_published_ports", ports_ok, str(published))


def check_structure(report: Report, submission: Path) -> None:
    missing = [relative for relative in REQUIRED_PATHS if not (submission / relative).exists()]
    report.add("required_structure", not missing, "complet" if not missing else "absents: " + ", ".join(missing))
    env_path = submission / ".env.example"
    if env_path.is_file():
        content = env_path.read_text(encoding="utf-8", errors="replace")
        required_vars = {"HK_PUBLIC_PORT", "HK_GENERATOR_PUBLIC_KEY_B64", "HK_GENERATOR_KEY_FINGERPRINT", "HK_JURY_TOKEN"}
        missing_vars = sorted(name for name in required_vars if not re.search(rf"(?m)^\s*{re.escape(name)}\s*=", content))
        report.add("env_contract", not missing_vars, "variables absentes: " + str(missing_vars))
    else:
        report.add("env_contract", False, ".env.example absent")

    forbidden_files = []
    for path in submission.rglob("*"):
        if path.is_file() and (path.suffix.lower() in {".key", ".p12", ".pfx"} or "private" in path.name.lower() and path.suffix.lower() == ".pem"):
            forbidden_files.append(str(path.relative_to(submission)))
    report.add("no_obvious_secret_files", not forbidden_files, str(forbidden_files[:20]))


def fetch(base_url: str, route: str, *, token: str | None = None) -> tuple[int, bytes, str]:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(base_url.rstrip("/") + route, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read(), response.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), exc.headers.get("Content-Type", "")


def live_checks(report: Report, base_url: str, jury_token: str | None) -> None:
    try:
        status, body, _ = fetch(base_url, "/health")
        payload = json.loads(body)
        valid = status in (200, 503) and payload.get("status") in {"healthy", "degraded", "unhealthy"}
        deps = payload.get("dependencies", {})
        valid = valid and all(name in deps for name in ("hot", "n1", "n2", "n3"))
        report.add("live_health", valid, f"HTTP {status}; status={payload.get('status')}")
    except Exception as exc:
        report.add("live_health", False, str(exc))

    try:
        status, body, _ = fetch(base_url, "/metrics")
        metrics = body.decode("utf-8", errors="replace")
        required = [line.strip() for line in (KIT_ROOT / "contracts" / "metrics-required.txt").read_text(encoding="utf-8").splitlines() if line.strip()]
        missing = [name for name in required if not re.search(rf"(?m)^(?:#\s+(?:HELP|TYPE)\s+)?{re.escape(name)}(?:\{{|\s)", metrics)]
        report.add("live_metrics", status == 200 and not missing, f"HTTP {status}; absentes={missing}")
        dashboard = read_names(KIT_ROOT / "contracts" / "metrics-dashboard.txt")
        missing = [name for name in dashboard if not re.search(rf"(?m)^(?:#\s+(?:HELP|TYPE)\s+)?{re.escape(name)}(?:\{{|\s)", metrics)]
        report.add("live_metrics_dashboard", status == 200 and not missing, f"HTTP {status}; absentes={missing}")
    except Exception as exc:
        report.add("live_metrics", False, str(exc))

    try:
        status, body, _ = fetch(base_url, "/storage/status", token=jury_token)
        payload = json.loads(body)
        nodes = payload.get("nodes", {})
        valid = status == 200 and all(name in nodes for name in ("n1", "n2", "n3"))
        report.add("live_storage_status", valid, f"HTTP {status}; nodes={sorted(nodes)}")
    except Exception as exc:
        report.add("live_storage_status", False, str(exc))

    try:
        status, body, _ = fetch(base_url, "/integrity/status", token=jury_token)
        payload = json.loads(body)
        report.add("live_integrity_status", status == 200 and isinstance(payload, dict), f"HTTP {status}")
    except Exception as exc:
        report.add("live_integrity_status", False, str(exc))


def print_report(report: Report) -> None:
    for item in report.checks:
        print(f"[{item.status}] {item.name}: {item.detail}")
    print(f"\nRésultat public: {'PASS' if report.passed else 'FAIL'}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true", help="vérifier les ressources distribuées")
    mode.add_argument("--submission", type=Path, help="racine du rendu participant")
    parser.add_argument("--base-url", help="URL locale pour les tests en fonctionnement")
    parser.add_argument("--jury-token", default=os.getenv("HK_JURY_TOKEN"), help="token local, jamais écrit dans le rapport")
    parser.add_argument("--report", type=Path, help="chemin JSON de sortie")
    args = parser.parse_args()

    if args.self_test:
        report = Report("kit-self-test", KIT_ROOT)
        self_test(report)
        output = args.report
    else:
        submission = args.submission.resolve()
        report = Report("submission", submission)
        check_structure(report, submission)
        if (submission / "docker-compose.yml").is_file():
            check_compose(report, submission)
        else:
            report.add("docker_compose_config", False, "docker-compose.yml absent")
        if args.base_url:
            live_checks(report, args.base_url, args.jury_token)
        output = args.report or submission / "PUBLIC_VALIDATION_REPORT.json"

    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report.payload(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"Rapport: {output}")
    print_report(report)
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
