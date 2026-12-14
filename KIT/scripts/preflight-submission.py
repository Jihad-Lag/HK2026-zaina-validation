#!/usr/bin/env python3
"""Contrôle un rendu au démarrage ou avant remise, sans lancer ses conteneurs."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
VALIDATOR = ROOT / "validator-public" / "validate.py"
TODO_RE = re.compile(r"\b(?:TODO|À faire|à compléter|a compléter)\b", re.IGNORECASE)
PERSONAL_RE = re.compile(
    r"(?:[A-Za-z]:\\Users\\|/" + "home/|/" + "Users/|One" + "Drive)",
    re.IGNORECASE,
)
SECRET_NAMES = {"id_rsa", "id_ed25519"}  # .env est normal en local (ignoré par .gitignore) : ne pas l'archiver
SECRET_SUFFIXES = {".key", ".p12", ".pfx"}
TEXT_SUFFIXES = {".md", ".txt", ".py", ".sh", ".ps1", ".json", ".yml", ".yaml", ".example"}


@dataclass(frozen=True)
class Finding:
    check: str
    status: str
    detail: str


def under(root: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def scan(submission: Path, stage: str) -> list[Finding]:
    findings: list[Finding] = []
    unsafe: list[str] = []
    todos: list[str] = []
    personal: list[str] = []
    oversized: list[str] = []
    symlinks: list[str] = []
    for path in submission.rglob("*"):
        relative = path.relative_to(submission).as_posix()
        if path.is_symlink():
            if not under(submission, path):
                symlinks.append(relative)
            continue
        if not path.is_file():
            continue
        if path.name in SECRET_NAMES or path.suffix.lower() in SECRET_SUFFIXES or (
            "private" in path.name.lower() and path.suffix.lower() == ".pem"
        ):
            unsafe.append(relative)
        if path.stat().st_size > 100 * 1024 * 1024:
            oversized.append(relative)
        if relative.startswith(("vendor/", ".venv/")):
            continue
        if path.suffix.lower() in TEXT_SUFFIXES or path.name == "Dockerfile":
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if PERSONAL_RE.search(text):
                personal.append(relative)
            if stage == "final" and TODO_RE.search(text):
                todos.append(relative)
    findings.append(Finding("fichiers_secrets", "PASS" if not unsafe else "FAIL", str(unsafe[:20])))
    findings.append(Finding("liens_hors_rendu", "PASS" if not symlinks else "FAIL", str(symlinks[:20])))
    findings.append(Finding("chemins_personnels", "PASS" if not personal else "FAIL", str(personal[:20])))
    findings.append(Finding("fichiers_superieurs_100_mio", "PASS" if not oversized else "FAIL", str(oversized[:20])))
    if stage == "final":
        findings.append(Finding("marqueurs_inacheves", "PASS" if not todos else "FAIL", str(todos[:30])))
        preuves = submission / "PREUVES.md"
        text = preuves.read_text(encoding="utf-8") if preuves.is_file() else ""
        unchecked = text.count("- [ ]")
        findings.append(Finding(
            "preuves_cochees", "PASS" if text and unchecked == 0 else "FAIL",
            "PREUVES.md absent" if not text else f"{unchecked} point(s) à vérifier non coché(s)"))
    return findings


def run_validator(submission: Path, report_path: Path) -> tuple[int, list[Finding]]:
    command = [sys.executable, str(VALIDATOR), "--submission", str(submission), "--report", str(report_path)]
    process = subprocess.run(command, cwd=ROOT, env=os.environ.copy(), capture_output=True, text=True)
    detail = process.stdout.strip().splitlines()[-1] if process.stdout.strip() else process.stderr.strip()[-500:]
    return process.returncode, [Finding("validateur_public_structure", "PASS" if process.returncode == 0 else "FAIL", detail)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("submission", type=Path, help="racine du rendu d’équipe")
    parser.add_argument("--stage", choices=("start", "final"), default="start")
    parser.add_argument("--report", type=Path, help="rapport JSON ; par défaut PREFLIGHT_REPORT.json dans le dossier d'équipe")
    args = parser.parse_args()
    submission = args.submission.resolve()
    if not submission.is_dir():
        print(f"ERREUR: rendu absent: {submission}", file=sys.stderr)
        return 2
    report_path = (args.report or submission / "PREFLIGHT_REPORT.json").resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    validator_report = submission / "PUBLIC_VALIDATION_REPORT.json"
    _, findings = run_validator(submission, validator_report)
    findings.extend(scan(submission, args.stage))
    passed = all(item.status == "PASS" for item in findings)
    payload = {
        "format": "HK2026-PREFLIGHT/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "stage": args.stage,
        "submission": submission.name,
        "result": "PASS" if passed else "FAIL",
        "checks": [asdict(item) for item in findings],
        "notice": "Le préflight public ne remplace pas les scénarios privés du jury.",
    }
    report_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for item in findings:
        print(f"[{item.status}] {item.check}: {item.detail}")
    print(f"Rapport: {report_path}")
    print(f"Résultat préflight {args.stage}: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
