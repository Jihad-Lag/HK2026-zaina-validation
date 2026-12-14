#!/usr/bin/env python3
"""Vérifie que votre copie du dossier « Phase 1 HK_2026 » est complète et intacte.

    python KIT/scripts/verify-kit.py

Compare chaque fichier à SHA256SUMS.txt (à la racine du dossier). Sans dépendance externe.
Les dossiers créés en local (.venv, __pycache__, KIT/offline-images/bundle, clés DEV) sont ignorés.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUMS = ROOT / "SHA256SUMS.txt"
IGNORED_DIRS = {".venv", "__pycache__", ".pytest_cache", ".git"}
IGNORED_PREFIXES = ("KIT/offline-images/bundle/", "KIT/generator-dev/keys/")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def tracked(root: Path) -> set[str]:
    names = set()
    for path in root.rglob("*"):
        if not path.is_file() or any(part in IGNORED_DIRS for part in path.parts) or path.suffix == ".pyc":
            continue
        name = path.relative_to(root).as_posix()
        if name != "SHA256SUMS.txt" and not name.startswith(IGNORED_PREFIXES):
            names.add(name)
    return names


def main() -> int:
    if not SUMS.is_file():
        print("FAIL: SHA256SUMS.txt absent : demandez une nouvelle copie à l'organisation")
        return 2
    expected: dict[str, str] = {}
    for line in SUMS.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, _, name = line.partition("  ")
            expected[name.strip()] = digest.strip()
    actual = tracked(ROOT)
    failures = [f"absent : {name}" for name in sorted(set(expected) - actual)]
    failures += [f"en trop : {name}" for name in sorted(actual - set(expected))]
    for name in sorted(set(expected) & actual):
        if sha256(ROOT / name) != expected[name]:
            failures.append(f"modifié : {name}")
    if failures:
        print(f"FAIL : copie modifiée ou incomplète ({len(failures)} écart(s))")
        for failure in failures[:50]:
            print(" -", failure)
        return 1
    print(f"PASS : {len(expected)} fichiers intacts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
