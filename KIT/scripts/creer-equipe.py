#!/usr/bin/env python3
"""Crée le dossier de votre équipe à partir du socle, À CÔTÉ du kit (jamais dedans).

    python KIT/scripts/creer-equipe.py --team mon-equipe

Résultat : ../HK2026_mon-equipe/ contenant le socle prêt à démarrer, et un fichier .env
local avec des secrets aléatoires et la clé publique DEV (déjà remplie).
"""

from __future__ import annotations

import argparse
import re
import secrets
import shutil
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
SOCLE = KIT / "socle"
TEAM_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$")
TEXT_SUFFIXES = {".md", ".yml", ".yaml", ".example", ".txt", ".json"}


def create(team: str, parent: Path) -> Path:
    if not TEAM_RE.fullmatch(team):
        raise ValueError("nom attendu : 3 à 40 caractères, minuscules, chiffres ou tirets")
    target = (parent / f"HK2026_{team}").resolve()
    if KIT.parent.resolve() in (target, *target.parents):
        raise ValueError("le dossier d'équipe doit être à côté du kit, pas dedans")
    if target.exists():
        raise FileExistsError(f"existe déjà : {target}")
    shutil.copytree(SOCLE, target, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for path in target.rglob("*"):
        if path.is_file() and path.suffix.lower() in TEXT_SUFFIXES and not path.is_relative_to(target / "vendor"):
            text = path.read_text(encoding="utf-8")
            if "{{TEAM_SLUG}}" in text:
                path.write_text(text.replace("{{TEAM_SLUG}}", team), encoding="utf-8", newline="\n")
    env_lines = []
    for line in (target / ".env.example").read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep and value.startswith("change-me"):
            line = f"{key}={secrets.token_hex(24)}"
        env_lines.append(line)
    (target / ".env").write_text("\n".join(env_lines) + "\n", encoding="utf-8", newline="\n")
    return target


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--team", required=True, help="identifiant de l'équipe, par exemple aurora")
    parser.add_argument("--parent", type=Path, default=KIT.parents[1], help="dossier qui contiendra le dossier d'équipe")
    args = parser.parse_args()
    try:
        target = create(args.team, args.parent)
    except (ValueError, FileExistsError, OSError) as exc:
        print(f"ERREUR : {exc}", file=sys.stderr)
        return 2
    print(f"Créé : {target}")
    print("Ensuite :")
    print(f"  cd \"{target}\"")
    print("  docker compose build --pull=false")
    print("  docker compose up -d --pull never")
    return 0


if __name__ == "__main__":
    sys.exit(main())
