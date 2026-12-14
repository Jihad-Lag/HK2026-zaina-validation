#!/usr/bin/env python3
"""Prépare la remise : une archive ZIP propre de votre dossier d'équipe et son empreinte SHA-256.

    python KIT/scripts/remettre.py ../HK2026_mon-equipe

Écrit, à côté du dossier d'équipe :
  HK2026_mon-equipe.zip      sans .env, .venv/, caches, données locales ni clés privées
  HK2026_mon-equipe.sha256   « <sha256>  HK2026_mon-equipe.zip » : à envoyer séparément (voir REGLEMENT.md)
Lancez d'abord : python KIT/scripts/preflight-submission.py ../HK2026_mon-equipe --stage final
"""

from __future__ import annotations

import hashlib
import sys
import zipfile
from pathlib import Path

EXCLUDED_PARTS = {".venv", "__pycache__", ".pytest_cache", ".git", "data", "tmp"}
EXCLUDED_NAMES = {".env", "id_rsa", "id_ed25519"}
EXCLUDED_SUFFIXES = {".pyc", ".key", ".p12", ".pfx", ".log"}
FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def keep(path: Path, root: Path) -> bool:
    relative = path.relative_to(root)
    if set(relative.parts) & EXCLUDED_PARTS or path.name in EXCLUDED_NAMES or path.suffix.lower() in EXCLUDED_SUFFIXES:
        return False
    return not ("private" in path.name.lower() and path.suffix.lower() == ".pem")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    root = Path(sys.argv[1]).resolve()
    if not (root / "docker-compose.yml").is_file():
        print(f"ERREUR : {root} n'est pas un dossier d'équipe (docker-compose.yml absent)")
        return 2
    archive = root.parent / f"{root.name}.zip"
    if archive.exists():
        print(f"ERREUR : {archive} existe déjà ; supprimez-le si vous voulez le refaire")
        return 2
    files = sorted((p for p in root.rglob("*") if p.is_file() and not p.is_symlink() and keep(p, root)),
                   key=lambda p: p.relative_to(root).as_posix())
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in files:
            info = zipfile.ZipInfo(f"{root.name}/{path.relative_to(root).as_posix()}", FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, path.read_bytes())
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    sums = root.parent / f"{root.name}.sha256"
    sums.write_text(f"{digest}  {archive.name}\n", encoding="utf-8", newline="\n")
    print(f"Archive : {archive} ({len(files)} fichiers, {archive.stat().st_size // 1024} Kio)")
    print(f"SHA-256 : {digest}")
    print("Déposez l'archive et envoyez l'empreinte séparément (REGLEMENT.md, « Remise »).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
