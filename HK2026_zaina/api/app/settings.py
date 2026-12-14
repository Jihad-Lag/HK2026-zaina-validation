"""Configuration HK 2026.

Les noms et seules valeurs dynamiques viennent de .env.example. Aucune clé,
aucun port, aucune valeur du jury n'est codée en dur ici.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

# Limites internes (pas des variables du jury).
MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_EVENTS = 500
EXPORT_PAGE_MAX = 100
EXPORT_TOTAL_MAX = 1000
SPOOL_DIR = "/var/lib/hk2026/spool"


@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(
        default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").strip().lower()
    )
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_name: str = field(default_factory=lambda: os.environ.get("HK_DB_NAME", "hk2026"))
    db_user: str = field(default_factory=lambda: os.environ.get("HK_DB_USER", "hk2026"))
    db_password: str = field(default_factory=lambda: os.environ.get("HK_DB_PASSWORD", ""))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(
        default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10"))
    )
    team_slug: str = field(default_factory=lambda: os.environ.get("HK_TEAM_SLUG", "inconnue"))

    @property
    def db_dsn(self) -> str:
        return (
            f"host=hot dbname={self.db_name} user={self.db_user} "
            f"password={self.db_password}"
        )
