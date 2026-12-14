#!/usr/bin/env python3
"""Vérifie les prérequis locaux sans modifier Docker ni le système."""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


GIB = 1024 ** 3


@dataclass
class Check:
    name: str
    passed: bool
    detail: str


def command_output(command: list[str]) -> tuple[bool, str]:
    try:
        result = subprocess.run(command, text=True, capture_output=True, encoding="utf-8", errors="replace", timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    output = (result.stdout or result.stderr or "").strip().replace("\n", " ")
    return result.returncode == 0, output


def total_memory_bytes() -> int | None:
    if os.name == "nt":
        class MemoryStatus(ctypes.Structure):
            _fields_ = [
                ("length", ctypes.c_ulong), ("memory_load", ctypes.c_ulong),
                ("total_phys", ctypes.c_ulonglong), ("avail_phys", ctypes.c_ulonglong),
                ("total_page", ctypes.c_ulonglong), ("avail_page", ctypes.c_ulonglong),
                ("total_virtual", ctypes.c_ulonglong), ("avail_virtual", ctypes.c_ulonglong),
                ("avail_extended_virtual", ctypes.c_ulonglong),
            ]
        status = MemoryStatus()
        status.length = ctypes.sizeof(MemoryStatus)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.total_phys)
        return None
    try:
        return int(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES"))
    except (AttributeError, OSError, ValueError):
        return None


def main() -> int:
    checks: list[Check] = []
    python_ok = sys.version_info >= (3, 11)
    checks.append(Check("Python", python_ok, sys.version.split()[0] + " (minimum 3.11)"))

    cpu = os.cpu_count() or 0
    checks.append(Check("CPU", cpu >= 4, f"{cpu} CPU logique(s), minimum 4"))

    memory = total_memory_bytes()
    memory_detail = "inconnu" if memory is None else f"{memory / GIB:.1f} Gio, minimum 6"
    checks.append(Check("Mémoire", memory is not None and memory >= 6 * GIB, memory_detail))

    disk = shutil.disk_usage(ROOT).free
    checks.append(Check("Disque libre", disk >= 25 * GIB, f"{disk / GIB:.1f} Gio, minimum 25"))

    docker_path = shutil.which("docker")
    checks.append(Check("Docker CLI", docker_path is not None, docker_path or "introuvable"))
    if docker_path:
        ok, version = command_output([docker_path, "version", "--format", "{{.Server.Version}}"])
        checks.append(Check("Docker Engine", ok, version or "daemon indisponible"))
        ok, compose = command_output([docker_path, "compose", "version", "--short"])
        checks.append(Check("Docker Compose", ok, compose or "plugin indisponible"))
        ok, platform = command_output([docker_path, "info", "--format", "{{.OSType}}/{{.Architecture}}"])
        normalized = platform.lower()
        platform_ok = ok and normalized.startswith("linux/") and ("amd64" in normalized or "x86_64" in normalized)
        checks.append(Check("Plateforme Docker", platform_ok, platform or "inconnue; attendu linux/amd64"))

    for check in checks:
        print(f"[{'PASS' if check.passed else 'FAIL'}] {check.name}: {check.detail}")
    failures = [check for check in checks if not check.passed]
    if failures:
        print(f"FAIL: {len(failures)} prérequis non satisfait(s)")
        return 1
    print("PASS: poste prêt pour le kit participant HK 2026")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

