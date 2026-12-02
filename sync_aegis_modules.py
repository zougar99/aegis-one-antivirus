# -*- coding: utf-8 -*-
"""
Copie le noyau partagé (modules .py + config/) depuis un clone de dev vers ce dépôt.

Résolution de la source (ordre) :
  1. Variable d'environnement AEGIS_SYNC_SOURCE
  2. Option --source
  3. Si la destination est Antivirus-AI-Scanner : dossier voisin Aegis-One-Windows
  4. Dossier voisin nommé Aegis-One-Core (contient boot_guard.py)
  5. Premier dossier voisin (hors Firefox-Extensions / ce dépôt) qui contient
     boot_guard.py et MASTER_ANTIVIRUS.py

  py -3 sync_aegis_modules.py
  py -3 sync_aegis_modules.py --keep-secrets
  py -3 sync_aegis_modules.py --source "D:\\chemin\\vers\\clone-dev"
  py -3 sync_aegis_modules.py --dest "..\\Antivirus-AI-Scanner" --full --keep-secrets
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

PY_NAMES = (
    "boot_guard.py",
    "brand.py",
    "build.py",
    "license_manager.py",
    "MASTER_ANTIVIRUS.py",
    "maximum_protection.py",
    "sandbox_analyzer.py",
    "settings_panel.py",
    "telegram_bot_integration.py",
    "update_manager.py",
    "release_pipeline.py",
)

KEEP_LOCAL = frozenset({"telegram_bot.json", ".env"})

_SKIP_DIR_NAMES = frozenset(
    {
        "Firefox-Extensions",
        ".git",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
    }
)

# Ne pas copier ces scripts (outil local / qualité dev).
_EXCLUDE_PY_FULL = frozenset(
    {
        "dev_quality_gate.py",
        "render_aegis_icons.py",
    }
)

# Dossiers optionnels à recopier en --full (extension, sons, etc.)
_EXTRA_SYNC_DIRS = ("browser_extension", "sounds", "assets")

_OPTIONAL_ROOT_FILES = (
    "threat_database.json",
    "notify.vbs",
    "aegis_one.ico",
    "app_icon.ico",
    "aegis_one.png",
    "app_icon.png",
)

_OPTIONAL_BAT = (
    "run.bat",
    "START_ANTIVIRUS.bat",
    "uninstall.bat",
    "install_app.bat",
    "build_and_install.bat",
    "INSTALL_SERVICE.bat",
)


def _resolve_source(dest_root: Path, explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit.resolve() if explicit.is_dir() else None

    env = os.environ.get("AEGIS_SYNC_SOURCE", "").strip()
    if env:
        p = Path(env).expanduser().resolve()
        return p if p.is_dir() else None

    parent = dest_root.parent

    # Clone léger à côté : tirer depuis Aegis-One-Windows
    if dest_root.name == "Antivirus-AI-Scanner":
        aow = (parent / "Aegis-One-Windows").resolve()
        if aow.is_dir() and (aow / "MASTER_ANTIVIRUS.py").is_file():
            return aow

    core = (parent / "Aegis-One-Core").resolve()
    if core.is_dir() and (core / "boot_guard.py").is_file():
        return core

    for c in sorted(parent.iterdir(), key=lambda x: x.name.lower()):
        if not c.is_dir():
            continue
        try:
            if c.resolve() == dest_root.resolve():
                continue
        except OSError:
            continue
        if c.name in _SKIP_DIR_NAMES:
            continue
        # Ne pas utiliser le clone minimal comme source quand on met à jour Aegis-One-Windows
        if dest_root.name == "Aegis-One-Windows" and c.name == "Antivirus-AI-Scanner":
            continue
        if (c / "boot_guard.py").is_file() and (c / "MASTER_ANTIVIRUS.py").is_file():
            return c.resolve()

    return None


def _sync_extra_dirs(src_root: Path, dest_root: Path, n: list[int]) -> None:
    for dname in _EXTRA_SYNC_DIRS:
        src = src_root / dname
        if not src.is_dir():
            continue
        dst = dest_root / dname
        shutil.copytree(src, dst, dirs_exist_ok=True)
        print(f"  [+] {dname}/")
        n[0] += 1


def _sync_optional_root_files(src_root: Path, dest_root: Path, n: list[int]) -> None:
    for name in _OPTIONAL_ROOT_FILES:
        sp = src_root / name
        if sp.is_file():
            shutil.copy2(sp, dest_root / name)
            print(f"  [+] {name}")
            n[0] += 1
    for name in _OPTIONAL_BAT:
        sp = src_root / name
        if sp.is_file():
            shutil.copy2(sp, dest_root / name)
            print(f"  [+] {name}")
            n[0] += 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sync config/ + modules Python depuis un clone de dev vers Aegis-One-Windows"
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=None,
        help="Racine du clone (défaut: AEGIS_SYNC_SOURCE, puis découverte automatique)",
    )
    parser.add_argument(
        "--dest",
        type=Path,
        default=None,
        help="Racine Aegis-One-Windows (défaut: dossier de ce script)",
    )
    parser.add_argument(
        "--keep-secrets",
        action="store_true",
        help="Ne pas écraser config/telegram_bot.json ni config/.env s'ils existent déjà",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Copier tous les .py du socle (sauf outils dev), config/, browser_extension/, sons, bâtis, etc.",
    )
    args = parser.parse_args()

    dest_root = (args.dest or Path(__file__).resolve().parent).resolve()
    src_root = _resolve_source(dest_root, args.source)

    if src_root is None:
        print(
            "[!] Source introuvable. Définis AEGIS_SYNC_SOURCE, ou passe --source, "
            "ou place un clone à côté (ex. Aegis-One-Core) contenant boot_guard.py.",
            file=sys.stderr,
        )
        return 2

    print(f"[*] Source: {src_root}")
    print(f"[*] Dest:   {dest_root}")
    if args.full:
        print("[*] Mode: --full\n")
    else:
        print()

    missing_py: list[str] = []
    n_count = [0]

    if args.full:
        copied = 0
        for sp in sorted(src_root.glob("*.py")):
            if sp.name in _EXCLUDE_PY_FULL:
                print(f"  [-] skip {sp.name}")
                continue
            shutil.copy2(sp, dest_root / sp.name)
            print(f"  [+] {sp.name}")
            copied += 1
            n_count[0] += 1
        if copied == 0:
            print("[!] Aucun .py copié depuis la source.", file=sys.stderr)
            return 1
    else:
        for name in PY_NAMES:
            sp = src_root / name
            if not sp.is_file():
                missing_py.append(str(sp))
                continue
            shutil.copy2(sp, dest_root / name)
            print(f"  [+] {name}")
            n_count[0] += 1

    cfg_src = src_root / "config"
    cfg_dst = dest_root / "config"
    if cfg_src.is_dir():
        cfg_dst.mkdir(parents=True, exist_ok=True)
        for p in sorted(cfg_src.iterdir()):
            if p.is_file():
                if args.keep_secrets and p.name in KEEP_LOCAL and (cfg_dst / p.name).is_file():
                    print(f"  [-] skip (keep-secrets) config/{p.name}")
                    continue
                shutil.copy2(p, cfg_dst / p.name)
                print(f"  [+] config/{p.name}")
                n_count[0] += 1
            elif p.is_dir():
                tgt = cfg_dst / p.name
                shutil.copytree(p, tgt, dirs_exist_ok=True)
                print(f"  [+] config/{p.name}/")
                n_count[0] += 1
    else:
        print("  [!] Pas de dossier config/ dans la source", file=sys.stderr)

    if args.full:
        _sync_extra_dirs(src_root, dest_root, n_count)
        _sync_optional_root_files(src_root, dest_root, n_count)

    if missing_py:
        print("\n[!] Fichiers .py manquants dans la source:", file=sys.stderr)
        for m in missing_py:
            print(f"    {m}", file=sys.stderr)
        return 1

    print(f"\n[i] OK — {n_count[0]} éléments synchronisés.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
