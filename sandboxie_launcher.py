# -*- coding: utf-8 -*-
"""
Lancement optionnel des outils via Sandboxie (Sandboxie-Plus / Sandboxie Classic).

Syntaxe typique : Start.exe /box:DefaultBox <commande> [args]
"""

from __future__ import annotations

import os
import shutil
import sys
from typing import Any, Dict, List, Optional


def _program_files() -> List[str]:
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    return [pf, pf86]


def find_start_exe(configured: str = "") -> Optional[str]:
    """Chemin vers Start.exe : config utilisateur, puis emplacements connus."""
    c = (configured or "").strip().strip('"')
    if c and os.path.isfile(c):
        return os.path.abspath(c)
    names = ("Sandboxie-Plus", "Sandboxie")
    for base in _program_files():
        for n in names:
            p = os.path.join(base, n, "Start.exe")
            if os.path.isfile(p):
                return p
    return None


def find_sandman_exe(configured_start: str = "") -> Optional[str]:
    """Interface Sandboxie-Plus (gestion des bacs), à côté de Start.exe."""
    start = find_start_exe(configured_start)
    if not start:
        return None
    sm = os.path.join(os.path.dirname(start), "SandMan.exe")
    return sm if os.path.isfile(sm) else None


def build_tool_example_command(
    project_root: str,
    *,
    box: str = "DefaultBox",
    module_name: str = "update_manager",
    configured_start: str = "",
) -> str:
    """Exemple de ligne pour lancer un module dans un bac (presse-papiers)."""
    start = find_start_exe(configured_start)
    if not start:
        return ""
    box = (box or "DefaultBox").strip() or "DefaultBox"
    if getattr(sys, "frozen", False):
        return f'"{start}" /box:{box} "{sys.executable}" -m {module_name}'
    script = os.path.join(os.path.abspath(project_root), f"{module_name}.py")
    py = shutil.which("py")
    if py:
        return f'"{start}" /box:{box} "{py}" -3 "{script}"'
    return f'"{start}" /box:{box} "{sys.executable}" "{script}"'


def maybe_wrap_with_sandboxie(
    cmd: List[str],
    *,
    cfg: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """
    Si la config active le bac à sable et que Start.exe existe,
    préfixe la commande avec Start.exe /box:<nom>.
    """
    try:
        from config import load_config

        c = cfg if cfg is not None else load_config()
    except Exception:
        return cmd

    if not c.get("sandboxie_launch_tools"):
        return cmd

    start = find_start_exe(str(c.get("sandboxie_start_exe") or ""))
    if not start:
        return cmd

    box = (c.get("sandboxie_box") or "DefaultBox").strip() or "DefaultBox"
    if not box:
        box = "DefaultBox"

    return [start, f"/box:{box}"] + list(cmd)


def status_line(configured: str = "") -> str:
    """Texte court pour l’UI (détecté / absent)."""
    p = find_start_exe(configured)
    if p:
        return f"Sandboxie Start.exe : {p}"
    return (
        "Sandboxie Start.exe introuvable. Installez Sandboxie-Plus "
        "(https://sandboxie-plus.com) ou renseignez « sandboxie_start_exe » dans la config."
    )
