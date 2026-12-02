# -*- coding: utf-8 -*-
"""
Module IA sécurité — pack commercialisable.

- Fusionne l’analyse « deep » (patterns / entropie) avec ScanOrchestrator :
  signatures/heuristiques + ai_risk_engine + deep_learning + advanced_ai.
- Activation : config `use_ai_detection` + `ai_security_pack_licensed`, ou
  variable d’environnement AEGIS_AI_MODULE=0 pour tout désactiver.

Pour une offre « module IA » séparée : après achat, activez côté serveur de licences
et mettez `ai_security_pack_licensed` à true dans la config utilisateur (ou intégrez
license_manager selon votre plan).
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict

# Extensions où la fusion IA est appliquée (évite de scanner chaque .txt avec les moteurs lourds).
_AI_EXTENSIONS = frozenset(
    {
        ".exe",
        ".dll",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".msi",
        ".scr",
        ".com",
        ".pif",
        ".hta",
        ".cpl",
        ".jar",
        ".reg",
    }
)

_MAX_BYTES_FOR_AI = 50 * 1024 * 1024
_FUSION_SCORE_ALERT = 65


def is_ai_layer_enabled() -> bool:
    if os.environ.get("AEGIS_AI_MODULE", "").strip() == "0":
        return False
    try:
        from config import load_config

        cfg = load_config()
        if not cfg.get("use_ai_detection", True):
            return False
        if not cfg.get("ai_security_pack_licensed", True):
            return False
    except Exception:
        pass
    return True


def should_apply_ai_to_path(path: str) -> bool:
    if not path or not os.path.isfile(path):
        return False
    try:
        if os.path.getsize(path) > _MAX_BYTES_FOR_AI:
            return False
    except OSError:
        return False
    ext = os.path.splitext(path)[1].lower()
    return ext in _AI_EXTENSIONS


def analyze_file(path: str, profile: str = "balanced") -> Dict[str, Any]:
    """Analyse complète d’un fichier via l’orchestrateur (tous moteurs disponibles)."""
    if not os.path.isfile(path):
        return {"error": "missing", "file_path": path}
    from scan_orchestrator import ScanOrchestrator

    orch = ScanOrchestrator(profile=str(profile or "balanced").lower())
    return orch.scan_file(path)


def get_module_status() -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ai_layer_enabled": is_ai_layer_enabled(),
        "extensions_covered": sorted(_AI_EXTENSIONS),
    }
    try:
        from scan_orchestrator import ScanOrchestrator

        h = ScanOrchestrator().get_engine_health()
        out["orchestrator"] = h
    except Exception as exc:
        out["orchestrator_error"] = str(exc)
    return out


def apply_ai_fusion_to_file_result(scanner: Any, path: str, result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Après scan « deep » classique, enrichit avec l’orchestrateur IA si activé.
    Peut augmenter risk_score / marquer is_threat et alimenter scanner.threats.
    """
    if not is_ai_layer_enabled() or not should_apply_ai_to_path(path):
        return result

    try:
        from scan_orchestrator import ScanOrchestrator

        orch = ScanOrchestrator(profile="balanced")
        fused = orch.scan_file(path)
    except Exception:
        return result

    ai_score = int(fused.get("risk_score") or 0)
    deep_score = int(result.get("risk_score") or 0)
    merged = max(deep_score, ai_score)

    details = list(result.get("details") or [])
    tier = fused.get("verdict_tier") or "?"
    details.append(f"IA fusion: score={ai_score}, niveau={tier}, action={fused.get('recommended_action', '?')}")
    sigs = fused.get("signals") or []
    for s in sigs[:6]:
        eng = s.get("engine", "?")
        sc = s.get("score", 0)
        details.append(f"  moteur {eng}: {sc}")

    result["risk_score"] = min(100, merged)
    was_threat = bool(result.get("is_threat"))
    fused_threat = bool(fused.get("is_threat"))
    new_threat = was_threat or fused_threat or merged >= _FUSION_SCORE_ALERT

    if fused_threat or merged >= _FUSION_SCORE_ALERT:
        result["is_threat"] = True
        name = result.get("threat") or fused.get("threat_name") or "Suspicious.AI.Fusion"
        result["threat"] = name
        if not was_threat:
            scanner.stats["threats_found"] += 1
            scanner.threats.append(
                {
                    "type": "file",
                    "path": path,
                    "threat": name,
                    "risk": merged,
                    "source": "ai_fusion",
                }
            )
    result["details"] = details[:48]
    return result


def _run_gui() -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext

    try:
        from ui_theme import AegisTheme as Theme
    except ImportError:
        class Theme:
            BG = "#1a1d23"
            BG3 = "#252830"
            TEXT = "#e8eaed"
            TEXT2 = "#9aa0a6"
            ACCENT_DARK = "#3c8dbc"
            CARD = "#2d323b"
            FONT_UI = ("Segoe UI", 10)

    root = tk.Tk()
    root.title("Aegis — Module IA sécurité")
    root.geometry("720x520")
    root.configure(bg=Theme.BG)

    tk.Label(
        root,
        text="Pack IA : fusion signatures + ML (ai_risk, deep learning, advanced_ai)",
        bg=Theme.BG,
        fg=Theme.TEXT2,
        font=Theme.FONT_UI,
        wraplength=680,
        justify="left",
    ).pack(anchor="w", padx=12, pady=(12, 4))

    status_fr = tk.StringVar(value="Chargement…")

    def refresh_status() -> None:
        st = get_module_status()
        lines = [
            f"Couche IA activée : {'oui' if st.get('ai_layer_enabled') else 'non'}",
        ]
        orch = st.get("orchestrator") or {}
        eng = orch.get("engines") or {}
        for k, v in sorted(eng.items()):
            lines.append(f"  • {k}: {'OK' if v else 'indisponible'}")
        if st.get("orchestrator_error"):
            lines.append(f"Erreur orchestrateur : {st['orchestrator_error']}")
        status_fr.set("\n".join(lines))

    tk.Label(
        root,
        textvariable=status_fr,
        bg=Theme.BG3,
        fg=Theme.TEXT,
        font=("Consolas", 9),
        justify="left",
        anchor="nw",
        padx=8,
        pady=8,
    ).pack(fill="x", padx=12, pady=8)

    tx = scrolledtext.ScrolledText(
        root,
        height=16,
        bg=Theme.BG3,
        fg=Theme.TEXT,
        font=("Consolas", 9),
        relief=tk.FLAT,
    )
    tx.pack(fill="both", expand=True, padx=12, pady=(0, 8))

    def do_pick() -> None:
        p = filedialog.askopenfilename(title="Fichier à analyser (IA)")
        if not p:
            return
        tx.delete("1.0", tk.END)
        tx.insert(tk.END, f"Analyse en cours : {p}\n\n")
        root.update_idletasks()
        try:
            r = analyze_file(p)
            tx.insert(tk.END, json.dumps(r, indent=2, ensure_ascii=False))
        except Exception as exc:
            messagebox.showerror("Module IA", str(exc))
            tx.insert(tk.END, str(exc))

    bf = tk.Frame(root, bg=Theme.BG)
    bf.pack(fill="x", padx=12, pady=(0, 12))
    tk.Button(
        bf,
        text="État des moteurs",
        bg=Theme.CARD,
        fg=Theme.TEXT,
        font=Theme.FONT_UI,
        relief=tk.FLAT,
        padx=12,
        pady=6,
        command=refresh_status,
    ).pack(side="left", padx=4)
    tk.Button(
        bf,
        text="Analyser un fichier…",
        bg=Theme.ACCENT_DARK,
        fg=Theme.BG,
        font=Theme.FONT_UI,
        relief=tk.FLAT,
        padx=12,
        pady=6,
        command=do_pick,
    ).pack(side="left", padx=4)

    refresh_status()
    root.mainloop()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if len(sys.argv) > 1:
        path = sys.argv[1]
        print(json.dumps(analyze_file(path), indent=2, ensure_ascii=False))
        return
    _run_gui()


if __name__ == "__main__":
    main()
