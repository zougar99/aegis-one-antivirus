# -*- coding: utf-8 -*-
"""Settings and About windows - rebuilt stub (original corrupted)."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

try:
    from ui_theme import AegisTheme as Theme
except Exception:
    class Theme:  # type: ignore
        BG = "#0b1220"
        BG2 = "#111827"
        CARD = "#1f2937"
        TEXT = "#f8fafc"
        TEXT2 = "#94a3b8"
        ACCENT = "#2dd4bf"
        BORDER = "#334155"

try:
    from brand import APP_DISPLAY_NAME, APP_TAGLINE, APP_VERSION_TAG
except Exception:
    APP_DISPLAY_NAME = "Aegis One"
    APP_TAGLINE = "Protection Windows"
    APP_VERSION_TAG = "2.7.1"

try:
    from config import load_config, save_config
except Exception:
    def load_config():
        return {}
    def save_config(c):
        pass


class SettingsWindow(tk.Toplevel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.title(f"{APP_DISPLAY_NAME} — Paramètres")
        self.geometry("560x420")
        self.configure(bg=Theme.BG)
        self.transient(parent)
        self.grab_set()

        header = tk.Frame(self, bg=Theme.BG2, pady=14, padx=16)
        header.pack(fill=tk.X)
        tk.Label(header, text="Paramètres", bg=Theme.BG2, fg=Theme.TEXT,
                 font=("Segoe UI", 16, "bold")).pack(anchor="w")
        tk.Label(header, text="Configurez le comportement du scanner",
                 bg=Theme.BG2, fg=Theme.TEXT2, font=("Segoe UI", 10)).pack(anchor="w")

        body = tk.Frame(self, bg=Theme.BG, padx=16, pady=16)
        body.pack(fill=tk.BOTH, expand=True)

        self.cfg = load_config()

        self.use_ai = tk.BooleanVar(value=bool(self.cfg.get("use_ai_detection", True)))
        self.auto_delete = tk.BooleanVar(value=bool(self.cfg.get("auto_delete_threats", False)))
        self.rt = tk.BooleanVar(value=bool(self.cfg.get("realtime_protection", True)))

        for text, var, desc in [
            ("Activer la détection IA", self.use_ai, "Fusionne les moteurs IA dans le score final."),
            ("Supprimer automatiquement les menaces", self.auto_delete, "Supprime les fichiers détectés comme malveillants."),
            ("Protection temps réel", self.rt, "Surveille les dossiers sensibles en arrière-plan."),
        ]:
            card = tk.Frame(body, bg=Theme.CARD, highlightbackground=Theme.BORDER, highlightthickness=1)
            card.pack(fill=tk.X, pady=6)
            inner = tk.Frame(card, bg=Theme.CARD, padx=12, pady=10)
            inner.pack(fill=tk.X)
            tk.Checkbutton(inner, text=text, variable=var, bg=Theme.CARD, fg=Theme.TEXT,
                           selectcolor=Theme.BG2, activebackground=Theme.CARD,
                           activeforeground=Theme.TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
            tk.Label(inner, text=desc, bg=Theme.CARD, fg=Theme.TEXT2,
                     font=("Segoe UI", 9)).pack(anchor="w", padx=22)

        footer = tk.Frame(self, bg=Theme.BG, padx=16, pady=12)
        footer.pack(fill=tk.X)
        tk.Button(footer, text="Enregistrer", command=self._save,
                  bg=Theme.ACCENT, fg="#06201a", relief="flat",
                  font=("Segoe UI", 10, "bold"), padx=14, pady=6).pack(side=tk.RIGHT)
        tk.Button(footer, text="Annuler", command=self.destroy,
                  bg=Theme.CARD, fg=Theme.TEXT, relief="flat",
                  font=("Segoe UI", 10), padx=14, pady=6).pack(side=tk.RIGHT, padx=8)

    def _save(self):
        self.cfg["use_ai_detection"] = bool(self.use_ai.get())
        self.cfg["auto_delete_threats"] = bool(self.auto_delete.get())
        self.cfg["realtime_protection"] = bool(self.rt.get())
        try:
            save_config(self.cfg)
        except Exception:
            pass
        self.destroy()


class AboutWindow(tk.Toplevel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.title(f"À propos — {APP_DISPLAY_NAME}")
        self.geometry("480x340")
        self.configure(bg=Theme.BG)
        self.transient(parent)
        self.grab_set()

        body = tk.Frame(self, bg=Theme.BG, padx=24, pady=24)
        body.pack(fill=tk.BOTH, expand=True)

        tk.Label(body, text="🛡", bg=Theme.BG, fg=Theme.ACCENT,
                 font=("Segoe UI Emoji", 36)).pack(pady=(8, 4))
        tk.Label(body, text=APP_DISPLAY_NAME, bg=Theme.BG, fg=Theme.TEXT,
                 font=("Segoe UI", 20, "bold")).pack()
        tk.Label(body, text=APP_TAGLINE, bg=Theme.BG, fg=Theme.TEXT2,
                 font=("Segoe UI", 10)).pack(pady=(2, 12))
        tk.Label(body, text=f"Version {APP_VERSION_TAG}", bg=Theme.BG, fg=Theme.ACCENT,
                 font=("Segoe UI", 10, "bold")).pack()

        info = (
            "Suite antivirus Windows avec fusion multi-moteurs\n"
            "(signature, heuristique, IA) et tableau de bord temps réel.\n\n"
            "Modules reconstruits: certains composants avancés\n"
            "étaient corrompus et ont été remplacés par des stubs sûrs."
        )
        tk.Label(body, text=info, bg=Theme.BG, fg=Theme.TEXT2,
                 font=("Segoe UI", 9), justify="center").pack(pady=16)

        tk.Button(body, text="Fermer", command=self.destroy,
                  bg=Theme.ACCENT, fg="#06201a", relief="flat",
                  font=("Segoe UI", 10, "bold"), padx=16, pady=6).pack(pady=8)
