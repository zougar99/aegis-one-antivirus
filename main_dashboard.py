# -*- coding: utf-8 -*-
"""
Tableau de bord principal — scan, outils, lien vers les réglages.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk, scrolledtext

try:
    from brand import APP_DISPLAY_NAME, APP_TAGLINE, APP_VERSION_TAG, resolve_app_icon_ico
except ImportError:
    APP_DISPLAY_NAME = "Aegis One"
    APP_TAGLINE = "Protection Windows"
    APP_VERSION_TAG = "2.7.1"

    def resolve_app_icon_ico(root: str) -> str:
        for name in ("aegis_one.ico", "app_icon.ico"):
            p = os.path.join(root, name)
            if os.path.isfile(p):
                return p
        return ""

from ui_theme import AegisTheme as Theme, apply_ttk_styles, make_card, mono_font

# Tous les modules / outils lançables (comme dans l’app d’origine). (libellé, script, console)
_ALL_TOOLS: tuple[tuple[str, str, bool], ...] = (
    ("Mises à jour", "update_manager.py", False),
    ("Analyse VirusTotal", "virustotal_scanner.py", False),
    ("Scan USB", "usb_scanner.py", False),
    ("Quarantaine", "quarantine_manager.py", False),
    ("Scans planifiés", "scheduled_scanner.py", False),
    ("Exclusions", "exclusions_manager.py", False),
    ("Notifications (test)", "custom_notification.py", False),
    ("Icône zone de notification (test)", "tray_icon.py", False),
    ("— Console / CLI —", "", False),
    ("Scan système profond", "deep_system_scan.py", True),
    ("Suite sécurité complète", "complete_security_suite.py", True),
    ("Outils sécurité extra", "extra_security_tools.py", True),
    ("Sécurité ultime", "ultimate_security.py", True),
    ("Mega outils sécurité", "mega_security_tools.py", True),
    ("Outils Pro", "pro_security_tools.py", True),
    ("Protection maximum", "maximum_protection.py", True),
    ("Protection menaces avancées", "advanced_threat_protection.py", True),
    ("Nettoyage urgence malware", "emergency_malware_cleanup.py", True),
    ("Incident response", "incident_response_tools.py", True),
    ("Détecteur scripts chiffrés", "encrypted_script_detector.py", True),
    ("Audit cyber-défense (réseau / MAC / hosts)", "cyber_defense_audit.py", True),
    ("Module IA — analyse fichier (GUI)", "ai_security_module.py", False),
    ("Force delete", "force_delete.py", True),
    ("Admin licence", "license_admin.py", True),
    ("Gestion licences (CLI)", "license_manager.py", True),
    ("Bot Telegram (CLI)", "telegram_bot_integration.py", True),
    ("Boot guard (CLI)", "boot_guard.py", True),
    ("Anti-tamper (CLI)", "anti_tamper_guard.py", True),
    ("Installateur / désinstallateur", "install.py", True),
    ("Pipeline release", "release_pipeline.py", True),
)


def _project_root() -> str:
    """Répertoire de l'app utilisateur : dossier de l'exe si PyInstaller frozen, sinon code source."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def _load_use_ai_from_config() -> bool:
    try:
        from config import load_config

        return bool(load_config().get("use_ai_detection", True))
    except Exception:
        return True


def _spawn_tool(args: list[str], *, console: bool = False) -> None:
    """Lance un script Python dans un processus séparé (évite les conflits Tk)."""
    if not args or not args[0]:
        return
    script_name = args[0]
    if not script_name.endswith(".py"):
        return
    mod_name = script_name[:-3]
    root = _project_root()

    if getattr(sys, "frozen", False):
        # onefile : pas de fichiers .py à côté de l'exe — lancer le module embarqué
        cmd = [sys.executable, "-m", mod_name]
    else:
        script_path = os.path.join(root, script_name)
        if not os.path.isfile(script_path):
            messagebox.showerror(
                APP_DISPLAY_NAME,
                f"Script introuvable:\n{script_path}",
            )
            return
        py_launcher = shutil.which("py")
        if py_launcher:
            cmd = [py_launcher, "-3", script_path]
        else:
            cmd = [sys.executable, script_path]

    try:
        from sandboxie_launcher import maybe_wrap_with_sandboxie

        cmd = maybe_wrap_with_sandboxie(cmd)
    except Exception:
        pass

    kw: dict = {"cwd": root}
    if sys.platform == "win32":
        kw["creationflags"] = subprocess.CREATE_NEW_CONSOLE if console else getattr(
            subprocess, "CREATE_NO_WINDOW", 0
        )
    try:
        subprocess.Popen(cmd, **kw)
    except Exception as exc:
        messagebox.showerror(APP_DISPLAY_NAME, str(exc))


class MainDashboard:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self._scan_thread: threading.Thread | None = None
        self._scanning = False
        self._auto_delete = tk.BooleanVar(value=False)
        self._use_ai_fusion = tk.BooleanVar(value=_load_use_ai_from_config())
        self._resources_auto = tk.BooleanVar(value=False)
        self._resources_after_id: str | None = None
        self._res_gen = 0

        root.title(f"{APP_DISPLAY_NAME} — Tableau de bord")
        root.geometry("1180x720")
        root.minsize(980, 640)
        root.configure(bg=Theme.BG)
        try:
            ico = resolve_app_icon_ico(_project_root())
            if ico:
                root.iconbitmap(ico)
        except Exception:
            pass

        apply_ttk_styles(root)
        self._mono = mono_font(root)

        accent_bar = tk.Frame(root, bg=Theme.ACCENT, height=3)
        accent_bar.pack(side=tk.TOP, fill=tk.X)
        accent_bar.pack_propagate(False)

        self._build_header()
        self._build_footer()

        body = tk.Frame(root, bg=Theme.BG)
        body.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        # Sidebar
        sidebar = tk.Frame(body, bg=Theme.BG2, width=230)
        sidebar.pack(side=tk.LEFT, fill=tk.Y)
        sidebar.pack_propagate(False)
        side_inner = tk.Frame(sidebar, bg=Theme.BG2, padx=12, pady=16)
        side_inner.pack(fill=tk.BOTH, expand=True)

        tk.Label(side_inner, text="NAVIGATION", bg=Theme.BG2, fg=Theme.MUTED,
                 font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=8, pady=(0, 8))

        self._nav_buttons = {}
        self._pages = {}
        content = tk.Frame(body, bg=Theme.BG)
        content.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        pages_def = [
            ("overview", "🏠  Overview"),
            ("protection", "🛡  Protection"),
            ("scanner", "🔍  Scanner"),
            ("threats", "⚠  Threats"),
            ("quarantine", "🧪  Quarantine"),
            ("performance", "📊  Performance"),
            ("reports", "📄  Reports"),
            ("notifications", "🔔  Notifications"),
            ("settings", "⚙  Settings"),
        ]

        for key, label in pages_def:
            page = tk.Frame(content, bg=Theme.BG)
            self._pages[key] = page

        def show_page(key):
            for k, p in self._pages.items():
                p.pack_forget()
            for k, b in self._nav_buttons.items():
                active = (k == key)
                b.configure(bg=Theme.ACCENT_DIM if active else Theme.BG2,
                            fg=Theme.ACCENT if active else Theme.TEXT2)
            self._pages[key].pack(fill=tk.BOTH, expand=True)

        self._show_page = show_page

        for key, label in pages_def:
            b = tk.Button(
                side_inner, text=label, anchor="w",
                bg=Theme.BG2, fg=Theme.TEXT2, relief=tk.FLAT,
                font=("Segoe UI", 10), padx=12, pady=10, cursor="hand2",
                activebackground=Theme.SURFACE, activeforeground=Theme.TEXT,
                command=lambda k=key: self._show_page(k),
            )
            b.pack(fill=tk.X, pady=2)
            self._nav_buttons[key] = b

        # Sidebar footer
        side_footer = tk.Frame(side_inner, bg=Theme.BG2)
        side_footer.pack(side=tk.BOTTOM, fill=tk.X, pady=(12, 0))
        tk.Frame(side_footer, bg=Theme.BORDER_SUBTLE, height=1).pack(fill=tk.X, pady=(0, 10))
        tk.Button(
            side_footer, text="⚙  Réglages", anchor="w",
            bg=Theme.BG2, fg=Theme.TEXT2, relief=tk.FLAT,
            font=("Segoe UI", 10), padx=12, pady=8, cursor="hand2",
            activebackground=Theme.SURFACE, activeforeground=Theme.TEXT,
            command=self._open_settings,
        ).pack(fill=tk.X)
        tk.Button(
            side_footer, text="ℹ  À propos", anchor="w",
            bg=Theme.BG2, fg=Theme.TEXT2, relief=tk.FLAT,
            font=("Segoe UI", 10), padx=12, pady=8, cursor="hand2",
            activebackground=Theme.SURFACE, activeforeground=Theme.TEXT,
            command=self._open_about,
        ).pack(fill=tk.X)

        overview = self._pages["overview"]
        protection = self._pages["protection"]
        scanner = self._pages["scanner"]
        threats = self._pages["threats"]
        quarantine = self._pages["quarantine"]
        performance = self._pages["performance"]
        reports = self._pages["reports"]
        notifications = self._pages["notifications"]
        settings = self._pages["settings"]

        self._build_overview(overview)
        self._build_protection(protection)
        self._build_scanner(scanner)
        self._build_threats(threats)
        self._build_quarantine(quarantine)
        self._build_performance(performance)
        self._build_reports(reports)
        self._build_notifications(notifications)
        self._build_settings(settings)

        self._show_page("overview")

        # Menu zone de notification (tray_icon) : quick_scan / deep_scan sur la fenêtre racine
        root._quick_scan = self._run_quick_scan  # type: ignore[attr-defined]
        root._deep_scan = self._run_full_scan  # type: ignore[attr-defined]


    def _build_history(self, parent: tk.Frame) -> None:
        card = make_card(parent)
        card.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        inner = tk.Frame(card, bg=Theme.CARD_ELEVATED)
        inner.pack(fill=tk.BOTH, expand=True, padx=14, pady=14)

        hdr = tk.Frame(inner, bg=Theme.CARD_ELEVATED)
        hdr.pack(fill=tk.X, pady=(0, 8))
        tk.Label(hdr, text="Historique des scans", bg=Theme.CARD_ELEVATED, fg=Theme.ACCENT,
                 font=Theme.FONT_SECTION).pack(side=tk.LEFT)
        tk.Button(hdr, text="Actualiser", command=self._refresh_history,
                  bg=Theme.SURFACE, fg=Theme.TEXT, relief=tk.FLAT, padx=10, pady=5).pack(side=tk.RIGHT)

        cols = ("id", "date", "type", "target", "status", "scanned", "threats")
        self._hist_tree = ttk.Treeview(inner, columns=cols, show="headings", height=16)
        for c, t, w in [("id","ID",50),("date","Date",150),("type","Type",90),("target","Cible",280),("status","Statut",90),("scanned","Fichiers",80),("threats","Menaces",80)]:
            self._hist_tree.heading(c, text=t)
            self._hist_tree.column(c, width=w, anchor=tk.W)
        sy = ttk.Scrollbar(inner, orient=tk.VERTICAL, command=self._hist_tree.yview)
        self._hist_tree.configure(yscrollcommand=sy.set)
        self._hist_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sy.pack(side=tk.RIGHT, fill=tk.Y)
        self._refresh_history()

    def _refresh_history(self) -> None:
        if not hasattr(self, "_hist_tree"):
            return
        for i in self._hist_tree.get_children():
            self._hist_tree.delete(i)
        try:
            import database_manager as db
            rows = db.get_recent_scans(100)
        except Exception:
            rows = []
        for r in rows:
            self._hist_tree.insert("", tk.END, values=(
                r.get("id",""), r.get("started_at",""), r.get("scan_type",""),
                (r.get("target","") or "")[:60], r.get("status",""),
                r.get("scanned",0), r.get("threats",0)
            ))

    def _build_quarantine(self, parent: tk.Frame) -> None:
        card = make_card(parent)
        card.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        inner = tk.Frame(card, bg=Theme.CARD_ELEVATED)
        inner.pack(fill=tk.BOTH, expand=True, padx=14, pady=14)

        hdr = tk.Frame(inner, bg=Theme.CARD_ELEVATED)
        hdr.pack(fill=tk.X, pady=(0, 8))
        tk.Label(hdr, text="Quarantaine", bg=Theme.CARD_ELEVATED, fg=Theme.ACCENT,
                 font=Theme.FONT_SECTION).pack(side=tk.LEFT)
        actions = tk.Frame(hdr, bg=Theme.CARD_ELEVATED)
        actions.pack(side=tk.RIGHT)
        tk.Button(actions, text="Actualiser", command=self._refresh_quarantine,
                  bg=Theme.SURFACE, fg=Theme.TEXT, relief=tk.FLAT, padx=10, pady=5).pack(side=tk.LEFT, padx=4)
        tk.Button(actions, text="Restaurer", command=self._restore_quarantine,
                  bg=Theme.ACCENT_DARK, fg=Theme.BG, relief=tk.FLAT, padx=10, pady=5).pack(side=tk.LEFT, padx=4)
        tk.Button(actions, text="Supprimer", command=self._delete_quarantine,
                  bg="#7f1d1d", fg=Theme.TEXT, relief=tk.FLAT, padx=10, pady=5).pack(side=tk.LEFT, padx=4)

        cols = ("id","date","original","quarantine","size","reason")
        self._q_tree = ttk.Treeview(inner, columns=cols, show="headings", height=16)
        for c,t,w in [("id","ID",50),("date","Date",150),("original","Fichier original",260),("quarantine","Quarantaine",260),("size","Taille",80),("reason","Raison",120)]:
            self._q_tree.heading(c,text=t)
            self._q_tree.column(c,width=w,anchor=tk.W)
        sy = ttk.Scrollbar(inner, orient=tk.VERTICAL, command=self._q_tree.yview)
        self._q_tree.configure(yscrollcommand=sy.set)
        self._q_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sy.pack(side=tk.RIGHT, fill=tk.Y)
        self._refresh_quarantine()

    def _refresh_quarantine(self) -> None:
        if not hasattr(self, "_q_tree"):
            return
        for i in self._q_tree.get_children():
            self._q_tree.delete(i)
        try:
            import database_manager as db
            rows = db.get_quarantine_items(200)
        except Exception:
            rows = []
        for r in rows:
            self._q_tree.insert("", tk.END, values=(
                r.get("id",""), r.get("ts",""), (r.get("original_path","") or "")[:60],
                (r.get("quarantine_path","") or "")[:60], r.get("size",0), r.get("reason","")
            ))

    def _selected_quarantine(self):
        if not hasattr(self, "_q_tree"):
            return None
        sel = self._q_tree.selection()
        if not sel:
            return None
        vals = self._q_tree.item(sel[0], "values")
        return vals

    def _restore_quarantine(self) -> None:
        vals = self._selected_quarantine()
        if not vals:
            messagebox.showinfo(APP_DISPLAY_NAME, "Sélectionnez un élément.")
            return
        item_id = int(vals[0])
        orig = vals[2]
        if not messagebox.askyesno(
            APP_DISPLAY_NAME,
            f"Restaurer ce fichier ?\n\n{orig}\n\nAvertissement: restaurez seulement si vous êtes sûr qu'il est sûr.",
        ):
            return
        try:
            from quarantine_manager import get_manager
            res = get_manager().restore_item(item_id, confirm=True)
            if res.get("ok"):
                self._refresh_quarantine()
                messagebox.showinfo(APP_DISPLAY_NAME, f"Fichier restauré: {res.get('restored_to', '')}")
            else:
                messagebox.showerror(APP_DISPLAY_NAME, res.get("error", "Restore failed"))
        except Exception as e:
            messagebox.showerror(APP_DISPLAY_NAME, str(e))

    def _delete_quarantine(self) -> None:
        vals = self._selected_quarantine()
        if not vals:
            messagebox.showinfo(APP_DISPLAY_NAME, "Sélectionnez un élément.")
            return
        if not messagebox.askyesno(APP_DISPLAY_NAME, "Supprimer définitivement cet élément de quarantaine ?"):
            return
        item_id = int(vals[0])
        try:
            from quarantine_manager import get_manager
            res = get_manager().delete_item(item_id, confirm=True)
            if res.get("ok"):
                self._refresh_quarantine()
            else:
                messagebox.showerror(APP_DISPLAY_NAME, res.get("error", "Delete failed"))
        except Exception as e:
            messagebox.showerror(APP_DISPLAY_NAME, str(e))

    def _build_events(self, parent: tk.Frame) -> None:
        wrap = tk.Frame(parent, bg=Theme.BG)
        wrap.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        tcard = make_card(wrap)
        tcard.pack(fill=tk.BOTH, expand=True, pady=(0, 8))
        tinner = tk.Frame(tcard, bg=Theme.CARD_ELEVATED)
        tinner.pack(fill=tk.BOTH, expand=True, padx=14, pady=14)
        hdr = tk.Frame(tinner, bg=Theme.CARD_ELEVATED)
        hdr.pack(fill=tk.X, pady=(0, 8))
        tk.Label(hdr, text="Menaces détectées", bg=Theme.CARD_ELEVATED, fg=Theme.RED,
                 font=Theme.FONT_SECTION).pack(side=tk.LEFT)
        tk.Button(hdr, text="Actualiser", command=self._refresh_events,
                  bg=Theme.SURFACE, fg=Theme.TEXT, relief=tk.FLAT, padx=10, pady=5).pack(side=tk.RIGHT)
        cols = ("date","path","score","severity","name")
        self._threat_tree = ttk.Treeview(tinner, columns=cols, show="headings", height=8)
        for c,t,w in [("date","Date",150),("path","Fichier",360),("score","Score",70),("severity","Sévérité",90),("name","Menace",180)]:
            self._threat_tree.heading(c, text=t)
            self._threat_tree.column(c, width=w, anchor=tk.W)
        sy = ttk.Scrollbar(tinner, orient=tk.VERTICAL, command=self._threat_tree.yview)
        self._threat_tree.configure(yscrollcommand=sy.set)
        self._threat_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sy.pack(side=tk.RIGHT, fill=tk.Y)

        ecard = make_card(wrap)
        ecard.pack(fill=tk.BOTH, expand=True)
        einner = tk.Frame(ecard, bg=Theme.CARD_ELEVATED)
        einner.pack(fill=tk.BOTH, expand=True, padx=14, pady=14)
        tk.Label(einner, text="Journal des événements", bg=Theme.CARD_ELEVATED, fg=Theme.ACCENT,
                 font=Theme.FONT_SECTION).pack(anchor="w", pady=(0, 8))
        cols2 = ("date","level","source","message")
        self._event_tree = ttk.Treeview(einner, columns=cols2, show="headings", height=8)
        for c,t,w in [("date","Date",150),("level","Niveau",80),("source","Source",120),("message","Message",500)]:
            self._event_tree.heading(c, text=t)
            self._event_tree.column(c, width=w, anchor=tk.W)
        sy2 = ttk.Scrollbar(einner, orient=tk.VERTICAL, command=self._event_tree.yview)
        self._event_tree.configure(yscrollcommand=sy2.set)
        self._event_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sy2.pack(side=tk.RIGHT, fill=tk.Y)
        self._refresh_events()

    def _refresh_events(self) -> None:
        if hasattr(self, "_threat_tree"):
            for i in self._threat_tree.get_children():
                self._threat_tree.delete(i)
            try:
                import database_manager as db
                findings = db.get_recent_findings(100)
            except Exception:
                findings = []
            for f in findings:
                self._threat_tree.insert("", tk.END, values=(
                    f.get("ts",""), (f.get("path","") or "")[:80], f.get("score",0),
                    f.get("severity",""), f.get("threat_name","")
                ))
        if hasattr(self, "_event_tree"):
            for i in self._event_tree.get_children():
                self._event_tree.delete(i)
            try:
                import database_manager as db
                events = db.get_events(100)
            except Exception:
                events = []
            for e in events:
                self._event_tree.insert("", tk.END, values=(
                    e.get("ts",""), e.get("level",""), e.get("source",""), (e.get("message","") or "")[:120]
                ))

    # --- New IA pages (functional wrappers / real-data views) ---
    def _build_overview(self, parent: tk.Frame) -> None:
        self._build_home(parent)

    def _build_scanner(self, parent: tk.Frame) -> None:
        # Reuse scan controls + history
        top = tk.Frame(parent, bg=Theme.BG)
        top.pack(fill=tk.BOTH, expand=True)
        self._build_home(top)
        # history already has its own page; scanner keeps scan-first UX

    def _build_threats(self, parent: tk.Frame) -> None:
        wrap = tk.Frame(parent, bg=Theme.BG)
        wrap.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        card = make_card(wrap)
        card.pack(fill=tk.BOTH, expand=True)
        inner = tk.Frame(card, bg=Theme.CARD_ELEVATED)
        inner.pack(fill=tk.BOTH, expand=True, padx=14, pady=14)
        hdr = tk.Frame(inner, bg=Theme.CARD_ELEVATED)
        hdr.pack(fill=tk.X, pady=(0, 8))
        tk.Label(hdr, text="Threat Center", bg=Theme.CARD_ELEVATED, fg=Theme.RED, font=Theme.FONT_SECTION).pack(side=tk.LEFT)
        tk.Button(hdr, text="Refresh", command=self._refresh_threats_page, bg=Theme.SURFACE, fg=Theme.TEXT, relief=tk.FLAT, padx=10, pady=5).pack(side=tk.RIGHT)
        cols=("date","path","score","severity","name","action")
        self._threats_page_tree = ttk.Treeview(inner, columns=cols, show="headings", height=18)
        for c,tt,w in [("date","Date",150),("path","File",340),("score","Score",70),("severity","Severity",90),("name","Threat",170),("action","Action",110)]:
            self._threats_page_tree.heading(c,text=tt); self._threats_page_tree.column(c,width=w,anchor=tk.W)
        sy=ttk.Scrollbar(inner,orient=tk.VERTICAL,command=self._threats_page_tree.yview)
        self._threats_page_tree.configure(yscrollcommand=sy.set)
        self._threats_page_tree.pack(side=tk.LEFT,fill=tk.BOTH,expand=True); sy.pack(side=tk.RIGHT,fill=tk.Y)
        self._refresh_threats_page()

    def _refresh_threats_page(self):
        if not hasattr(self,'_threats_page_tree'): return
        for i in self._threats_page_tree.get_children(): self._threats_page_tree.delete(i)
        try:
            import database_manager as db
            rows=db.get_recent_findings(200)
        except Exception:
            rows=[]
        if not rows:
            self._threats_page_tree.insert('',tk.END,values=('—','No threats detected yet','—','clean','—','—'))
            return
        for r in rows:
            sev=(r.get('severity') or 'unknown')
            action='Quarantine' if sev in ('high','critical') else 'Review'
            self._threats_page_tree.insert('',tk.END,values=(r.get('ts',''),(r.get('path','') or '')[:90],r.get('score',0),sev,r.get('threat_name',''),action))

    def _build_performance(self, parent: tk.Frame) -> None:
        self._build_resources_tab(parent)

    def _build_reports(self, parent: tk.Frame) -> None:
        wrap=tk.Frame(parent,bg=Theme.BG)
        wrap.pack(fill=tk.BOTH,expand=True,padx=12,pady=12)
        card=make_card(wrap); card.pack(fill=tk.BOTH,expand=True)
        inner=tk.Frame(card,bg=Theme.CARD_ELEVATED); inner.pack(fill=tk.BOTH,expand=True,padx=14,pady=14)
        hdr=tk.Frame(inner,bg=Theme.CARD_ELEVATED); hdr.pack(fill=tk.X,pady=(0,8))
        tk.Label(hdr,text="Reports / Scan History",bg=Theme.CARD_ELEVATED,fg=Theme.ACCENT,font=Theme.FONT_SECTION).pack(side=tk.LEFT)
        tk.Button(hdr,text="Refresh",command=self._refresh_reports, bg=Theme.SURFACE, fg=Theme.TEXT, relief=tk.FLAT, padx=10, pady=5).pack(side=tk.RIGHT)
        self._reports_box=scrolledtext.ScrolledText(inner,height=18,bg=Theme.BG,fg=Theme.TEXT,font=self._mono,relief=tk.FLAT,highlightthickness=1,highlightbackground=Theme.BORDER_SUBTLE)
        self._reports_box.pack(fill=tk.BOTH,expand=True)
        self._refresh_reports()

    def _refresh_reports(self):
        if not hasattr(self,'_reports_box'): return
        self._reports_box.delete('1.0',tk.END)
        try:
            import database_manager as db
            stats=db.get_stats(); scans=db.get_recent_scans(20); findings=db.get_recent_findings(20)
        except Exception:
            stats,scans,findings={'scans':0,'threats':0,'quarantined':0},[],[]
        lines=[
            'AEGIS ONE — SECURITY REPORT', '='*28,
            f"Scans: {stats.get('scans',0)}",
            f"Threats detected: {stats.get('threats',0)}",
            f"Quarantined: {stats.get('quarantined',0)}",
            '',
            'Recent scans:',
        ]
        if not scans: lines.append('  - No scans yet.')
        for s in scans[:10]:
            lines.append(f"  - #{s.get('id')} {s.get('started_at','')} {s.get('scan_type','')} status={s.get('status','')} scanned={s.get('scanned',0)} threats={s.get('threats',0)}")
        lines += ['', 'Recent threats:']
        if not findings: lines.append('  - No threats detected.')
        for f in findings[:10]:
            lines.append(f"  - {f.get('ts','')} score={f.get('score',0)} sev={f.get('severity','')} {f.get('path','')}")
        self._reports_box.insert(tk.END, '\n'.join(lines))

    def _build_notifications(self, parent: tk.Frame) -> None:
        self._build_events(parent)

    def _build_protection(self, parent: tk.Frame) -> None:
        wrap=tk.Frame(parent,bg=Theme.BG); wrap.pack(fill=tk.BOTH,expand=True,padx=12,pady=12)
        card=make_card(wrap); card.pack(fill=tk.X,pady=(0,8))
        inner=tk.Frame(card,bg=Theme.CARD_ELEVATED); inner.pack(fill=tk.X,padx=14,pady=14)
        tk.Label(inner,text="Protection Center",bg=Theme.CARD_ELEVATED,fg=Theme.ACCENT,font=Theme.FONT_SECTION).pack(anchor='w')
        try:
            from scan_orchestrator import ScanOrchestrator
            eng=ScanOrchestrator().get_engine_health().get('engines',{})
        except Exception:
            eng={'signature':True,'ai_risk':False,'deep_learning':False,'advanced_ai':False}
        for k,v in eng.items():
            row=tk.Frame(inner,bg=Theme.CARD_ELEVATED); row.pack(fill=tk.X,pady=3)
            tk.Label(row,text=('●' if v else '○'),bg=Theme.CARD_ELEVATED,fg=(Theme.GREEN if v else Theme.RED),font=('Segoe UI',10,'bold')).pack(side=tk.LEFT)
            tk.Label(row,text=f" {k}",bg=Theme.CARD_ELEVATED,fg=Theme.TEXT,font=Theme.FONT_UI).pack(side=tk.LEFT)
            tk.Label(row,text=('Active' if v else 'Unavailable / not loaded'),bg=Theme.CARD_ELEVATED,fg=(Theme.TEXT2 if v else Theme.MUTED),font=Theme.FONT_SMALL).pack(side=tk.RIGHT)

        note=make_card(wrap); note.pack(fill=tk.X)
        ninner=tk.Frame(note,bg=Theme.CARD_ELEVATED); ninner.pack(fill=tk.X,padx=14,pady=14)
        tk.Label(ninner,text="Real-time protection status",bg=Theme.CARD_ELEVATED,fg=Theme.TEXT,font=Theme.FONT_UI_BOLD).pack(anchor='w')
        rt_status = "Ready (not started)"
        rt_color = Theme.BLUE
        rt_detail = "Watchdog-based monitor available when started. Monitors configured paths only; not full endpoint protection."
        try:
            mon = getattr(self, "rt_monitor", None)
            if mon is not None:
                st = mon.get_status()
                if st.get("is_monitoring"):
                    stats = st.get("stats", {})
                    rt_status = f"Active ({st.get('mode','')})"
                    rt_detail = f"Watching {st.get('path_count',0)} path(s). Events: {stats.get('events_received',0)}, scanned: {stats.get('files_scanned',0)}, threats: {stats.get('threats_detected',0)}."
                    rt_color = Theme.GREEN
                else:
                    rt_status = "Stopped"
                    rt_color = Theme.ORANGE
        except Exception as e:
            rt_status = "Unavailable"
            rt_color = Theme.ORANGE
            rt_detail = f"Status unavailable: {e}"
        tk.Label(ninner,text=rt_status,bg=Theme.CARD_ELEVATED,fg=rt_color,font=Theme.FONT_UI_BOLD).pack(anchor='w',pady=(4,0))
        tk.Label(ninner,text=rt_detail,bg=Theme.CARD_ELEVATED,fg=Theme.TEXT2,font=Theme.FONT_SMALL,wraplength=900,justify='left').pack(anchor='w',pady=(2,0))

    def _build_settings(self, parent: tk.Frame) -> None:
        wrap=tk.Frame(parent,bg=Theme.BG); wrap.pack(fill=tk.BOTH,expand=True,padx=12,pady=12)
        card=make_card(wrap); card.pack(fill=tk.X)
        inner=tk.Frame(card,bg=Theme.CARD_ELEVATED); inner.pack(fill=tk.X,padx=14,pady=14)
        tk.Label(inner,text="Settings",bg=Theme.CARD_ELEVATED,fg=Theme.ACCENT,font=Theme.FONT_SECTION).pack(anchor='w')
        tk.Label(inner,text="Paramètres réels de l'application. Les modules indisponibles sont affichés honnêtement.",bg=Theme.CARD_ELEVATED,fg=Theme.TEXT2,font=Theme.FONT_SMALL,wraplength=900,justify='left').pack(anchor='w',pady=(4,10))
        btns=tk.Frame(inner,bg=Theme.CARD_ELEVATED); btns.pack(anchor='w')
        tk.Button(btns,text="Open Settings Panel",command=self._open_settings,bg=Theme.ACCENT_DARK,fg=Theme.BG,relief=tk.FLAT,padx=12,pady=8).pack(side=tk.LEFT,padx=(0,8))
        tk.Button(btns,text="Open About",command=self._open_about,bg=Theme.SURFACE,fg=Theme.TEXT,relief=tk.FLAT,padx=12,pady=8).pack(side=tk.LEFT)
        info=make_card(wrap); info.pack(fill=tk.X,pady=(8,0))
        iinner=tk.Frame(info,bg=Theme.CARD_ELEVATED); iinner.pack(fill=tk.X,padx=14,pady=14)
        tk.Label(iinner,text="Current configuration (read-only summary)",bg=Theme.CARD_ELEVATED,fg=Theme.TEXT,font=Theme.FONT_UI_BOLD).pack(anchor='w')
        try:
            from config import load_config
            cfg=load_config()
        except Exception:
            cfg={}
        txt=scrolledtext.ScrolledText(iinner,height=14,bg=Theme.BG,fg=Theme.TEXT,font=self._mono,relief=tk.FLAT,highlightthickness=1,highlightbackground=Theme.BORDER_SUBTLE)
        txt.pack(fill=tk.X,pady=(8,0))
        import json
        safe={k:v for k,v in cfg.items() if 'key' not in k.lower() and 'token' not in k.lower() and 'secret' not in k.lower()}
        txt.insert(tk.END,json.dumps(safe,indent=2,ensure_ascii=False))
        txt.configure(state='disabled')
    def _build_header(self) -> None:
        bar = tk.Frame(self.root, bg=Theme.BG2, height=88)
        bar.pack(side=tk.TOP, fill=tk.X)
        bar.pack_propagate(False)

        inner = tk.Frame(bar, bg=Theme.BG2)
        inner.pack(fill=tk.BOTH, expand=True, padx=20, pady=14)

        brand_row = tk.Frame(inner, bg=Theme.BG2)
        brand_row.pack(fill=tk.X)

        shield = tk.Frame(brand_row, bg=Theme.ACCENT_DIM, width=52, height=52,
                          highlightbackground=Theme.BORDER_ACCENT, highlightthickness=1)
        shield.pack(side=tk.LEFT, padx=(0, 14))
        shield.pack_propagate(False)
        tk.Label(
            shield, bg=Theme.ACCENT_DIM, fg=Theme.ACCENT,
            font=("Segoe UI Emoji", 24), text="\U0001f6e1",
        ).pack(expand=True)

        text_block = tk.Frame(brand_row, bg=Theme.BG2)
        text_block.pack(side=tk.LEFT, fill=tk.Y)
        title_row = tk.Frame(text_block, bg=Theme.BG2)
        title_row.pack(anchor="w")
        tk.Label(
            title_row, text=APP_DISPLAY_NAME,
            bg=Theme.BG2, fg=Theme.TEXT, font=("Segoe UI", 22, "bold"),
        ).pack(side=tk.LEFT)
        tk.Label(
            title_row, text=f"  v{APP_VERSION_TAG}",
            bg=Theme.BG2, fg=Theme.ACCENT, font=("Segoe UI", 10, "bold"),
        ).pack(side=tk.LEFT, pady=(6, 0))
        tk.Label(
            text_block, text=APP_TAGLINE,
            bg=Theme.BG2, fg=Theme.TEXT2, font=("Segoe UI", 10),
        ).pack(anchor="w", pady=(2, 0))

        right = tk.Frame(brand_row, bg=Theme.BG2)
        right.pack(side=tk.RIGHT, anchor="e")

        status_pill = tk.Frame(right, bg=Theme.CARD_ELEVATED,
                               highlightbackground=Theme.BORDER, highlightthickness=1)
        status_pill.pack(side=tk.TOP, anchor="e", pady=(0, 8))
        try:
            from scan_orchestrator import ScanOrchestrator
            _eng = ScanOrchestrator().get_engine_health().get("engines", {})
            _active = sum(1 for v in _eng.values() if v)
            _total = len(_eng) or 1
        except Exception:
            _active, _total = 1, 4
        _status_txt = f"● Protection limitée ({_active}/{_total} moteurs)"
        _status_fg = Theme.GREEN if _active >= 3 else Theme.ORANGE if _active >= 1 else Theme.RED
        tk.Label(
            status_pill, text=_status_txt,
            bg=Theme.CARD_ELEVATED, fg=_status_fg,
            font=("Segoe UI", 9, "bold"), padx=10, pady=4,
        ).pack()

        btns = tk.Frame(right, bg=Theme.BG2)
        btns.pack(side=tk.TOP, anchor="e")
        for label, cmd, primary in [
            ("Réglages", self._open_settings, True),
            ("À propos", self._open_about, False),
        ]:
            tk.Button(
                btns, text=label, command=cmd,
                bg=Theme.ACCENT_DARK if primary else Theme.CARD_ELEVATED,
                fg=Theme.BG if primary else Theme.TEXT2,
                activebackground=Theme.ACCENT if primary else Theme.SURFACE,
                activeforeground=Theme.BG if primary else Theme.TEXT,
                font=("Segoe UI", 10, "bold" if primary else "normal"),
                relief=tk.FLAT, padx=14, pady=7, cursor="hand2",
            ).pack(side=tk.LEFT, padx=3)

    def _build_footer(self) -> None:
        foot = tk.Frame(self.root, bg=Theme.BG3, height=32)
        foot.pack(side=tk.BOTTOM, fill=tk.X)
        foot.pack_propagate(False)
        self._status_var = tk.StringVar(value="Prêt  •  Sélectionnez un type de scan pour commencer")
        tk.Label(
            foot,
            textvariable=self._status_var,
            bg=Theme.BG3,
            fg=Theme.MUTED,
            font=Theme.FONT_SMALL,
            anchor=tk.W,
            padx=16,
        ).pack(side=tk.LEFT, fill=tk.Y)

    def _btn_primary(self, parent: tk.Frame, text: str, command) -> tk.Button:
        return tk.Button(
            parent,
            text=text,
            bg=Theme.ACCENT_DARK,
            fg="#041311",
            font=("Segoe UI", 11, "bold"),
            relief=tk.FLAT,
            padx=20,
            pady=12,
            cursor="hand2",
            activebackground=Theme.ACCENT,
            activeforeground="#041311",
            command=command,
        )

    def _btn_secondary(self, parent: tk.Frame, text: str, command) -> tk.Button:
        return tk.Button(
            parent,
            text=text,
            bg=Theme.SURFACE,
            fg=Theme.TEXT,
            font=("Segoe UI", 10),
            relief=tk.FLAT,
            padx=16,
            pady=11,
            cursor="hand2",
            activebackground=Theme.BORDER,
            activeforeground=Theme.TEXT,
            highlightbackground=Theme.BORDER,
            highlightthickness=1,
            command=command,
        )

    def _build_home(self, parent: tk.Frame) -> None:
        # Hero banner
        hero = tk.Frame(parent, bg=Theme.BG2, highlightbackground=Theme.BORDER, highlightthickness=1)
        hero.pack(fill=tk.X, padx=12, pady=(12, 8))
        hero_inner = tk.Frame(hero, bg=Theme.BG2, padx=18, pady=16)
        hero_inner.pack(fill=tk.X)
        left = tk.Frame(hero_inner, bg=Theme.BG2)
        left.pack(side=tk.LEFT, fill=tk.X, expand=True)
        tk.Label(left, text="Centre de sécurité Aegis One",
                 bg=Theme.BG2, fg=Theme.TEXT, font=("Segoe UI", 16, "bold")).pack(anchor="w")
        tk.Label(left, text="Analyse signature/heuristique avec quarantaine et journalisation. Les moteurs IA indisponibles sont désactivés automatiquement.",
                 bg=Theme.BG2, fg=Theme.TEXT2, font=("Segoe UI", 10), wraplength=700, justify="left").pack(anchor="w", pady=(4, 0))
        stats = tk.Frame(hero_inner, bg=Theme.BG2)
        stats.pack(side=tk.RIGHT, padx=(12, 0))
        # Real stats from DB
        try:
            import database_manager as db
            st = db.get_stats()
        except Exception:
            st = {"scans": 0, "threats": 0, "quarantined": 0}
        for val, lbl, color in [
            (str(st.get("scans", 0)), "Scans", Theme.ACCENT),
            (str(st.get("threats", 0)), "Menaces", Theme.RED if st.get("threats") else Theme.GREEN),
            (str(st.get("quarantined", 0)), "Quarantaine", Theme.ORANGE),
        ]:
            pill = tk.Frame(stats, bg=Theme.CARD_ELEVATED, highlightbackground=Theme.BORDER_SUBTLE, highlightthickness=1)
            pill.pack(side=tk.LEFT, padx=4)
            tk.Label(pill, text=val, bg=Theme.CARD_ELEVATED, fg=color, font=("Segoe UI", 14, "bold"), padx=12, pady=6).pack()
            tk.Label(pill, text=lbl, bg=Theme.CARD_ELEVATED, fg=Theme.TEXT2, font=("Segoe UI", 8), padx=12, pady=2).pack()

        # Security Score & Protection status
        score_card = make_card(parent)
        score_card.pack(fill=tk.X, padx=12, pady=(0, 8))
        sc_inner = tk.Frame(score_card, bg=Theme.CARD_ELEVATED)
        sc_inner.pack(fill=tk.X, padx=14, pady=14)

        try:
            import database_manager as _db
            _st = _db.get_stats()
            _last = _st.get("last_scan")
        except Exception:
            _st = {"scans": 0, "threats": 0, "quarantined": 0}
            _last = None
        score = 100
        if not _st.get("scans"): score -= 25
        threats = int(_st.get("threats") or 0)
        quarantined = int(_st.get("quarantined") or 0)
        score -= min(40, threats * 8)
        score -= min(15, quarantined * 3)
        if not _last: score -= 10
        score -= 10  # RT stub
        score = max(5, min(100, score))
        score_color = Theme.GREEN if score >= 80 else Theme.ORANGE if score >= 55 else Theme.RED
        score_label = "Excellent" if score >= 80 else "Attention" if score >= 55 else "Risque élevé"

        top = tk.Frame(sc_inner, bg=Theme.CARD_ELEVATED)
        top.pack(fill=tk.X)
        left_sc = tk.Frame(top, bg=Theme.CARD_ELEVATED)
        left_sc.pack(side=tk.LEFT, fill=tk.X, expand=True)
        tk.Label(left_sc, text="Score de sécurité", bg=Theme.CARD_ELEVATED, fg=Theme.ACCENT,
                 font=Theme.FONT_SECTION).pack(anchor="w")
        tk.Label(left_sc, text=f"{score}/100  ·  {score_label}", bg=Theme.CARD_ELEVATED, fg=score_color,
                 font=("Segoe UI", 20, "bold")).pack(anchor="w", pady=(2, 4))
        bar_bg = tk.Frame(left_sc, bg=Theme.BG3, height=10)
        bar_bg.pack(fill=tk.X, pady=(0, 6))
        bar_bg.pack_propagate(False)
        bar_fg = tk.Frame(bar_bg, bg=score_color, height=10)
        bar_fg.place(relx=0, rely=0, relwidth=score/100.0, relheight=1.0)
        tk.Label(left_sc, text="Indicatif uniquement — basé sur scans, menaces, quarantaine, activité récente (pas une garantie).",
                 bg=Theme.CARD_ELEVATED, fg=Theme.MUTED, font=Theme.FONT_SMALL, wraplength=520, justify="left").pack(anchor="w")

        # Engine health
        eng_row = tk.Frame(sc_inner, bg=Theme.CARD_ELEVATED)
        eng_row.pack(fill=tk.X, pady=(10, 0))
        tk.Label(eng_row, text="État des moteurs:", bg=Theme.CARD_ELEVATED, fg=Theme.TEXT2, font=Theme.FONT_SMALL).pack(side=tk.LEFT)
        try:
            from scan_orchestrator import ScanOrchestrator
            _engh = ScanOrchestrator().get_engine_health().get("engines", {})
        except Exception:
            _engh = {"signature": True, "ai_risk": False, "deep_learning": False, "advanced_ai": False}
        for name, ok in _engh.items():
            clr = Theme.GREEN if ok else Theme.RED
            txt = f" {'●'} {name}: {'actif' if ok else 'indisponible'} "
            tk.Label(eng_row, text=txt, bg=Theme.CARD_ELEVATED, fg=clr, font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT, padx=2)

        right_sc = tk.Frame(top, bg=Theme.CARD_ELEVATED)
        right_sc.pack(side=tk.RIGHT, padx=(20, 0))
        checks = [
            ("Scan récent", bool(_st.get("scans")), "Lancez un scan" if not _st.get("scans") else "OK"),
            ("Menaces actives", threats == 0, f"{threats} détectée(s)" if threats else "Aucune"),
            ("Quarantaine", quarantined == 0, f"{quarantined} fichier(s)" if quarantined else "Vide"),
            ("Protection RT", False, "Stub / non actif"),
        ]
        for name, ok, detail in checks:
            row = tk.Frame(right_sc, bg=Theme.CARD_ELEVATED)
            row.pack(anchor="e", pady=1)
            dot = "●" if ok else "●"
            clr = Theme.GREEN if ok else Theme.ORANGE
            tk.Label(row, text=dot, bg=Theme.CARD_ELEVATED, fg=clr, font=("Segoe UI", 9)).pack(side=tk.LEFT)
            tk.Label(row, text=f" {name}: ", bg=Theme.CARD_ELEVATED, fg=Theme.TEXT2, font=Theme.FONT_SMALL).pack(side=tk.LEFT)
            tk.Label(row, text=detail, bg=Theme.CARD_ELEVATED, fg=Theme.TEXT, font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT)

        opt_card = make_card(parent)
        opt_card.pack(fill=tk.X, padx=12, pady=(0, 8))
        opt_inner = tk.Frame(opt_card, bg=Theme.CARD_ELEVATED)
        opt_inner.pack(fill=tk.X, padx=14, pady=12)

        tk.Label(
            opt_inner,
            text="Options d’analyse",
            bg=Theme.CARD_ELEVATED,
            fg=Theme.ACCENT,
            font=Theme.FONT_SECTION,
        ).pack(anchor=tk.W, pady=(0, 8))

        tk.Checkbutton(
            opt_inner,
            text="Isoler automatiquement en quarantaine si menace détectée (recommandé plutôt que supprimer)",
            variable=self._auto_delete,
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT2,
            activebackground=Theme.CARD_ELEVATED,
            selectcolor=Theme.BG3,
            font=Theme.FONT_SMALL,
            activeforeground=Theme.TEXT,
        ).pack(anchor=tk.W, pady=(0, 4))

        tk.Checkbutton(
            opt_inner,
            text="Module IA sur fichiers à risque (.exe, .dll, scripts…) — fusion ML + signatures (plus lent)",
            variable=self._use_ai_fusion,
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT2,
            activebackground=Theme.CARD_ELEVATED,
            selectcolor=Theme.BG3,
            font=Theme.FONT_SMALL,
            activeforeground=Theme.TEXT,
        ).pack(anchor=tk.W)

        scan_card = make_card(parent)
        scan_card.pack(fill=tk.X, padx=12, pady=(0, 8))
        scan_inner = tk.Frame(scan_card, bg=Theme.CARD_ELEVATED)
        scan_inner.pack(fill=tk.X, padx=14, pady=14)

        tk.Label(
            scan_inner,
            text="Actions de scan",
            bg=Theme.CARD_ELEVATED,
            fg=Theme.ACCENT,
            font=Theme.FONT_SECTION,
        ).pack(anchor=tk.W, pady=(0, 12))

        bf = tk.Frame(scan_inner, bg=Theme.CARD_ELEVATED)
        bf.pack(fill=tk.X)

        def action_card(parent, icon, title, desc, cmd, accent=False):
            bg = Theme.ACCENT_DIM if accent else Theme.SURFACE
            bd = Theme.ACCENT_DARK if accent else Theme.BORDER
            card = tk.Frame(parent, bg=bg, highlightbackground=bd, highlightthickness=1, cursor="hand2")
            card.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
            inner = tk.Frame(card, bg=bg, padx=14, pady=14)
            inner.pack(fill=tk.X)
            ico = tk.Label(inner, text=icon, bg=bg, fg=Theme.ACCENT if accent else Theme.TEXT,
                           font=("Segoe UI Emoji", 20))
            ico.pack(anchor="w")
            tk.Label(inner, text=title, bg=bg, fg=Theme.TEXT,
                     font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(6, 2))
            tk.Label(inner, text=desc, bg=bg, fg=Theme.TEXT2,
                     font=("Segoe UI", 9), wraplength=220, justify="left").pack(anchor="w")
            for w in [card, inner, ico] + list(inner.winfo_children()):
                w.bind("<Button-1>", lambda e, c=cmd: c())
            return card

        action_card(bf, "⚡", "Scan rapide", "Analyse les zones sensibles (Downloads, Desktop, Documents).", self._run_quick_scan, accent=True)
        action_card(bf, "🛡️", "Scan complet PC", "Analyse approfondie du profil utilisateur.", self._run_full_scan)
        action_card(bf, "📁", "Scanner un dossier", "Choisissez un dossier spécifique à analyser.", self._run_folder_scan)

        log_card = make_card(parent)
        log_card.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))
        log_inner = tk.Frame(log_card, bg=Theme.CARD_ELEVATED)
        log_inner.pack(fill=tk.BOTH, expand=True, padx=14, pady=(12, 12))

        tk.Label(
            log_inner,
            text="Journal d’activité",
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT2,
            font=Theme.FONT_SECTION,
        ).pack(anchor=tk.W, pady=(0, 6))

        self._log = scrolledtext.ScrolledText(
            log_inner,
            height=12,
            bg=Theme.BG,
            fg=Theme.TEXT,
            insertbackground=Theme.ACCENT_GLOW,
            font=self._mono,
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=Theme.BORDER_SUBTLE,
            wrap=tk.WORD,
        )
        self._log.pack(fill=tk.BOTH, expand=True)
        self._append_log("Bienvenue dans Aegis One.\nSélectionnez un scan rapide, complet ou un dossier pour commencer.\n\n")

    def _build_cyber_tab(self, parent: tk.Frame) -> None:
        intro_card = make_card(parent)
        intro_card.pack(fill=tk.X, padx=12, pady=(12, 8))
        intro_inner = tk.Frame(intro_card, bg=Theme.CARD_ELEVATED)
        intro_inner.pack(fill=tk.X, padx=14, pady=12)

        intro = (
            "Les menaces réelles mélangent souvent : backdoors dans des applis ou scripts, "
            "code obfusqué (base64, PowerShell encodé, « ASCII tricks »), malware que les gros antivirus "
            "ratent encore, et contrôle à distance (RAT) via Internet. Personne ne peut promettre 100 % "
            "de détection — il faut plusieurs couches : scan complet du PC, analyse de scripts, "
            "vérification des connexions réseau, mises à jour Windows, et éviter d’exécuter des fichiers douteux."
        )
        tk.Label(
            intro_inner,
            text=intro,
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT2,
            font=Theme.FONT_SMALL,
            wraplength=820,
            justify="left",
        ).pack(anchor=tk.W)

        act_card = make_card(parent)
        act_card.pack(fill=tk.X, padx=12, pady=(0, 8))
        act_inner = tk.Frame(act_card, bg=Theme.CARD_ELEVATED)
        act_inner.pack(fill=tk.X, padx=14, pady=12)

        tk.Label(
            act_inner,
            text="Outils cyber-défense",
            bg=Theme.CARD_ELEVATED,
            fg=Theme.ACCENT,
            font=Theme.FONT_SECTION,
        ).pack(anchor=tk.W, pady=(0, 8))

        bf = tk.Frame(act_inner, bg=Theme.CARD_ELEVATED)
        bf.pack(fill=tk.X)
        self._btn_primary(bf, "Audit réseau / MAC / ports", self._run_cyber_audit).pack(
            side=tk.LEFT, padx=(0, 8)
        )
        self._btn_secondary(
            bf, "Scripts obfusqués (console)", lambda: self._launch_tool("encrypted_script_detector.py", True)
        ).pack(side=tk.LEFT, padx=(0, 8))
        self._btn_secondary(bf, "Scan complet PC", self._run_full_scan).pack(side=tk.LEFT, padx=(0, 8))
        self._btn_secondary(
            bf, "Module IA — fichier", lambda: self._launch_tool("ai_security_module.py", False)
        ).pack(side=tk.LEFT)

        bf2 = tk.Frame(act_inner, bg=Theme.CARD_ELEVATED)
        bf2.pack(fill=tk.X, pady=(10, 0))
        self._btn_secondary(
            bf2,
            "Radar surveillance / accès distant",
            self._run_surveillance_radar,
        ).pack(side=tk.LEFT, padx=(0, 8))
        self._btn_secondary(bf2, "Ouvrir SandMan (Sandboxie)", self._open_sandman).pack(
            side=tk.LEFT, padx=(0, 8)
        )
        self._btn_secondary(
            bf2,
            "Lancer radar (console)",
            lambda: self._launch_tool("surveillance_radar.py", True),
        ).pack(side=tk.LEFT)

        log_card = make_card(parent)
        log_card.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))
        log_inner = tk.Frame(log_card, bg=Theme.CARD_ELEVATED)
        log_inner.pack(fill=tk.BOTH, expand=True, padx=14, pady=12)

        tk.Label(
            log_inner,
            text="Résultats audit",
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT2,
            font=Theme.FONT_SECTION,
        ).pack(anchor=tk.W, pady=(0, 6))

        self._cyber_log = scrolledtext.ScrolledText(
            log_inner,
            height=14,
            bg=Theme.BG,
            fg=Theme.TEXT,
            insertbackground=Theme.ACCENT_GLOW,
            font=self._mono,
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=Theme.BORDER_SUBTLE,
            wrap=tk.WORD,
        )
        self._cyber_log.pack(fill=tk.BOTH, expand=True)
        self._cyber_log.insert(
            tk.END,
            "Audit réseau, puis « Radar surveillance » (processus + ports + démarrage).\n",
        )

    def _cyber_append(self, text: str) -> None:
        self._cyber_log.insert(tk.END, text)
        self._cyber_log.see(tk.END)

    def _run_cyber_audit(self) -> None:
        def worker() -> None:
            try:
                from cyber_defense_audit import run_quick_audit

                lines, w = run_quick_audit()
                report = "\n".join(lines) + f"\n\n--- Alertes heuristiques : {w} ---\n\n"
                self.root.after(0, lambda: self._cyber_append(report))
            except Exception as exc:
                self.root.after(0, lambda e=str(exc): self._cyber_append(f"\n[Erreur audit] {e}\n"))

        self._cyber_append("\n--- Audit en cours… ---\n")
        threading.Thread(target=worker, daemon=True).start()

    def _run_surveillance_radar(self) -> None:
        def worker() -> None:
            try:
                from surveillance_radar import run_surveillance_report

                report = run_surveillance_report()
                self.root.after(0, lambda: self._cyber_append(report))
            except Exception as exc:
                self.root.after(0, lambda e=str(exc): self._cyber_append(f"\n[Erreur radar] {e}\n"))

        self._cyber_append("\n--- Radar surveillance en cours… ---\n")
        threading.Thread(target=worker, daemon=True).start()

    def _open_sandman(self) -> None:
        try:
            from config import load_config

            from sandboxie_launcher import find_sandman_exe

            cfg = load_config()
            sm = find_sandman_exe(str(cfg.get("sandboxie_start_exe") or ""))
            if sm and os.path.isfile(sm):
                os.startfile(sm)
            else:
                messagebox.showinfo(
                    APP_DISPLAY_NAME,
                    "SandMan.exe introuvable.\nInstallez Sandboxie-Plus ou définissez "
                    "« sandboxie_start_exe » vers Start.exe dans la config.",
                )
        except Exception as exc:
            messagebox.showerror(APP_DISPLAY_NAME, str(exc))

    def _copy_sandboxie_example(self) -> None:
        try:
            from config import load_config

            from sandboxie_launcher import build_tool_example_command

            cfg = load_config()
            box = (
                self._sandboxie_box_var.get()
                if hasattr(self, "_sandboxie_box_var")
                else str(cfg.get("sandboxie_box") or "DefaultBox")
            )
            line = build_tool_example_command(
                _project_root(),
                box=box,
                module_name="update_manager",
                configured_start=str(cfg.get("sandboxie_start_exe") or ""),
            )
            if not line:
                messagebox.showwarning(
                    APP_DISPLAY_NAME,
                    "Start.exe introuvable. Installez Sandboxie ou renseignez sandboxie_start_exe.",
                )
                return
            self.root.clipboard_clear()
            self.root.clipboard_append(line)
            self.root.update()
            messagebox.showinfo(
                APP_DISPLAY_NAME,
                "Exemple copié dans le presse-papiers (lance update_manager dans le bac).\n"
                "Collez dans cmd.exe ou ajustez le module.",
            )
        except Exception as exc:
            messagebox.showerror(APP_DISPLAY_NAME, str(exc))

    def _build_resources_tab(self, parent: tk.Frame) -> None:
        """Vue processus lourds + CPU / RAM / swap / réseau (psutil)."""
        wrap = make_card(parent)
        wrap.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        inner = tk.Frame(wrap, bg=Theme.CARD_ELEVATED)
        inner.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        tk.Label(
            inner,
            text="Surveillance ressources",
            bg=Theme.CARD_ELEVATED,
            fg=Theme.ACCENT,
            font=Theme.FONT_SECTION,
        ).pack(anchor=tk.W)
        tk.Label(
            inner,
            text=(
                "Indicateurs utiles pour repérer miners, malware bruyant ou exfil réseau. "
                "Ce n’est pas un antivirus : croise avec Task Manager si besoin."
            ),
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT2,
            font=Theme.FONT_SMALL,
            wraplength=820,
            justify="left",
        ).pack(anchor=tk.W, pady=(0, 8))

        self._res_summary = tk.StringVar(
            value="Clique sur « Actualiser » (pip install psutil si manquant)."
        )
        tk.Label(
            inner,
            textvariable=self._res_summary,
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT,
            font=Theme.FONT_SMALL,
            wraplength=820,
            justify="left",
        ).pack(anchor=tk.W, pady=(0, 6))

        bar = tk.Frame(inner, bg=Theme.CARD_ELEVATED)
        bar.pack(fill=tk.X, pady=(0, 8))
        self._btn_primary(bar, "Actualiser", self._refresh_resources_view).pack(side=tk.LEFT, padx=(0, 8))
        tk.Checkbutton(
            bar,
            text="Actualiser auto (3 s)",
            variable=self._resources_auto,
            command=self._on_resources_auto_change,
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT,
            font=Theme.FONT_UI,
            selectcolor=Theme.BG,
            activebackground=Theme.CARD_ELEVATED,
        ).pack(side=tk.LEFT)

        self._res_status = tk.StringVar(value="")
        tk.Label(
            inner,
            textvariable=self._res_status,
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT2,
            font=Theme.FONT_SMALL,
        ).pack(anchor=tk.W, pady=(0, 6))

        tree_frame = tk.Frame(inner, bg=Theme.CARD_ELEVATED)
        tree_frame.pack(fill=tk.BOTH, expand=True)
        cols = ("name", "pid", "cpu", "ram", "thr", "conn")
        self._res_tree = ttk.Treeview(
            tree_frame,
            columns=cols,
            show="headings",
            height=16,
            selectmode=tk.BROWSE,
        )
        self._res_tree.heading("name", text="Processus")
        self._res_tree.heading("pid", text="PID")
        self._res_tree.heading("cpu", text="CPU %")
        self._res_tree.heading("ram", text="RAM (Mo)")
        self._res_tree.heading("thr", text="Threads")
        self._res_tree.heading("conn", text="Conn. réseau")
        self._res_tree.column("name", width=260, minwidth=120)
        self._res_tree.column("pid", width=72, anchor=tk.E)
        self._res_tree.column("cpu", width=72, anchor=tk.E)
        self._res_tree.column("ram", width=88, anchor=tk.E)
        self._res_tree.column("thr", width=64, anchor=tk.E)
        self._res_tree.column("conn", width=96, anchor=tk.E)
        sy = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self._res_tree.yview)
        self._res_tree.configure(yscrollcommand=sy.set)
        self._res_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sy.pack(side=tk.RIGHT, fill=tk.Y)

    def _on_resources_auto_change(self) -> None:
        if self._resources_after_id is not None:
            try:
                self.root.after_cancel(self._resources_after_id)
            except Exception:
                pass
            self._resources_after_id = None
        if self._resources_auto.get():
            self._resources_auto_tick()

    def _resources_auto_tick(self) -> None:
        if not self._resources_auto.get():
            return
        self._refresh_resources_view()
        self._resources_after_id = self.root.after(3000, self._resources_auto_tick)

    def _refresh_resources_view(self) -> None:
        self._res_gen += 1
        gen = self._res_gen
        self._res_status.set("Échantillonnage…")

        def worker() -> None:
            try:
                import psutil
            except ImportError:
                self.root.after(
                    0,
                    lambda: self._apply_resources_error(
                        gen,
                        "Module psutil introuvable. Installez : pip install psutil",
                    ),
                )
                return

            vm = psutil.virtual_memory()
            swap = psutil.swap_memory()
            cpu_total = psutil.cpu_percent(interval=0.2)
            n_a = psutil.net_io_counters()
            dt_net = 0.28
            time.sleep(dt_net)
            n_b = psutil.net_io_counters()
            up_kbps = (n_b.bytes_sent - n_a.bytes_sent) / dt_net / 1024.0
            down_kbps = (n_b.bytes_recv - n_a.bytes_recv) / dt_net / 1024.0

            for p in psutil.process_iter():
                try:
                    p.cpu_percent(interval=None)
                except Exception:
                    pass
            time.sleep(0.22)
            rows: list[tuple[str, int, float, float, int, int]] = []
            for p in psutil.process_iter():
                try:
                    cpu = p.cpu_percent(interval=None)
                    with p.oneshot():
                        rss_mb = p.memory_info().rss / (1024.0 * 1024.0)
                        name = p.name()
                        pid = p.pid
                        nth = p.num_threads()
                    nconn = 0
                    try:
                        nconn = len(p.net_connections(kind="inet"))
                    except Exception:
                        pass
                    rows.append((name or "?", pid, float(cpu), float(rss_mb), int(nth), int(nconn)))
                except Exception:
                    pass
            rows.sort(key=lambda x: (x[2], x[3]), reverse=True)
            rows = rows[:48]
            hdr = (
                float(cpu_total),
                float(vm.percent),
                float(vm.used) / (1024.0**3),
                float(vm.total) / (1024.0**3),
                float(swap.percent),
                float(swap.used) / (1024.0**3),
                float(swap.total) / (1024.0**3),
                float(up_kbps),
                float(down_kbps),
            )
            if gen == self._res_gen:
                self.root.after(0, lambda: self._apply_resources_rows(gen, hdr, rows))

        threading.Thread(target=worker, daemon=True).start()

    def _apply_resources_error(self, gen: int, msg: str) -> None:
        if gen != self._res_gen:
            return
        self._res_summary.set(msg)
        self._res_status.set("")

    def _apply_resources_rows(
        self,
        gen: int,
        hdr: tuple[float, ...],
        rows: list[tuple[str, int, float, float, int, int]],
    ) -> None:
        if gen != self._res_gen:
            return
        (
            cpu_total,
            vm_pct,
            vm_u_g,
            vm_t_g,
            sw_pct,
            sw_u_g,
            sw_t_g,
            up_kbps,
            down_kbps,
        ) = hdr
        self._res_summary.set(
            f"CPU global : {cpu_total:.0f} %   |   RAM : {vm_pct:.0f} % "
            f"({vm_u_g:.1f} / {vm_t_g:.1f} Go)   |   Swap : {sw_pct:.0f} % "
            f"({sw_u_g:.1f} / {sw_t_g:.1f} Go)   |   Réseau (~) : ↑ {up_kbps:.0f}  ↓ {down_kbps:.0f} Ko/s"
        )
        self._res_status.set(f"Top {len(rows)} processus (tri CPU puis RAM). Conn. = sockets IPv4/6 (peut nécessiter droits admin).")
        for item in self._res_tree.get_children():
            self._res_tree.delete(item)
        for name, pid, cpu, ram_mb, thr, nconn in rows:
            self._res_tree.insert(
                "",
                tk.END,
                values=(
                    (name or "?")[:70],
                    pid,
                    f"{cpu:.1f}",
                    f"{ram_mb:.0f}",
                    thr,
                    nconn,
                ),
            )

    def _build_sandboxie_toolbar(self, inner: tk.Frame) -> None:
        """Option Sandboxie-Plus / Classic pour lancer les outils dans un bac isolé."""
        try:
            from config import load_config

            cfg = load_config()
        except Exception:
            cfg = {}
        try:
            from sandboxie_launcher import find_start_exe, status_line
        except Exception:

            def find_start_exe(_x: str = "") -> str | None:  # type: ignore[misc]
                return None

            def status_line(_x: str = "") -> str:
                return "Module sandboxie_launcher introuvable."

        row = tk.Frame(inner, bg=Theme.CARD_ELEVATED)
        row.pack(fill=tk.X, pady=(0, 6))
        tk.Label(
            row,
            text="Sandboxie",
            bg=Theme.CARD_ELEVATED,
            fg=Theme.ACCENT,
            font=Theme.FONT_UI,
        ).pack(side=tk.LEFT, padx=(0, 8))
        self._sandboxie_var = tk.BooleanVar(value=bool(cfg.get("sandboxie_launch_tools")))
        self._sandboxie_box_var = tk.StringVar(value=str(cfg.get("sandboxie_box") or "DefaultBox"))
        tk.Checkbutton(
            row,
            text="Lancer les outils dans le bac à sable",
            variable=self._sandboxie_var,
            command=self._persist_sandboxie,
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT,
            font=Theme.FONT_SMALL,
            selectcolor=Theme.BG,
            activebackground=Theme.CARD_ELEVATED,
        ).pack(side=tk.LEFT, padx=(0, 10))
        tk.Label(row, text="Bac :", bg=Theme.CARD_ELEVATED, fg=Theme.TEXT2, font=Theme.FONT_SMALL).pack(
            side=tk.LEFT
        )
        ent = tk.Entry(
            row,
            textvariable=self._sandboxie_box_var,
            width=16,
            bg=Theme.BG,
            fg=Theme.TEXT,
            insertbackground=Theme.ACCENT_GLOW,
            font=Theme.FONT_SMALL,
        )
        ent.pack(side=tk.LEFT, padx=(4, 0))
        ent.bind("<FocusOut>", lambda _e: self._persist_sandboxie())

        custom = str(cfg.get("sandboxie_start_exe") or "").strip()
        detected = find_start_exe(custom)
        hint = status_line(custom)
        tk.Label(
            inner,
            text=hint,
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT2 if detected else Theme.MUTED,
            font=Theme.FONT_SMALL,
            wraplength=820,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(0, 6))

        row2 = tk.Frame(inner, bg=Theme.CARD_ELEVATED)
        row2.pack(fill=tk.X, pady=(0, 10))
        self._btn_secondary(row2, "Ouvrir SandMan", self._open_sandman).pack(
            side=tk.LEFT, padx=(0, 8)
        )
        self._btn_secondary(
            row2, "Copier ex. ligne (bac + module)", self._copy_sandboxie_example
        ).pack(side=tk.LEFT)

    def _persist_sandboxie(self) -> None:
        try:
            from config import load_config, save_config

            c = load_config()
            c["sandboxie_launch_tools"] = bool(self._sandboxie_var.get())
            c["sandboxie_box"] = (self._sandboxie_box_var.get() or "DefaultBox").strip() or "DefaultBox"
            save_config(c)
        except Exception:
            pass

    def _build_tools(self, parent: tk.Frame) -> None:
        wrap = make_card(parent)
        wrap.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        inner = tk.Frame(wrap, bg=Theme.CARD_ELEVATED)
        inner.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        tk.Label(
            inner,
            text="Bibliothèque de modules",
            bg=Theme.CARD_ELEVATED,
            fg=Theme.ACCENT,
            font=Theme.FONT_SECTION,
        ).pack(anchor=tk.W, pady=(0, 4))
        tk.Label(
            inner,
            text="GUI = fenêtre graphique · Console = invite de commandes séparée",
            bg=Theme.CARD_ELEVATED,
            fg=Theme.TEXT2,
            font=Theme.FONT_SMALL,
            wraplength=800,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(0, 10))

        self._build_sandboxie_toolbar(inner)

        cv = tk.Canvas(inner, bg=Theme.CARD_ELEVATED, highlightthickness=0)
        sb = ttk.Scrollbar(inner, orient="vertical", command=cv.yview)
        scroll_inner = tk.Frame(cv, bg=Theme.CARD_ELEVATED)

        def _inner_cfg(_event=None) -> None:
            cv.configure(scrollregion=cv.bbox("all"))

        scroll_inner.bind("<Configure>", _inner_cfg)
        win_id = cv.create_window((0, 0), window=scroll_inner, anchor="nw")

        def _cv_cfg(e: tk.Event) -> None:
            cv.itemconfigure(win_id, width=max(1, int(e.width)))

        cv.bind("<Configure>", _cv_cfg)
        cv.configure(yscrollcommand=sb.set)
        cv.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.RIGHT, fill=tk.Y)

        def _wheel(e: tk.Event) -> None:
            if sys.platform == "darwin":
                cv.yview_scroll(-1 * int(getattr(e, "delta", 0)), "units")
            else:
                cv.yview_scroll(int(-1 * (e.delta / 120)), "units")

        cv.bind("<Enter>", lambda _e: cv.bind_all("<MouseWheel>", _wheel))
        cv.bind("<Leave>", lambda _e: cv.unbind_all("<MouseWheel>"))

        base = _project_root()
        r, c = 0, 0
        for label, fname, use_console in _ALL_TOOLS:
            if not fname:
                sep = tk.Label(
                    scroll_inner,
                    text=label,
                    bg=Theme.CARD_ELEVATED,
                    fg=Theme.MUTED,
                    font=Theme.FONT_SECTION,
                )
                sep.grid(row=r, column=0, columnspan=2, sticky="w", padx=4, pady=(12, 4))
                r += 1
                c = 0
                continue
            path = os.path.join(base, fname)
            if not os.path.isfile(path):
                continue

            tag = " (console)" if use_console else ""
            tk.Button(
                scroll_inner,
                text=f"{label}{tag}",
                bg=Theme.CARD,
                fg=Theme.TEXT,
                font=Theme.FONT_UI,
                width=38,
                anchor=tk.W,
                relief=tk.FLAT,
                padx=12,
                pady=9,
                cursor="hand2",
                activebackground=Theme.ACCENT_DARK,
                activeforeground=Theme.BG,
                command=lambda fn=fname, cons=use_console: self._launch_tool(fn, cons),
            ).grid(row=r, column=c, padx=4, pady=4, sticky="ew")
            c += 1
            if c > 1:
                c, r = 0, r + 1
        if c == 1:
            r += 1
        scroll_inner.columnconfigure(0, weight=1)
        scroll_inner.columnconfigure(1, weight=1)

    def _launch_tool(self, script_name: str, console: bool) -> None:
        _spawn_tool([script_name], console=console)
        self._append_log(f"Lancement : {script_name}{' (console)' if console else ''}\n")

    def _append_log(self, text: str) -> None:
        self._log.insert(tk.END, text)
        self._log.see(tk.END)

    def _log_safe(self, text: str) -> None:
        self.root.after(0, lambda: self._append_log(text))

    def _set_scanning(self, busy: bool) -> None:
        self._scanning = busy
        if hasattr(self, "_status_var"):
            self._status_var.set(
                "Analyse en cours…" if busy else "Prêt · Sélectionne un type de scan"
            )

    def _open_settings(self) -> None:
        from settings_panel import SettingsWindow

        SettingsWindow(parent=self.root)

    def _open_about(self) -> None:
        from settings_panel import AboutWindow

        AboutWindow(parent=self.root)

    def _run_quick_scan(self) -> None:
        self._start_scan("quick")

    def _run_full_scan(self) -> None:
        if not messagebox.askyesno(
            APP_DISPLAY_NAME,
            "Le scan complet analyse tout le PC et peut prendre longtemps.\nContinuer ?",
        ):
            return
        self._start_scan("full")

    def _run_folder_scan(self) -> None:
        path = filedialog.askdirectory(title="Dossier à analyser")
        if not path:
            return
        self._start_scan("folder", path)

    def _persist_ai_pref(self) -> None:
        try:
            from config import load_config, save_config

            c = load_config()
            c["use_ai_detection"] = bool(self._use_ai_fusion.get())
            save_config(c)
        except Exception:
            pass

    def _start_scan(self, mode: str, folder: str | None = None) -> None:
        if self._scanning:
            messagebox.showinfo(APP_DISPLAY_NAME, "Un scan est déjà en cours.")
            return

        self._persist_ai_pref()

        def cb(_lvl: str, msg: str) -> None:
            self._log_safe(msg + "\n")

        def worker() -> None:
            try:
                from deep_system_scan import DeepSystemScanner

                ad = self._auto_delete.get()
                use_ai = self._use_ai_fusion.get()
                scanner = DeepSystemScanner(
                    callback=lambda l, m: cb(l, m),
                    auto_delete=ad,
                    use_ai_fusion=use_ai,
                )
                if mode == "quick":
                    scanner.start_quick_scan()
                elif mode == "full":
                    scanner.start_full_scan()
                else:
                    scanner.running = True
                    scanner.stats = {k: 0 for k in scanner.stats}
                    scanner.threats = []
                    scanner.log(f"Scan du dossier : {folder}")
                    scanner._scan_directory(folder or "", max_depth=12)
                    scanner.running = False
                    scanner._print_summary()
            except Exception as exc:
                self._log_safe(f"\n[Erreur] {exc}\n")
            finally:
                self.root.after(0, lambda: self._set_scanning(False))

        self._set_scanning(True)
        self._append_log("\n--- Démarrage scan ---\n")
        self._scan_thread = threading.Thread(target=worker, daemon=True)
        self._scan_thread.start()


def attach_dashboard(root: tk.Tk) -> MainDashboard:
    return MainDashboard(root)
