# -*- coding: utf-8 -*-
"""
Antivirus AI Scanner — lanceur de compatibilité (MASTER_ANTIVIRUS.py).

Mode Python (ce fichier) : ouvre toujours le tableau de bord + protection temps réel.
Pour lancer l'EXE packagé depuis ce script : AEGIS_SPAWN_DIST_EXE=1 (ou AI_SCANNER_SPAWN_DIST_EXE=1)

EXE PyInstaller (frozen) : même interface (tableau de bord).
"""

from __future__ import annotations

import os
import sys


def _project_dir() -> str:
    return os.path.dirname(os.path.abspath(__file__))


def _frozen_app_dir() -> str:
    """Répertoire de l'EXE utilisateur (pas _MEIPASS)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return _project_dir()


def _launch_executable(base_dir: str) -> int | None:
    try:
        from brand import EXE_STEM
    except ImportError:
        EXE_STEM = "AI_Antivirus_Pro"
    candidates = [
        os.path.join(base_dir, "dist", f"{EXE_STEM}.exe"),
        os.path.join(base_dir, f"{EXE_STEM}.exe"),
    ]
    for exe_path in candidates:
        if os.path.exists(exe_path):
            try:
                os.startfile(exe_path)  # type: ignore[attr-defined]
                return 0
            except Exception:
                return 1
    return None


def _run_desktop_app() -> int:
    """Tableau de bord + moniteur temps réel (sources ou EXE PyInstaller)."""
    try:
        import database_manager as db
        db.init_db()
    except Exception:
        pass
    app_dir = _frozen_app_dir()
    try:
        os.chdir(app_dir)
    except OSError:
        pass

    monitor = None
    try:
        from realtime_monitor import RealTimeMonitor

        monitor = RealTimeMonitor()
        monitor.start_monitoring()
    except Exception:
        pass

    try:
        from notification_system import show_windows_notification
        from brand import APP_DISPLAY_NAME
    except ImportError:
        APP_DISPLAY_NAME = "Antivirus AI Scanner"
        show_windows_notification = None  # type: ignore[assignment]

    if show_windows_notification:
        try:
            show_windows_notification(
                APP_DISPLAY_NAME,
                "Protection temps réel active — tableau de bord ouvert.",
                4,
                "info",
            )
        except Exception:
            pass

    try:
        import tkinter as tk
        from main_dashboard import MainDashboard
        from tray_icon import create_tray_for_app
    except Exception as exc:
        print(f"[Antivirus AI Scanner] Impossible d'ouvrir le tableau de bord : {exc}", file=sys.stderr)
        if monitor is not None:
            try:
                monitor.stop_monitoring()
            except Exception:
                pass
        return 1

    root = tk.Tk()
    MainDashboard(root)
    has_tray = [False]

    def _open_or_focus_main() -> None:
        root.deiconify()
        root.lift()
        root.focus_force()

    tray = None
    try:
        tray = create_tray_for_app(root)
        tray.on_show_callback = _open_or_focus_main
        has_tray[0] = True
    except Exception:
        tray = None

    root.mainloop()

    if monitor is not None:
        try:
            monitor.stop_monitoring()
        except Exception:
            pass
    return 0


def main() -> int:
    if getattr(sys, "frozen", False):
        return _run_desktop_app()

    base_dir = _project_dir()
    # Déclencher dist\<EXE_STEM>.exe au lieu du code Python (optionnel).
    flag = (
        os.environ.get("AI_SCANNER_SPAWN_DIST_EXE", "").strip().lower()
        or os.environ.get("AEGIS_SPAWN_DIST_EXE", "").strip().lower()
    )
    if flag in ("1", "true", "yes"):
        launched = _launch_executable(base_dir)
        if launched is not None:
            return launched

    return _run_desktop_app()


if __name__ == "__main__":
    raise SystemExit(main())