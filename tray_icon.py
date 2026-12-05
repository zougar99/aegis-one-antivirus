# -*- coding: utf-8 -*-
"""
Tray icon for Aegis One Antivacy.

System tray integration with context menu for scan options,
threat visibility, and quick access to dashboard.
"""

from __future__ import annotations

import os
import sys
import threading
import time


def create_tray_for_app(root) -> object:
    """Create system tray icon for the antivirus application."""
    try:
        from pystray import Icon, MenuItem, Menu
        from PIL import Image
        
        # Try to load the application icon
        icon_path = None
        for name in ("aegis_one.ico", "app_icon.ico", "antivirus_icon.ico"):
            p = os.path.join(os.path.dirname(root.winfo_parent() if hasattr(root, 'winfo_parent') else '', '..'), name)
            if os.path.isfile(p):
                icon_path = p
                break
        
        if icon_path is None:
            # Try current directory
            for name in ("aegis_one.ico", "app_icon.ico", "antivirus_icon.ico"):
                if os.path.isfile(name):
                    icon_path = name
                    break
        
        # Create a simple default icon if none found
        if icon_path is None:
            # Create a simple surface
            img = Image.new('RGB', (64, 64), color='#2DD4BF')
            icon_path = img
        
        def on_quit(icon, item):
            icon.stop()
            sys.exit(0)
        
        def show_dashboard(icon, item):
            root.deiconify()
            root.lift()
            root.focus_force()
        
        menu = Menu(
            MenuItem('Show Dashboard', show_dashboard),
            MenuItem('Quit', on_quit),
        )
        
        icon = Icon("Aegis One", icon_path, "Aegis One Antivirus", menu)
        # Run the tray event loop on a daemon thread so callers can keep using Tk.
        threading.Thread(target=icon.run, daemon=True).start()
        return icon
        
    except ImportError:
        # pystray not available, return None
        return None
    except Exception as e:
        print(f"[Tray Icon] Error creating tray: {e}", file=sys.stderr)
        return None