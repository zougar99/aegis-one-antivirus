# -*- coding: utf-8 -*-
"""
Notification system for Aegis One Antivirus.

Provides Windows notification functionality for scan events,
threat detection, and system alerts.
"""

from __future__ import annotations

import os
import sys


def show_notification(title: str, message: str, timeout: int = 5) -> bool:
    """Display a Windows notification."""
    try:
        from win10toast import ToastNotifier
        toaster = ToastNotifier()
        toaster.show_toast(title, message, duration=timeout, threaded=True)
        return True
    except Exception:
        pass
    
    try:
        from plyer import notification
        notification.notify(
            title=title,
            message=message,
            app_name="Aegis One",
            timeout=timeout,
        )
        return True
    except Exception:
        pass
    
    # Fallback: print to console
    print(f"[NOTIFICATION] {title}: {message}")
    return False


def show_error(title: str, message: str) -> bool:
    """Display an error notification."""
    return show_notification(f"Error: {title}", message)


def show_scan_complete(file_path: str, threat_found: bool, risk_score: int) -> None:
    """Show scan completion notification."""
    threat_text = "Threat detected" if threat_found else "No threat found"
    show_notification(
        "Scan Complete",
        f"{threat_text} - {file_path} (Score: {risk_score})",
        timeout=8,
    )

def show_windows_notification(title: str, message: str, timeout: int = 5, icon: str = "info") -> bool:
    """Compatibility wrapper used by MASTER_ANTIVIRUS.py."""
    return show_notification(title, message, timeout=timeout)
