# -*- coding: utf-8 -*-
"""
Repérage heuristique « qui peut voir / contrôler le PC » — complément aux scans fichiers / réseau.

Méthode A : processus + ligne de commande (outils d’accès à distance, capture, RAT connus).
Méthode B : entrées Run (HKCU / HKLM) suspectes — lecture registre locale uniquement.
Ce n’est pas une preuve de malware : croiser avec Task Manager et l’audit réseau.
"""

from __future__ import annotations

import os
import sys
from typing import Any, Dict, List, Tuple

# (sous-chaîne minuscule à chercher dans name+exe+cmdline, libellé)
_PROCESS_HINTS: Tuple[Tuple[str, str], ...] = (
    ("teamviewer", "Accès à distance — TeamViewer"),
    ("anydesk", "Accès à distance — AnyDesk"),
    ("rustdesk", "Accès à distance — RustDesk"),
    ("supremo", "Accès à distance — Supremo"),
    ("ammyy", "Accès à distance — Ammyy Admin"),
    ("radmin", "Accès à distance — Radmin"),
    ("logmein", "Accès à distance — LogMeIn"),
    ("splashtop", "Accès à distance — Splashtop"),
    ("screenconnect", "Accès à distance — ScreenConnect"),
    ("bomgar", "Accès à distance — Bomgar / BeyondTrust"),
    ("dwagent", "Agent distant — DWService / similaire"),
    ("nssm", "Service NSSM (souvent wrapper — vérifier la cible)"),
    ("parsecd", "Parsec — streaming / contrôle distant"),
    ("sunlogin", "Sunlogin — contrôle distant (souvent CN)"),
    ("todesk", "ToDesk — contrôle distant"),
    ("ultravnc", "VNC — UltraVNC"),
    ("winvnc", "VNC — serveur"),
    ("tightvnc", "VNC — TightVNC"),
    ("vncserver", "VNC — serveur"),
    ("meshagent", "MeshCentral — agent"),
    ("tailscale", "Réseau overlay — Tailscale (souvent légitime)"),
    ("zerotier", "Réseau overlay — ZeroTier"),
    ("ngrok", "Tunnel — ngrok (souvent test dev, parfois abus)"),
    ("frp", "Tunnel — FRP / fast reverse proxy"),
    ("mstsc", "Client Connexion Bureau à distance (RDP)"),
    ("chrome_remote", "Chrome Remote Desktop"),
    ("bdcam", "Capture — Bandicam"),
    ("obs64", "Capture / stream — OBS"),
    ("obs32", "Capture / stream — OBS"),
    ("camtasia", "Capture — Camtasia"),
    ("snagit", "Capture — Snagit"),
    ("nvidia share", "ShadowPlay / partage NVIDIA"),
    ("discord", "Discord (voix/écran — contexte social)"),
    ("skype", "Skype"),
    ("zoom", "Zoom"),
    ("teams", "Microsoft Teams"),
    ("slack", "Slack"),
    ("keylogger", "Mot-clé « keylogger » (suspect)"),
    ("blackshades", "RAT connu (indicateur)"),
    ("njrat", "RAT connu (indicateur)"),
    ("asyncrat", "RAT connu (indicateur)"),
    ("quasar", "RAT connu (indicateur)"),
)

# Ports d’écoute souvent liés à l’accès distant (informationnel ; peut échouer sans admin)
_LISTEN_PORTS: Dict[int, str] = {
    3389: "RDP (Bureau à distance Windows)",
    5900: "VNC courant",
    5901: "VNC display :1",
    5800: "VNC web",
    5938: "TeamViewer (souvent)",
    7070: "AnyDesk (parfois)",
    2112: "Radmin (parfois)",
}


def _process_report() -> Tuple[List[str], int]:
    lines: List[str] = []
    hits: Dict[int, Tuple[str, str]] = {}
    try:
        import psutil
    except ImportError:
        return ["[psutil non installé — pip install psutil]\n"], 0

    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            pid = int(p.info.get("pid") or 0)
            name = (p.info.get("name") or "").lower()
            exe = (p.info.get("exe") or "").lower()
            proc = psutil.Process(pid)
            cmd = " ".join(proc.cmdline() or []).lower()
            blob = f"{name} {exe} {cmd}"
            for needle, label in _PROCESS_HINTS:
                if needle in blob and pid not in hits:
                    disp = exe or name or "?"
                    hits[pid] = (label, disp[:120])
        except Exception:
            continue

    lines.append("--- A) Processus / lignes de commande (heuristique) ---\n")
    if not hits:
        lines.append("Aucun motif « accès distant / capture / RAT » évident dans les noms/cmdlines.\n")
    else:
        for pid, (label, disp) in sorted(hits.items(), key=lambda x: x[0]):
            lines.append(f"  PID {pid} — {label}\n      {disp}\n")
    lines.append(f"\nOccurrences uniques : {len(hits)}\n")
    return lines, len(hits)


def _listen_ports_report() -> List[str]:
    lines: List[str] = ["--- B) Ports TCP en écoute (aperçu ; admin = plus de détails) ---\n"]
    try:
        import psutil

        seen: Dict[int, List[int]] = {}
        for c in psutil.net_connections(kind="inet"):
            st = getattr(c, "status", None)
            if st is None or str(st).upper() != "LISTEN" or c.laddr is None:
                continue
            port = int(c.laddr.port)
            if port in _LISTEN_PORTS:
                seen.setdefault(port, []).append(c.pid or 0)
        if not seen:
            lines.append("Aucun des ports « sensibles » listés n’est vu en LISTEN (ou accès refusé).\n")
        else:
            for port in sorted(seen.keys()):
                label = _LISTEN_PORTS.get(port, "?")
                pids = sorted(set(seen[port]))
                lines.append(f"  Port {port} — {label} — PID : {', '.join(str(x) for x in pids)}\n")
    except Exception as exc:
        lines.append(f"  (Impossible de lister les connexions : {exc})\n")
    return lines


def _run_registry_hints() -> List[str]:
    lines: List[str] = ["--- C) Démarrage Windows — clés Run (indices) ---\n"]
    try:
        import winreg
    except ImportError:
        lines.append("  (winreg indisponible)\n")
        return lines

    suspicious = (
        "temp",
        "appdata\\local\\temp",
        "powershell",
        "cmd.exe /c",
        "mshta",
        "rundll32",
        "regsvr32",
        "bitsadmin",
        "teamviewer",
        "anydesk",
        "vnc",
    )
    roots = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ]
    found_any = False
    for root, path in roots:
        try:
            k = winreg.OpenKey(root, path, 0, winreg.KEY_READ)
        except OSError:
            continue
        i = 0
        hive = "HKCU" if root == winreg.HKEY_CURRENT_USER else "HKLM"
        while True:
            try:
                name, value, _ = winreg.EnumValue(k, i)
                i += 1
                low = f"{name} {value}".lower()
                if any(s in low for s in suspicious):
                    found_any = True
                    lines.append(f"  [{hive}\\Run] {name}\n      → {value[:200]}{'…' if len(value) > 200 else ''}\n")
            except OSError:
                break
        try:
            k.Close()
        except Exception:
            pass
    if not found_any:
        lines.append("Aucune entrée Run « à surveiller » selon heuristiques simples (chemins temp/PowerShell/outils RA).\n")
    return lines


def run_surveillance_report() -> str:
    """Rapport texte unique pour le tableau de bord."""
    parts: List[str] = []
    parts.append("=== Radar surveillance / accès distant (heuristique) ===\n")
    parts.append(
        "Complète l’audit réseau et le scan fichiers : ici on regarde processus, ports d’écoute, et Run.\n\n"
    )
    pl, n = _process_report()
    parts.extend(pl)
    parts.append("\n")
    parts.extend(_listen_ports_report())
    parts.append("\n")
    parts.extend(_run_registry_hints())
    parts.append(
        "\n---\nRappel : faux positifs possibles (outils légitimes, jeux, VPN). "
        "Vérifie le chemin de l’exe et l’onglet « PC & ressources » pour la charge CPU/RAM.\n"
    )
    return "".join(parts)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(run_surveillance_report())
