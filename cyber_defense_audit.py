# -*- coding: utf-8 -*-
"""
Audit rapide cyber-défense : interfaces / MAC, connexions TCP actives,
ports souvent liés à backdoors ou miners, Tor, écoute locale, fichier hosts.

Complète le scan disque (deep_system_scan) et le détecteur de scripts obfusqués.
"""

from __future__ import annotations

import os
import sys
from typing import List, Tuple

try:
    from deep_system_scan import EXFIL_INDICATORS, SUSPICIOUS_PORTS
except ImportError:
    SUSPICIOUS_PORTS = {
        4444: "Metasploit",
        5555: "Backdoor",
        6666: "Backdoor",
        31337: "BackOrifice",
        12345: "NetBus",
        54321: "Backdoor",
        1337: "Backdoor",
        9999: "Backdoor",
        8888: "Backdoor",
        3333: "Miner",
        14444: "Miner",
        14433: "Miner",
        45700: "Miner",
        2222: "Backdoor",
    }
    EXFIL_INDICATORS = {"tor_ports": [9050, 9150]}


def run_quick_audit() -> Tuple[List[str], int]:
    lines: List[str] = []
    warnings = 0

    try:
        import psutil
    except ImportError:
        lines.append("psutil non installé — exécutez : pip install psutil")
        return lines, 1

    tor_ports = set(EXFIL_INDICATORS.get("tor_ports", []))

    af_link = getattr(psutil, "AF_LINK", None)
    lines.append("=== Interfaces & adresses MAC ===")
    for name, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if af_link is not None and a.family == af_link and a.address:
                lines.append(f"  {name}: {a.address}")
    if len(lines) == 1:
        lines.append("  (aucune MAC listée — normal sur certaines configs)")

    lines.append("")
    lines.append("=== Connexions TCP établies (triées : ports suspects en premier) ===")
    rows: List[Tuple[int, str]] = []
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status != "ESTABLISHED" or not conn.raddr:
                continue
            ip, port = conn.raddr.ip, conn.raddr.port
            prio = 0
            tag = ""
            if port in SUSPICIOUS_PORTS:
                prio = 2
                tag = f" ⚠ SUSPECT ({SUSPICIOUS_PORTS[port]})"
                warnings += 1
            elif port in tor_ports:
                prio = 1
                tag = " ⚠ possible Tor/proxy"
                warnings += 1
            proc = "?"
            if conn.pid:
                try:
                    proc = psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc = "?"
            rows.append(
                (prio, f"  -> {ip}:{port}  PID {conn.pid or '?'} ({proc}){tag}")
            )
        rows.sort(key=lambda x: (-x[0], x[1]))
        if not rows:
            lines.append("  (aucune connexion établie listée — ou accès refusé sans admin)")
        for _, text in rows[:120]:
            lines.append(text)
        if len(rows) > 120:
            lines.append(f"  ... {len(rows) - 120} autres connexions non affichees")
    except (psutil.AccessDenied, PermissionError):
        lines.append("  Accès partiel — relance en administrateur pour tout voir.")
        warnings += 1

    lines.append("")
    lines.append("=== Ecoute locale (ports >= 1024) ===")
    listen_seen: dict[int, int] = {}
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status != "LISTEN" or not conn.laddr:
                continue
            p = conn.laddr.port
            if p < 1024:
                continue
            if p not in listen_seen and conn.pid:
                listen_seen[p] = conn.pid
        for p in sorted(listen_seen.keys())[:50]:
            lines.append(f"  LISTEN :{p}  PID {listen_seen[p]}")
        if len(listen_seen) > 50:
            lines.append(f"  ... et {len(listen_seen) - 50} autres ports en ecoute")
        if not listen_seen:
            lines.append("  (rien listé ou accès limité)")
    except Exception as exc:
        lines.append(f"  {exc}")

    hosts = os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        "System32",
        "drivers",
        "etc",
        "hosts",
    )
    lines.append("")
    lines.append(f"=== Fichier hosts ===")
    lines.append(f"  {hosts}")
    if os.path.isfile(hosts):
        try:
            with open(hosts, "r", encoding="utf-8", errors="replace") as f:
                nontrivial = []
                for ln in f:
                    s = ln.strip().lstrip("\ufeff")
                    if s and not s.startswith("#"):
                        nontrivial.append(s)
            if not nontrivial:
                lines.append("  (uniquement commentaires / vide)")
            else:
                for ln in nontrivial[:40]:
                    lines.append(f"  {ln}")
                    lowered = ln.lower()
                    if "pastebin" in lowered or "bit.ly" in lowered or "\t" in ln:
                        if "127.0.0.1" not in lowered and "::1" not in lowered:
                            warnings += 1
                if len(nontrivial) > 40:
                    lines.append(f"  ... {len(nontrivial) - 40} autres lignes")
        except OSError as exc:
            lines.append(f"  lecture impossible: {exc}")
    else:
        lines.append("  fichier introuvable")

    lines.append("")
    lines.append("=== Rappel ===")
    lines.append(
        "Les RAT et backdoors utilisent souvent le port 443 (HTTPS) ou des ports banals — "
        "ce rapport ne remplace pas un scan complet ni une analyse de scripts."
    )
    lines.append(
        "Enchaîne : Scan complet PC + Détecteur scripts chiffrés / obfusqués depuis le tableau de bord."
    )

    return lines, warnings


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    lines, w = run_quick_audit()
    print("\n".join(lines))
    print(f"\nAlertes heuristiques (ports Tor / backdoor connus / hosts suspects): {w}")
    sys.exit(0 if w == 0 else 1)


if __name__ == "__main__":
    main()
