# -*- coding: utf-8 -*-
"""
Analyse sémantique des scripts (PS1, BAT, VBS, JS, HTA, WSF) pour compléter les motifs binaires.
Scores 0–100 + raisons (tags) — utilisé par deep_system_scan et feature_extractor.
"""

from __future__ import annotations

import math
import os
import re
from typing import Any, Dict, List, Tuple

# Extensions traitées comme « script texte »
SCRIPT_TEXT_EXTENSIONS = frozenset({
    ".ps1", ".psm1", ".psd1",
    ".bat", ".cmd",
    ".vbs", ".vbe", ".wsf", ".wsh",
    ".js", ".jse",
    ".hta", ".sct",
})

# (regex sur texte UTF-8, poids brut, identifiant court)
_RULES: List[Tuple[re.Pattern[str], int, str]] = [
    # PowerShell — exécution / contournement
    (re.compile(r"(?i)-(?:enc(?:odedcommand)?|e)\s+[a-z0-9+/=]{30,}"), 88, "PS.EncodedCommand"),
    (re.compile(r"(?i)bypass\s+.{0,40}execution\s*policy"), 78, "PS.BypassExecutionPolicy"),
    (re.compile(r"(?i)-(?:windowstyle|w)\s+hidden"), 72, "PS.WindowHidden"),
    (re.compile(r"(?i)(?:invoke-expression|\biex\b)\s*[\(\{]"), 80, "PS.InvokeExpression"),
    (re.compile(r"(?i)(?:invoke-webrequest|\biwr\b|downloadstring|downloadfile)"), 76, "PS.WebDownload"),
    (re.compile(r"(?i)\[system\.net\.(servicepointmanager|webrequest)\]"), 68, "PS.DotNetWeb"),
    (re.compile(r"(?i)frombase64string|::frombase64"), 74, "PS.Base64Load"),
    (re.compile(r"(?i)amsiscanbuffer|amsiutils|amsiinitfailed"), 85, "PS.AMSIBypass"),
    (re.compile(r"(?i)reflection\.assembly|::load\(|loadwithpartialname"), 70, "PS.ReflectionLoad"),
    (re.compile(r"(?i)(?:set-mppreference|disable(?:realtime|ioav)monitoring)"), 82, "PS.DefenderTamper"),
    (re.compile(r"(?i)start-process\s+.{0,80}-windowstyle\s+hidden"), 75, "PS.HiddenStartProcess"),
    (re.compile(r"(?i)register-wmievent|__eventfilter|permanent.*consumer"), 78, "PS.WMIPersistence"),
    (re.compile(r"(?i)net\.webclient|new-object\s+.*webclient", re.I), 72, "PS.WebClientObj"),
    (re.compile(r"(?i)compress-archive|io\.compression\.gzipstream"), 55, "PS.Compression"),
    (re.compile(r"(?i)securestring|convertto-securestring"), 48, "PS.SecureString"),
    # Batch / cmd
    (re.compile(r"(?i)certutil\s+-(?:decode|urlcache|encode)"), 80, "BAT.CertutilAbuse"),
    (re.compile(r"(?i)bitsadmin\s+/(?:transfer|create)"), 72, "BAT.Bitsadmin"),
    (re.compile(r"(?i)mshta\s+(?:https?|vbscript|javascript)"), 84, "BAT.MshtaRemote"),
    (re.compile(r"(?i)regsvr32\s+/(?:s|i)\s+https?:"), 82, "BAT.Regsvr32URL"),
    (re.compile(r"(?i)rundll32\s+.{0,120}\.(?:dll|url)"), 68, "BAT.Rundll32Suspicious"),
    (re.compile(r"(?i)for\s+/[lf].{0,200}%%"), 40, "BAT.ObfuscatedFor"),
    (re.compile(r"(?i)set\s+\w=\s*ch\s*r\s*\("), 65, "BAT.CharObfuscation"),
    (re.compile(r"(?i)wmic\s+.{0,80}(?:process\s+call\s+create|shadowcopy)"), 70, "BAT.WMICAbuse"),
    (re.compile(r"(?i)powershell\s+-(?:enc|e)\s+"), 85, "BAT.LaunchEncodedPS"),
    # VBScript / JScript
    (re.compile(r"(?i)createobject\s*\(\s*[\"']wscript\.shell[\"']"), 62, "VBS.WScriptShell"),
    (re.compile(r"(?i)createobject\s*\(\s*[\"']shell\.application[\"']"), 58, "VBS.ShellApplication"),
    (re.compile(r"(?i)document\.write\s*\(.*unescape"), 70, "JS.DocumentUnescape"),
    (re.compile(r"(?i)eval\s*\(\s*(?:atob|unescape|string\.fromcharcode)"), 78, "JS.EvalDecodeChain"),
    (re.compile(r"(?i)activexobject\s*\(\s*[\"']wscript\.shell"), 72, "JS.ActiveXShell"),
    (re.compile(r"(?i)<script[^>]+language\s*=\s*[\"']?vbscript", re.I), 55, "HTA.VBScript"),
    # Réseau / persistance génériques
    (re.compile(r"(?i)(?:reverse|bind)[_-]?shell"), 88, "Script.ReverseShellPhrase"),
    (re.compile(r"(?i)schtasks\s+/create|cron\.|startup\\"), 65, "Script.PersistenceHint"),
    (re.compile(r"(?i)mimikatz|sekurlsa|lsadump", re.I), 95, "Script.CredToolRef"),
]


def _line_entropy(line: str) -> float:
    if not line or len(line) < 64:
        return 0.0
    raw = line.encode("utf-8", errors="ignore")
    if len(raw) < 32:
        return 0.0
    freq: Dict[int, int] = {}
    for b in raw:
        freq[b] = freq.get(b, 0) + 1
    ent = 0.0
    ln = len(raw)
    for c in freq.values():
        p = c / ln
        ent -= p * math.log2(p)
    return ent


def analyze_script_content(file_path: str, content: bytes, max_text: int = 1_200_000) -> Dict[str, Any]:
    """
    Retourne script_score 0–100, raisons (tags), et métadonnées légères.
    """
    out: Dict[str, Any] = {
        "script_score": 0,
        "reasons": [],
        "line_entropy_max": 0.0,
        "is_script_path": False,
    }
    ext = os.path.splitext(file_path or "")[1].lower()
    out["is_script_path"] = ext in SCRIPT_TEXT_EXTENSIONS

    if not content:
        return out

    text = content[:max_text].decode("utf-8", errors="ignore")
    low = text.lower()

    weights: List[int] = []
    tags: List[str] = []

    for rx, w, tag in _RULES:
        if rx.search(text) or rx.search(low):
            weights.append(w)
            if tag not in tags:
                tags.append(tag)

    base = max(weights) if weights else 0
    n = len(weights)
    # Bonus empilement : plusieurs familles indépendantes = risque plus haut
    stack = min(28, max(0, n - 1) * 7)

    # Ligne la plus « random » (obfuscation type concat / base64 inline)
    le_max = 0.0
    for line in text.splitlines():
        e = _line_entropy(line.strip())
        if e > le_max:
            le_max = e
    out["line_entropy_max"] = round(le_max, 3)
    ent_bonus = 0
    if le_max > 7.85 and base >= 50:
        ent_bonus = min(18, int((le_max - 7.5) * 6))

    score = min(100, base + stack + ent_bonus)
    out["script_score"] = score
    out["reasons"] = tags[:24]

    return out


def is_script_extension(ext: str) -> bool:
    return ext.lower() in SCRIPT_TEXT_EXTENSIONS
