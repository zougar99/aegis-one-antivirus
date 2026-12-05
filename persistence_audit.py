"""Persistence audit — find auto-start and autorun entries.

File scanning answers "is this file malicious?". It does not answer the question
that actually matters after an infection: *what will run again on the next boot?*
Malware persists through run keys, startup folders, scheduled tasks, services and
WMI subscriptions; a scanner that only walks user folders misses all of it.

This module enumerates those locations **read-only** and scores each entry. It
never deletes, disables or edits anything — it reports, and the user decides.

Platform coverage:
  * Windows — HKCU/HKLM Run & RunOnce, Winlogon Shell/Userinit, IFEO debuggers,
    startup folders, scheduled tasks, auto-start services, WMI consumers
  * Linux   — XDG autostart, systemd user + system units, cron, shell profiles
  * macOS   — LaunchAgents / LaunchDaemons, login items

Scoring is transparent: each entry lists the reasons that contributed, and the
`evidence` field explains the score so a user can disagree with it.
"""

from __future__ import annotations

import fnmatch
import os
import platform
import re
import shutil
import subprocess
from typing import Any, Dict, Iterable, List, Optional, Tuple

from aegis_log import debug_exc

NO_WINDOW = 0x08000000 if os.name == "nt" else 0

# Directories that usually hold user content, not launcher payloads. An autorun
# entry pointing here is far more suspicious than one pointing at Program Files.
USER_WRITABLE_HINTS = (
    "\\temp\\", "/tmp/", "\\downloads\\", "/downloads/", "\\appdata\\local\\temp",
    "\\desktop\\", "/desktop/", "\\public\\", "/var/tmp/",
)
SYSTEM_HINTS = (
    "\\windows\\system32", "\\program files", "/usr/bin/", "/usr/lib/", "/bin/",
    "/usr/libexec", "/system/", "/usr/sbin/",
)

# Living-off-the-land binaries: legitimate tools attackers abuse to hide.
LOLBINS = (
    "powershell", "pwsh", "cmd.exe", "wscript", "cscript", "mshta", "rundll32",
    "regsvr32", "certutil", "bitsadmin", "curl", "wget", "bash -c", "sh -c",
)
SUSPICIOUS_ARGS = (
    "-enc", "-encodedcommand", "frombase64string", "downloadstring", "iex(",
    "iex (", "hidden", "-windowstyle hidden", "/c start", "invoke-expression",
    "http://", "https://",
)
# Piping straight into an interpreter is the actual red flag (`curl x | sh`).
PIPE_TO_INTERPRETER = re.compile(
    r"\|\s*(ba)?sh\b|\|\s*python[0-9.]*|\|\s*perl\b|\|\s*node\b", re.I
)

MAX_ENTRIES = 800


class Entry(dict):
    """One persistence entry. Dict for easy JSON export."""


def _entry(location: str, name: str, command: str, source: str,
           enabled: bool = True) -> Entry:
    return Entry(
        location=location,
        name=name or "",
        command=(command or "").strip(),
        source=source,
        enabled=enabled,
        risk_score=0,
        severity="clean",
        reasons=[],
        evidence=[],
    )


# --------------------------------------------------------------------- scoring ---
def _executable(command: str) -> str:
    """Best-effort extraction of the program an entry will run."""
    cmd = (command or "").strip()
    if not cmd:
        return ""
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else cmd.strip('"')
    # prefer a path-looking token, else the first token
    for token in cmd.split():
        if os.path.sep in token or "/" in token or token.lower().endswith((".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js")):
            return token.strip('"')
    return cmd.split()[0].strip('"')


def score_entry(entry: Entry) -> Entry:
    reasons: List[str] = []
    evidence: List[Dict[str, Any]] = []
    score = 0
    cmd = entry["command"]
    low = cmd.lower()
    exe = _executable(cmd)
    exe_low = exe.lower()

    if not cmd:
        reasons.append("Empty command")
        score += 40
        evidence.append({"signal": "empty", "score": 40, "detail": "no command to run"})

    for hint in LOLBINS:
        if re.search(rf"(^|[\\/\s]){re.escape(hint)}(\s|$)", low):
            reasons.append(f"Runs a command interpreter ({hint})")
            score += 22
            evidence.append({"signal": "lolbin", "score": 22, "detail": hint})
            break

    for arg in SUSPICIOUS_ARGS:
        if arg in low:
            reasons.append(f"Suspicious argument: {arg}")
            score += 18
            evidence.append({"signal": "suspicious_arg", "score": 18, "detail": arg})

    if PIPE_TO_INTERPRETER.search(cmd):
        reasons.append("Pipes downloaded content into an interpreter")
        score += 30
        evidence.append({"signal": "pipe_to_shell", "score": 30, "detail": cmd[:80]})

    if any(h in low for h in USER_WRITABLE_HINTS):
        reasons.append("Launches from a user-writable/temp directory")
        score += 25
        evidence.append({"signal": "user_writable", "score": 25, "detail": exe or cmd[:60]})

    system_owned = any(h in exe_low for h in SYSTEM_HINTS)
    if (
        exe
        and exe not in ("rundll32", "svchost.exe")
        and not system_owned
        and os.path.isabs(exe)
        and not os.path.exists(exe)
    ):
        # An orphaned entry pointing outside system paths is worth a look: it is
        # how a removed dropper leaves a dangling launcher behind.
        reasons.append("Target does not exist (orphaned entry)")
        score += 12
        evidence.append({"signal": "missing_target", "score": 12, "detail": exe})

    if "\\" in cmd and exe and exe.endswith((".ps1", ".vbs", ".js", ".bat", ".cmd")):
        reasons.append("Script payload")
        score += 16
        evidence.append({"signal": "script_payload", "score": 16, "detail": os.path.basename(exe)})

    if low.count("http://") + low.count("https://"):
        reasons.append("Fetches over the network at launch")
        score += 20
        evidence.append({"signal": "network_fetch", "score": 20, "detail": "url in command"})

    suspicious_name = ("update", "svchost", "system", "windows", "microsoft")
    if any(s in entry["name"].lower() for s in suspicious_name) and (
        any(h in low for h in USER_WRITABLE_HINTS) or any(l in low for l in LOLBINS)
    ):
        reasons.append("Impersonates a system component")
        score += 15
        evidence.append({"signal": "masquerade", "score": 15, "detail": entry["name"]})

    score = max(0, min(100, score))
    entry["risk_score"] = score
    entry["reasons"] = reasons
    entry["evidence"] = evidence
    if score >= 75:
        entry["severity"] = "critical"
    elif score >= 55:
        entry["severity"] = "high"
    elif score >= 35:
        entry["severity"] = "medium"
    elif score >= 15:
        entry["severity"] = "low"
    else:
        entry["severity"] = "clean"
    return entry


# ------------------------------------------------------------------ collectors ---
def _run(cmd: List[str], timeout: int = 12) -> str:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            creationflags=NO_WINDOW,
        )
        return (proc.stdout or "") + (proc.stderr or "")
    except Exception:
        debug_exc("persistence", "run " + " ".join(cmd[:2]))
        return ""


def _windows() -> List[Entry]:
    entries: List[Entry] = []
    try:
        import winreg  # type: ignore
    except Exception:
        return entries

    run_keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM Run (WOW64)"),
    ]
    for root, path, label in run_keys:
        try:
            with winreg.OpenKey(root, path) as key:
                i = 0
                while True:
                    try:
                        name, value, _kind = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    entries.append(score_entry(_entry(label, name, str(value), "registry")))
                    i += 1
        except Exception:
            continue

    # Winlogon hijacks: normally userinit.exe / explorer.exe
    for value_name, label in (("Shell", "Winlogon Shell"), ("Userinit", "Winlogon Userinit")):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon") as key:
                value, _ = winreg.QueryValueEx(key, value_name)
                text = str(value)
                entry = score_entry(_entry(label, value_name, text, "registry"))
                expected = "userinit.exe" if value_name == "Userinit" else "explorer.exe"
                if expected not in text.lower():
                    entry["risk_score"] = min(100, entry["risk_score"] + 45)
                    entry["severity"] = "critical" if entry["risk_score"] >= 75 else "high"
                    entry["reasons"].append(f"Replaced {expected}")
                    entry["evidence"].append({"signal": "winlogon_hijack", "score": 45, "detail": text[:80]})
                entries.append(entry)
        except Exception:
            continue

    # Image File Execution Options: a Debugger value silently runs instead.
    try:
        base = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub) as k:
                        dbg, _ = winreg.QueryValueEx(k, "Debugger")
                        if dbg:
                            e = score_entry(_entry(f"IFEO · {sub}", sub, str(dbg), "registry"))
                            e["risk_score"] = min(100, e["risk_score"] + 30)
                            e["severity"] = "critical" if e["risk_score"] >= 75 else "high"
                            e["reasons"].append("Debugger shim (hijacks a named program)")
                            entries.append(e)
                except OSError:
                    continue
    except Exception:
        pass

    # Startup folders
    for env, label in (("APPDATA", "User Startup"), ("PROGRAMDATA", "All-users Startup")):
        base = os.environ.get(env)
        if not base:
            continue
        folder = os.path.join(base, r"Microsoft\Windows\Start Menu\Programs\Startup")
        try:
            for name in os.listdir(folder):
                full = os.path.join(folder, name)
                if os.path.isfile(full):
                    e = score_entry(_entry(label, name, full, "startup_folder"))
                    if name.lower().endswith((".lnk", ".url")):
                        e["reasons"].append("Shortcut launcher")
                    entries.append(e)
        except Exception:
            continue

    # Scheduled tasks (schtasks CSV is the only stable, non-localised source)
    out = _run(["schtasks", "/query", "/fo", "csv", "/v"])
    for row in _parse_schtasks(out):
        entries.append(score_entry(_entry("Scheduled task", row.get("TaskName", ""), row.get("Task To Run", ""), "task")))

    # Auto-start services
    out = _run(["sc", "query", "type=", "service", "state=", "all"])
    for name, display in _parse_sc(out):
        out2 = _run(["sc", "qc", name])
        path = _parse_sc_qc(out2)
        if path:
            e = score_entry(_entry("Service", f"{display or name}", path, "service"))
            entries.append(e)

    # WMI event consumers — fileless persistence that survives reboots
    out = _run(["powershell", "-NoProfile", "-Command",
                "Get-CimInstance -Namespace root\\subscription -Class __EventConsumer "
                "| Select-Object Name,CommandLineTemplate | Format-List"])
    for name, cmd in _parse_wmi(out):
        e = score_entry(_entry("WMI consumer", name, cmd, "wmi"))
        e["risk_score"] = min(100, e["risk_score"] + 35)
        e["severity"] = "critical" if e["risk_score"] >= 75 else "high"
        e["reasons"].append("WMI subscription (fileless persistence)")
        entries.append(e)
    return entries


def _parse_schtasks(text: str) -> Iterable[Dict[str, str]]:
    import csv
    import io

    try:
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            name = (row.get("TaskName") or "").strip()
            run = (row.get("Task To Run") or "").strip()
            if not run or run.lower() in ("n/a", "none"):
                continue
            if name.startswith("\\Microsoft\\") and "\\Windows\\" in name:
                continue  # built-in maintenance tasks add noise, not signal
            yield {"TaskName": name, "Task To Run": run}
    except Exception:
        return


def _parse_sc(text: str) -> Iterable[Tuple[str, str]]:
    name = ""
    display = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("SERVICE_NAME:"):
            name = s.split(":", 1)[1].strip()
        elif s.startswith("DISPLAY_NAME:"):
            display = s.split(":", 1)[1].strip()
        elif not s and name:
            yield name, display
            name = display = ""
    if name:
        yield name, display


def _parse_sc_qc(text: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if s.upper().startswith("BINARY_PATH_NAME"):
            return s.split(":", 1)[1].strip()
    return ""


def _parse_wmi(text: str) -> Iterable[Tuple[str, str]]:
    name = ""
    cmd = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Name"):
            name = s.split(":", 1)[1].strip() if ":" in s else ""
        elif s.startswith("CommandLineTemplate"):
            cmd = s.split(":", 1)[1].strip() if ":" in s else ""
        elif not s and (name or cmd):
            if cmd:
                yield name, cmd
            name = cmd = ""
    if cmd:
        yield name, cmd


def _linux() -> List[Entry]:
    entries: List[Entry] = []
    home = os.path.expanduser("~")

    def parse_desktop(path: str, label: str) -> None:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except Exception:
            return
        name = ""
        for line in text.splitlines():
            low = line.strip()
            if low.startswith("Name=") and not name:
                name = low.split("=", 1)[1]
            if low.startswith("Exec="):
                cmd = low.split("=", 1)[1]
                e = score_entry(_entry(label, name or os.path.basename(path), cmd, "autostart"))
                e["details_path"] = path
                entries.append(e)
                return

    autostart_dirs = [
        os.path.join(home, ".config/autostart"),
        "/etc/xdg/autostart",
    ]
    for folder in autostart_dirs:
        if not os.path.isdir(folder):
            continue
        for name in sorted(os.listdir(folder))[:200]:
            if name.endswith(".desktop"):
                parse_desktop(os.path.join(folder, name), "XDG autostart")

    # systemd units that are enabled (the ones that actually start at boot)
    for base in (os.path.join(home, ".config/systemd/user"), "/etc/systemd/system", "/lib/systemd/system"):
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base))[:400]:
            if not name.endswith((".service", ".timer")):
                continue
            full = os.path.join(base, name)
            if not os.path.islink(full) and os.path.exists(full):
                try:
                    with open(full, "r", encoding="utf-8", errors="replace") as fh:
                        text = fh.read(200_000)
                except Exception:
                    continue
                m = re.search(r"^ExecStart=(.*)$", text, re.M)
                if not m:
                    continue
                if name.endswith(".timer") and "wantedby" not in text.lower():
                    continue
                if "WantedBy=multi-user.target" not in text and "WantedBy=default.target" not in text and name.startswith(("aegis",)):
                    continue
                e = score_entry(_entry("systemd unit", name, m.group(1), "systemd"))
                e["details_path"] = full
                entries.append(e)

    # cron: user crontab, /etc/crontab, /etc/cron.d
    cron_sources = [(os.path.join(home, ".crontab"), "user crontab")]
    for folder in ("/var/spool/cron", "/var/spool/cron/crontabs", "/etc/cron.d"):
        if os.path.isdir(folder):
            try:
                for name in os.listdir(folder):
                    cron_sources.append((os.path.join(folder, name), "cron.d"))
            except Exception:
                continue
    if os.path.isfile("/etc/crontab"):
        cron_sources.append(("/etc/crontab", "system crontab"))
    for path, label in cron_sources:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    s = line.strip()
                    if not s or s.startswith("#") or "=" in s.split()[0]:
                        continue
                    parts = s.split()
                    if len(parts) < 6:
                        continue
                    command = " ".join(parts[5:])
                    e = score_entry(_entry(f"{label} {path}", parts[0], command, "cron"))
                    if "Wget" in command or "curl" in command or "/tmp/" in command:
                        e["risk_score"] = min(100, e["risk_score"] + 15)
                    entries.append(e)
        except Exception:
            continue

    # shell profiles: a curl|bash line is classic
    for profile in (".bashrc", ".profile", ".zshrc", ".bash_profile"):
        path = os.path.join(home, profile)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for i, line in enumerate(fh, 1):
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    if any(k in s for k in ("curl ", "wget ", "eval ", "base64", "nc -", "/dev/tcp")):
                        e = score_entry(_entry(f"{profile}:{i}", profile, s, "shell_profile"))
                        entries.append(e)
        except Exception:
            continue
    return entries


def _macos() -> List[Entry]:
    entries: List[Entry] = []
    home = os.path.expanduser("~")
    dirs = [
        (os.path.join(home, "Library/LaunchAgents"), "LaunchAgent (user)"),
        ("/Library/LaunchAgents", "LaunchAgent (system)"),
        ("/Library/LaunchDaemons", "LaunchDaemon"),
    ]
    for folder, label in dirs:
        if not os.path.isdir(folder):
            continue
        for name in sorted(os.listdir(folder))[:300]:
            if not name.endswith(".plist"):
                continue
            full = os.path.join(folder, name)
            try:
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read(200_000)
            except Exception:
                continue
            m = re.search(r"<string>(/.*?)</string>", text)
            if not m:
                continue
            e = score_entry(_entry(label, name, m.group(1), "launchd"))
            e["details_path"] = full
            entries.append(e)
    login_items = os.path.join(home, "Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm")
    if os.path.isfile(login_items):
        entries.append(score_entry(_entry("Login items", "backgrounditems.btm", login_items, "login_items")))
    return entries


# ---------------------------------------------------------------------- public ---
def collect() -> Dict[str, Any]:
    """Enumerate persistence entries. Read-only; never modifies the system."""
    system = platform.system()
    try:
        if os.name == "nt":
            raw = _windows()
        elif system == "Darwin":
            raw = _macos()
        else:
            raw = _linux()
    except Exception as exc:  # noqa: BLE001
        debug_exc("persistence", "collect")
        return {"entries": [], "error": str(exc), "platform": system}

    # de-duplicate identical location+name+command triples
    seen = set()
    entries: List[Entry] = []
    for e in raw:
        key = (e["location"], e["name"], e["command"])
        if key in seen:
            continue
        seen.add(key)
        entries.append(e)
        if len(entries) >= MAX_ENTRIES:
            break

    entries.sort(key=lambda e: (-int(e["risk_score"]), e["location"], e["name"]))
    counts: Dict[str, int] = {}
    for e in entries:
        counts[e["severity"]] = counts.get(e["severity"], 0) + 1
    return {
        "entries": entries,
        "count": len(entries),
        "counts": counts,
        "platform": system,
        "error": "",
    }


def suspects(result: Optional[Dict[str, Any]] = None) -> List[Entry]:
    data = result or collect()
    return [e for e in data["entries"] if int(e["risk_score"]) >= 35]
