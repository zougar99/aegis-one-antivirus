"""Syntax highlighting engine for Aegis One's code surfaces.

Two jobs:

1. **Know what language a file is.** The shell shows file previews in scan
   results, quarantine details and integrity findings. Detecting the language
   from extension (and a shebang fallback) is what makes the difference between
   a wall of grey text and something a developer can actually read.

2. **Highlight it.** A small, dependency-free tokenizer — no Pygments, keeps the
   app installable with nothing but PySide6. It is a *lexer*, not a parser: it
   knows strings, comments, numbers, keywords and calls, which is what matters
   for reading. It does not claim to be a compiler-grade highlighter.

Languages supported: python, javascript/typescript, json, yaml, shell, powershell,
csharp, java, c/cpp, go, rust, sql, html/xml, css, batch, and a safe fallback.

Why this matters in an antivirus: payloads are code. A user looking at a
suspicious `.ps1` needs to see `-enc` and `FromBase64String` pop, not squint at
undifferentiated monospace.
"""

from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

# ------------------------------------------------------------------ tokens ---
# token kinds the viewer knows how to colour
KEYWORD = "kw"
STRING = "str"
COMMENT = "com"
NUMBER = "num"
FUNC = "func"
OPERATOR = "op"
VARIABLE = "var"
DANGER = "danger"   # things that are suspicious in a security tool

# languages that share one C-like tokenizer
C_LIKE = {"javascript", "typescript", "csharp", "java", "c", "cpp", "go", "rust"}

KEYWORDS: Dict[str, set] = {
    "python": {
        "and", "as", "assert", "async", "await", "break", "class", "continue",
        "def", "del", "elif", "else", "except", "finally", "for", "from",
        "global", "if", "import", "in", "is", "lambda", "nonlocal", "not", "or",
        "pass", "raise", "return", "try", "while", "with", "yield", "match",
        "case", "None", "True", "False", "self",
    },
    "javascript": {
        "async", "await", "break", "case", "catch", "class", "const", "continue",
        "debugger", "default", "delete", "do", "else", "export", "extends",
        "finally", "for", "function", "if", "import", "in", "instanceof", "let",
        "new", "return", "super", "switch", "this", "throw", "try", "typeof",
        "var", "void", "while", "yield", "of", "null", "undefined", "true", "false",
    },
    "csharp": {
        "abstract", "as", "base", "bool", "break", "byte", "case", "catch",
        "char", "checked", "class", "const", "continue", "decimal", "default",
        "delegate", "do", "double", "else", "enum", "event", "explicit",
        "extern", "false", "finally", "fixed", "float", "for", "foreach",
        "goto", "if", "implicit", "in", "int", "interface", "internal", "is",
        "lock", "long", "namespace", "new", "null", "object", "operator", "out",
        "override", "params", "private", "protected", "public", "readonly",
        "ref", "return", "sbyte", "sealed", "short", "sizeof", "stackalloc",
        "static", "string", "struct", "switch", "this", "throw", "true", "try",
        "typeof", "uint", "ulong", "unchecked", "unsafe", "ushort", "using",
        "virtual", "void", "volatile", "while", "var", "async", "await", "get",
        "set", "value", "nameof",
    },
    "java": {
        "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char",
        "class", "const", "continue", "default", "do", "double", "else", "enum",
        "extends", "final", "finally", "float", "for", "goto", "if",
        "implements", "import", "instanceof", "int", "interface", "long",
        "native", "new", "package", "private", "protected", "public", "return",
        "short", "static", "strictfp", "super", "switch", "synchronized", "this",
        "throw", "throws", "transient", "try", "void", "volatile", "while",
        "true", "false", "null", "var", "record", "sealed", "permits",
    },
    "c": {
        "auto", "break", "case", "char", "const", "continue", "default", "do",
        "double", "else", "enum", "extern", "float", "for", "goto", "if",
        "inline", "int", "long", "register", "restrict", "return", "short",
        "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
        "unsigned", "void", "volatile", "while", "NULL", "true", "false",
        "include", "define", "ifdef", "ifndef", "endif", "pragma",
    },
    "go": {
        "break", "case", "chan", "const", "continue", "default", "defer", "else",
        "fallthrough", "for", "func", "go", "goto", "if", "import", "interface",
        "map", "package", "range", "return", "select", "struct", "switch",
        "type", "var", "nil", "true", "false", "string", "int", "bool", "error",
    },
    "rust": {
        "as", "async", "await", "break", "const", "continue", "crate", "dyn",
        "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in",
        "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return",
        "self", "Self", "static", "struct", "super", "trait", "true", "type",
        "unsafe", "use", "where", "while",
    },
    "shell": {
        "if", "then", "else", "elif", "fi", "case", "esac", "for", "while",
        "until", "do", "done", "in", "function", "return", "exit", "local",
        "export", "readonly", "declare", "set", "unset", "source", "eval",
        "exec", "trap", "shift", "test",
    },
    "powershell": {
        "begin", "break", "catch", "class", "continue", "data", "define", "do",
        "dynamicparam", "else", "elseif", "end", "enum", "exit", "filter",
        "finally", "for", "foreach", "from", "function", "hidden", "if", "in",
        "param", "process", "return", "static", "switch", "throw", "trap", "try",
        "until", "using", "var", "while", "workflow", "parallel", "sequence",
    },
    "sql": {
        "select", "from", "where", "insert", "into", "values", "update", "set",
        "delete", "create", "table", "drop", "alter", "add", "column", "index",
        "join", "inner", "left", "right", "outer", "on", "group", "by",
        "order", "having", "limit", "offset", "union", "all", "distinct", "as",
        "and", "or", "not", "null", "is", "like", "between", "exists", "case",
        "when", "then", "else", "end", "primary", "key", "foreign", "references",
        "default", "unique", "constraint", "begin", "commit", "rollback",
    },
    "batch": {
        "echo", "set", "if", "else", "for", "in", "do", "goto", "call", "exit",
        "rem", "pause", "cd", "dir", "copy", "move", "del", "start", "setlocal",
        "endlocal", "shift", "pushd", "popd", "errorlevel", "exist",
    },
}
KEYWORDS["typescript"] = KEYWORDS["javascript"] | {"interface", "type", "enum", "implements", "declare", "readonly", "namespace", "public", "private", "protected"}
KEYWORDS["cpp"] = KEYWORDS["c"] | {"class", "namespace", "template", "typename", "public", "private", "protected", "virtual", "override", "new", "delete", "try", "catch", "throw", "using", "nullptr", "auto", "bool"}

# commands that mean "this script reaches out / executes something"
DANGEROUS_CALLS = {
    "csharp": {"process.start", "processstartinfo", "assembly.load",
               "frombase64string", "dllimport", "invoke", "powershell",
               "cmd.exe", "net.webclient", "add-type"},
    "java": {"runtime.getruntime", "processbuilder", "exec",
             "class.forname", "defineclass"},
    "javascript": {"eval", "function", "child_process", "require", "atob", "fetch"},
    "go": {"exec.command", "os/exec", "syscall"},
    "rust": {"std::process", "command::new", "unsafe"},
    "powershell": {"invoke-expression", "iex", "invoke-webrequest", "iwr",
                   "downloadstring", "frombase64string", "start-process",
                   "new-object", "set-mppreference", "add-mppreference",
                   "invoke-command", "net.webclient", "bitsadmin", "certutil"},
    # Deliberately NOT flagged in shell: cp, mv, mkdir, systemctl, echo, grep.
    # A deployment script must not look suspicious; only download+execute and
    # reverse-shell primitives are signal.
    "shell": {"curl", "wget", "nc", "ncat", "netcat", "eval", "base64",
              "socat", "chmod"},
    "batch": {"powershell", "certutil", "bitsadmin", "mshta", "regsvr32",
              "rundll32", "wscript", "cscript", "schtasks", "reg", "sc"},
    "python": {"eval", "exec", "compile", "__import__", "os.system",
               "pickle.loads", "marshal.loads", "ctypes"},
}

EXT_MAP = {
    ".py": "python", ".pyw": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".json": "json", ".jsonc": "json",
    ".yaml": "yaml", ".yml": "yaml",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell",
    ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell",
    ".cs": "csharp", ".java": "java",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp", ".cxx": "cpp",
    ".go": "go", ".rs": "rust",
    ".sql": "sql", ".html": "html", ".htm": "html", ".xml": "html", ".svg": "html",
    ".css": "css", ".scss": "css",
    ".bat": "batch", ".cmd": "batch", ".vbs": "batch", ".vbe": "batch",
    ".txt": "text", ".md": "text", ".ini": "ini", ".cfg": "ini", ".conf": "ini",
    ".toml": "ini", ".inf": "ini", ".reg": "ini",
}

LANGUAGE_LABELS = {
    "python": "Python", "javascript": "JavaScript", "typescript": "TypeScript",
    "json": "JSON", "yaml": "YAML", "shell": "Shell", "powershell": "PowerShell",
    "csharp": "C#", "java": "Java", "c": "C", "cpp": "C++", "go": "Go",
    "rust": "Rust", "sql": "SQL", "html": "HTML/XML", "css": "CSS",
    "batch": "Batch/VBScript", "ini": "Config", "text": "Text", "unknown": "Unknown",
}

# Order matters: pwsh must be tested before the generic sh pattern, and the
# patterns are anchored to a word boundary so "pwsh" never matches "sh$".
SHEBANGS = [
    (re.compile(r"(?:^|[/\s])pwsh\b|powershell\b"), "powershell"),
    (re.compile(r"python[0-9.]*\b"), "python"),
    (re.compile(r"(?:^|[/\s])(?:ba|z|k|da)?sh\b"), "shell"),
    (re.compile(r"(?:^|[/\s])node\b"), "javascript"),
    (re.compile(r"(?:^|[/\s])perl\b"), "shell"),
]


# --------------------------------------------------------------- detection ---
def detect_language(path: str, head: str = "") -> str:
    """Language id for a path, with a shebang fallback when the extension lies."""
    ext = os.path.splitext(path or "")[1].lower()
    lang = EXT_MAP.get(ext)
    if lang and lang != "text":
        return lang
    if head.startswith("#!"):
        first = head.splitlines()[0]
        for pattern, name in SHEBANGS:
            if pattern.search(first.strip()):
                return name
    return lang or "unknown"


def is_code(language: str) -> bool:
    return language in KEYWORDS or language in C_LIKE or language in {"json", "yaml", "html", "css", "ini"}


# -------------------------------------------------------------- tokenizing ---
_HASH_COMMENT = {"python", "shell", "yaml", "powershell"}
_SLASH_COMMENT = {"javascript", "typescript", "csharp", "java", "c", "cpp", "go", "rust", "css"}


def tokenize(line: str, language: str) -> List[Tuple[str, str]]:
    """Split one line into (kind, text) pairs. Balanced quotes carry to EOL only.

    This is deliberately line-local: a multi-line string will not be tracked.
    For reading a suspicious file that is the right trade — it never mis-colours
    the rest of the file because of one unterminated quote.
    """
    if not line:
        return []
    lang = language if language in KEYWORDS or language in C_LIKE or language in {
        "json", "yaml", "html", "css", "ini"} else "text"
    if lang in ("text", "ini", "yaml", "json"):
        if lang == "json":
            return _tokenize_json(line)
        if lang == "yaml":
            return _tokenize_yaml(line)
        return _tokenize_config(line)

    out: List[Tuple[str, str]] = []
    kw = KEYWORDS.get(lang, set())
    danger = DANGEROUS_CALLS.get(lang, set())
    comment_tokens: List[str] = []
    if lang in _HASH_COMMENT:
        comment_tokens.append("#")
    if lang in _SLASH_COMMENT or lang in ("html",):
        comment_tokens.append("//")
    i, n = 0, len(line)

    while i < n:
        ch = line[i]

        # comments
        matched_comment = None
        for tok in comment_tokens:
            if line.startswith(tok, i):
                matched_comment = tok
                break
        if matched_comment:
            out.append((COMMENT, line[i:]))
            break

        # strings (single, double, backtick)
        if ch in "\"'`":
            j = i + 1
            while j < n:
                if line[j] == "\\":
                    j += 2
                    continue
                if line[j] == ch:
                    j += 1
                    break
                j += 1
            out.append((STRING, line[i:j]))
            i = j
            continue

        # numbers
        if ch.isdigit() and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] in "_")):
            m = re.match(r"0[xX][0-9a-fA-F]+|\d+\.?\d*(?:[eE][+-]?\d+)?", line[i:])
            if m:
                out.append((NUMBER, m.group(0)))
                i += len(m.group(0))
                continue

        # identifiers / keywords / calls
        if ch.isalpha() or ch == "_":
            m = re.match(r"[A-Za-z_][A-Za-z0-9_\-]*", line[i:])
            word = m.group(0)
            lowered = word.lower()
            j = i + len(word)
            rest = line[j:j + 1]
            # dotted API names (Process.Start, Runtime.getRuntime) must match as
            # a unit: the danger list stores them "dotted and lowercased".
            dotted = re.match(r"[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*", line[i:])
            if dotted and dotted.group(0).lower() in danger:
                out.append((DANGER, dotted.group(0)))
                i += len(dotted.group(0))
                continue
            if lowered in danger:
                out.append((DANGER, word))
            elif lowered in kw:
                out.append((KEYWORD, word))
            elif rest == "(" or rest == ".":
                out.append((FUNC, word))
            else:
                out.append((VARIABLE if lang in ("shell", "powershell") and line[i - 1:i] == "$" else "", word))
            i = j
            continue

        # multi-char operators
        two = line[i:i + 2]
        if two in ("==", "!=", "<=", ">=", "->", "=>", "&&", "||", "**", "::", ":=", "+=", "-="):
            out.append((OPERATOR, two))
            i += 2
            continue
        if ch in "=+-*/%<>!&|^~?:;,.()[]{}$@#\\":
            out.append((OPERATOR, ch))
            i += 1
            continue
        out.append(("", ch))
        i += 1

    return [(k, t) for k, t in out if t]


def _tokenize_json(line: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for m in re.finditer(r'"(?:\\.|[^"\\])*"|true|false|null|-?\d+\.?\d*(?:[eE][+-]?\d+)?|[{}[\]:,]', line):
        tok = m.group(0)
        if tok.startswith('"'):
            rest = line[m.end():]
            out.append((KEYWORD if rest.lstrip().startswith(":") else STRING, tok))
        elif tok in ("true", "false", "null"):
            out.append((KEYWORD, tok))
        elif tok[0].isdigit() or tok[0] == "-":
            out.append((NUMBER, tok))
        else:
            out.append((OPERATOR, tok))
    return out


def _tokenize_yaml(line: str) -> List[Tuple[str, str]]:
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return [(COMMENT, line)]
    out: List[Tuple[str, str]] = []
    m = re.match(r"^(\s*(?:-\s+)?)([A-Za-z0-9_.-]+)(:)(.*)$", line)
    if m:
        if m.group(1):
            out.append(("", m.group(1)))
        out.append((KEYWORD, m.group(2)))
        out.append((OPERATOR, ":"))
        rest = m.group(4)
        if rest.strip().startswith("#"):
            out.append((COMMENT, rest))
        elif rest.strip():
            v = rest.strip()
            kind = NUMBER if re.fullmatch(r"-?\d+\.?\d*", v) else (STRING if v[:1] in "\"'" else VARIABLE)
            lead = rest[:len(rest) - len(rest.lstrip())]
            if lead:
                out.append(("", lead))
            out.append((kind, v))
        return out
    return [(COMMENT, line)] if "#" in line else [("", line)]


def _tokenize_config(line: str) -> List[Tuple[str, str]]:
    stripped = line.lstrip()
    if stripped.startswith(("#", ";", "//", "[")):
        return [(COMMENT if stripped[0] in "#;" else KEYWORD, line)]
    m = re.match(r"^(\s*)([A-Za-z0-9_.\-]+)(\s*[=:]\s*)(.*)$", line)
    if m:
        out: List[Tuple[str, str]] = []
        if m.group(1):
            out.append(("", m.group(1)))
        out.append((FUNC, m.group(2)))
        out.append((OPERATOR, m.group(3)))
        val = m.group(4)
        if val:
            out.append((NUMBER if re.fullmatch(r"-?\d+\.?\d*", val.strip()) else STRING, val))
        return out
    return [("", line)]


# --------------------------------------------------------------- summarising ---
def suspicious_hits(text: str, language: str) -> List[str]:
    """Dangerous call names present in `text`, lowercased and deduplicated.

    Used by the code viewer header to tell a user *why* a script looks off,
    before they have to read it.
    """
    danger = DANGEROUS_CALLS.get(language, set())
    if not danger:
        return []
    low = text.lower()
    return sorted({d for d in danger if d in low})


def stats(text: str) -> Dict[str, int]:
    lines = text.splitlines()
    return {
        "lines": len(lines),
        "chars": len(text),
        "non_empty": sum(1 for ln in lines if ln.strip()),
    }
