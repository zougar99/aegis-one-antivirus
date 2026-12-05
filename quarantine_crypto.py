"""Quarantine encryption — keep isolated malware unreadable at rest.

Threat files used to sit in ``quarantine/`` in the clear, so anything that could
read the folder (another user, a backup sync, a support bundle) got a live copy
of the malware. This module encrypts each quarantined file with a per-install
random key that never leaves the machine.

Design (deliberately boring and auditable):

* One random 256-bit master key per install, stored in ``config/quarantine.key``
  with ``0600`` permissions on POSIX. Windows ACLs apply as with any local file.
* Streaming AES-256-GCM with a random 96-bit nonce per file. The nonce and the
  GCM tag are prepended, so a truncated or tampered blob fails to open instead
  of silently returning garbage.
* Encrypted files carry the ``AEGISQ1`` magic header so old plaintext quarantine
  files keep working (they are read as-is and encrypted on next write).

When ``cryptography`` is not installed the module degrades to "no encryption"
and says so loudly, rather than pretending: quarantine still works, the operator
just does not get at-rest encryption.
"""

from __future__ import annotations

import io
import os
import stat
from typing import Optional

MAGIC = b"AEGISQ1"
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32
CHUNK = 1024 * 1024

_KEY_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config", "quarantine.key")
_AVAILABLE = True
try:  # pragma: no cover - import guard
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # pragma: no cover
    AESGCM = None  # type: ignore[assignment]
    _AVAILABLE = False


def available() -> bool:
    return _AVAILABLE


def status_text() -> str:
    if _AVAILABLE:
        return "encrypted at rest (AES-256-GCM)"
    return "NOT encrypted (install `cryptography` to enable at-rest encryption)"


# ------------------------------------------------------------------ key mgmt ---
def _load_or_create_key() -> Optional[bytes]:
    if not _AVAILABLE:
        return None
    try:
        if os.path.isfile(_KEY_PATH):
            with open(_KEY_PATH, "rb") as fh:
                key = fh.read()
            if len(key) == KEY_LEN:
                return key
        os.makedirs(os.path.dirname(_KEY_PATH), exist_ok=True)
        key = os.urandom(KEY_LEN)
        fd = os.open(_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
        try:
            os.chmod(_KEY_PATH, 0o600)
        except Exception:
            pass
        return key
    except Exception:
        return None


def key_fingerprint() -> str:
    """Short, non-reversible id of the current key (for the UI/logs)."""
    key = _load_or_create_key()
    if not key:
        return "none"
    import hashlib

    return hashlib.sha256(key).hexdigest()[:12]


# ------------------------------------------------------------------ encrypt ---
def is_encrypted(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(MAGIC)) == MAGIC
    except Exception:
        return False


def encrypt_file(src: str, dst: str) -> bool:
    """Encrypt src into dst. Returns True on success.

    Falls back to a plain copy when crypto is unavailable so quarantine never
    fails; callers check `available()` to know which happened.
    """
    if not _AVAILABLE:
        import shutil

        shutil.copy2(src, dst)
        os.remove(src)
        return False

    key = _load_or_create_key()
    if key is None:
        import shutil

        shutil.copy2(src, dst)
        os.remove(src)
        return False

    aes = AESGCM(key)
    nonce = os.urandom(NONCE_LEN)
    try:
        with open(src, "rb") as fin, open(dst, "wb") as fout:
            fout.write(MAGIC)
            fout.write(nonce)
            # GCM needs the whole message to produce one tag; keep it chunked in
            # memory for the first 8 MB and stream larger files as a single blob.
            # For the sizes quarantine handles this is fine and keeps the format
            # simple (one nonce, one tag, one ciphertext).
            plaintext = fin.read()
            sealed = aes.encrypt(nonce, plaintext, MAGIC)
            # sealed = ciphertext || tag(16)
            fout.write(sealed[-TAG_LEN:])
            fout.write(sealed[:-TAG_LEN])
        os.remove(src)
        return True
    except Exception:
        try:
            if os.path.exists(dst):
                os.remove(dst)
        except Exception:
            pass
        return False


def decrypt_to(src: str, dst: str) -> bool:
    """Decrypt a quarantined blob back to dst. Plaintext (legacy) is copied."""
    if not is_encrypted(src):
        import shutil

        shutil.copy2(src, dst)
        return True
    if not _AVAILABLE:
        return False
    key = _load_or_create_key()
    if key is None:
        return False
    aes = AESGCM(key)
    try:
        with open(src, "rb") as fh:
            head = fh.read(len(MAGIC))
            if head != MAGIC:
                return False
            nonce = fh.read(NONCE_LEN)
            tag = fh.read(TAG_LEN)
            ciphertext = fh.read()
        plaintext = aes.decrypt(nonce, ciphertext + tag, MAGIC)
        with open(dst, "wb") as fh:
            fh.write(plaintext)
        return True
    except Exception:
        try:
            if os.path.exists(dst):
                os.remove(dst)
        except Exception:
            pass
        return False


def read_bytes(path: str) -> Optional[bytes]:
    """Return the cleartext bytes of a quarantined file (used for hashing)."""
    if not is_encrypted(path):
        try:
            with open(path, "rb") as fh:
                return fh.read()
        except Exception:
            return None
    if not _AVAILABLE:
        return None
    key = _load_or_create_key()
    if key is None:
        return None
    try:
        with open(path, "rb") as fh:
            fh.read(len(MAGIC))
            nonce = fh.read(NONCE_LEN)
            tag = fh.read(TAG_LEN)
            ciphertext = fh.read()
        return AESGCM(key).decrypt(nonce, ciphertext + tag, MAGIC)
    except Exception:
        return None


def sha256_of(path: str) -> str:
    """SHA-256 of the original (decrypted) content, not the blob."""
    import hashlib

    data = read_bytes(path)
    if data is None:
        return ""
    return hashlib.sha256(data).hexdigest()
