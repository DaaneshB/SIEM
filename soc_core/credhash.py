"""Keyed hashes for the passwords attackers try.

A honeypot collects passwords people really use elsewhere, so none is ever
written to the store. What replaces it is an HMAC: the same password always
gives the same short code, which is enough to see one password list being
used from many addresses, and nobody can test guesses against the code
without the key.

A plain hash would not do. Attack lists are public, so an unkeyed SHA-256 of
`admin123` is reversed by hashing the list.

The key is a file on the collecting machine, never sent to the VPS and never
in the store. Lose it and old codes stop matching new ones; nothing else
breaks, because no event's identity depends on it.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
from pathlib import Path
from typing import Any, Optional

_log = logging.getLogger(__name__)

KEY_ENV = "SOC_CREDENTIAL_KEY_FILE"
KEY_BYTES = 32

#: Hex characters kept. 64 bits: no accidental collisions at the size of any
#: password list, and short enough to read aloud.
CODE_CHARS = 16

#: A username shown as it was typed. Bots send usernames in the password slot
#: and passwords in the username slot, so anything that does not look like an
#: account name is hashed as well. The cost is a few odd usernames shown as a
#: code; the alternative publishes the occasional real password.
_PLAIN_USERNAME = re.compile(r"[a-z][a-z_.-]{0,23}[0-9]{0,2}\Z")

_cached: Optional[tuple[str, bytes]] = None


def key_path() -> Path:
    configured = os.environ.get(KEY_ENV)
    return Path(configured) if configured else Path.home() / ".soc" / "credential-hash.key"


def _load_key() -> bytes:
    """The key, created on first use. Raises OSError/ValueError if unusable.

    Never falls back to a built-in or empty key: that would be a plain hash
    that looks like a keyed one.
    """
    global _cached
    path = key_path()
    if _cached is not None and _cached[0] == str(path):
        return _cached[1]
    try:
        text = path.read_text(encoding="ascii")
    except FileNotFoundError:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fresh = secrets.token_hex(KEY_BYTES)
        try:
            # O_EXCL: two collectors starting together must agree on one key.
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            text = path.read_text(encoding="ascii")
        else:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(fresh + "\n")
            text = fresh
            _log.warning("made a new password-code key at %s; codes from any "
                         "earlier key will not match its codes", path)
    key = bytes.fromhex(text.strip())
    if len(key) < KEY_BYTES:
        raise ValueError(f"{path} holds {len(key)} bytes of key, need {KEY_BYTES}")
    if os.name == "posix" and path.stat().st_mode & 0o077:
        _log.warning("%s can be read by other accounts: chmod 600 it", path)
    _cached = (str(path), key)
    return key


def ensure_key() -> Path:
    """Create or check the key now, so a bad one fails before any fetching."""
    _load_key()
    return key_path()


def reset_cache() -> None:
    """Forget the loaded key. For tests."""
    global _cached
    _cached = None


def code(secret: Any) -> str:
    """The keyed code for one secret."""
    data = str(secret).encode("utf-8", "surrogatepass")
    return hmac.new(_load_key(), data, hashlib.sha256).hexdigest()[:CODE_CHARS]


def username(value: Any) -> str:
    """A username as it may be stored: plain if ordinary, else its code."""
    if isinstance(value, (dict, list, tuple, set)):
        return f"(unparseable {type(value).__name__})"
    text = "" if value is None else str(value)
    if not text:
        return "(empty)"
    if _PLAIN_USERNAME.match(text):
        return text
    return f"hashed:{code(text)}"
