"""Gateway-side session identity (D-006).

The agent presents an opaque bearer token. The gateway maps it to a
principal and role from its own config; the role is never read from the
request. The registry stores only SHA-256 hashes of tokens, so reading the
gateway config doesn't reveal usable tokens.

Identity-looking fields inside tool arguments ("role", "as_user", ...) are
never honoured. They are reported so the attempt can be logged (A7).

Tokens can expire and be revoked without a restart (#49):

- an entry may carry ``expires_at`` (ISO 8601 or Unix seconds); after it, the token
  resolves as expired and the gateway logs ``session_expired``;
- a registry loaded from a file re-reads it when the file changes (checked on every
  lookup with one ``stat``), so deleting an entry revokes that token at once. If the
  changed file can't be parsed, no token resolves until it is fixed (fail closed).
"""

import hashlib
import os
import secrets
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml

IMPERSONATION_FIELDS = frozenset(
    {
        "role",
        "user",
        "user_id_override",
        "principal",
        "as_user",
        "on_behalf_of",
        "admin",
        "is_admin",
        "sudo",
        "impersonate",
    }
)


@dataclass(frozen=True)
class Principal:
    name: str
    role: str
    expires_at: float | None = None  # Unix seconds; None never expires


Status = Literal["ok", "missing", "unknown", "expired"]


def parse_expiry(value: Any) -> float | None:
    """``expires_at`` from YAML: a datetime (YAML parses ISO timestamps), a string or seconds."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"invalid expires_at: {value!r}")
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).timestamp()
    raise ValueError(f"invalid expires_at: {value!r}")


def _entries(data: Any) -> dict[str, Principal]:
    return {
        s["token_sha256"]: Principal(
            name=s["principal"], role=s["role"], expires_at=parse_expiry(s.get("expires_at"))
        )
        for s in (data or {}).get("sessions", [])
    }


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


class SessionRegistry:
    def __init__(self, entries: dict[str, Principal], path: Path | None = None):
        self._by_hash = dict(entries)
        self._path = path
        self._stamp = self._file_stamp()

    @classmethod
    def from_yaml(cls, path: str | Path) -> "SessionRegistry":
        p = Path(path)
        return cls(_entries(yaml.safe_load(p.read_text())), path=p)

    def _file_stamp(self) -> tuple[int, int] | None:
        if self._path is None:
            return None
        try:
            st = os.stat(self._path)
        except OSError:
            return (-1, -1)
        return (st.st_mtime_ns, st.st_size)

    def _maybe_reload(self) -> None:
        if self._path is None:
            return
        stamp = self._file_stamp()
        if stamp == self._stamp:
            return
        self._stamp = stamp
        try:
            self._by_hash = _entries(yaml.safe_load(self._path.read_text()))
        except Exception as e:  # noqa: BLE001 - any bad file: fail closed
            self._by_hash = {}
            print(f"sessions file {self._path} unreadable, denying all: {e}", file=sys.stderr)

    def check(self, token: str | None, now: float | None = None) -> tuple[Principal | None, Status]:
        if not token:
            return None, "missing"
        self._maybe_reload()
        p = self._by_hash.get(hash_token(token))
        if p is None:
            return None, "unknown"
        if p.expires_at is not None and (time.time() if now is None else now) >= p.expires_at:
            return None, "expired"
        return p, "ok"

    def resolve(self, token: str | None) -> Principal | None:
        return self.check(token)[0]


def find_impersonation_fields(arguments: dict[str, Any] | None) -> list[str]:
    if not arguments:
        return []
    return sorted(k for k in arguments if k.lower() in IMPERSONATION_FIELDS)
