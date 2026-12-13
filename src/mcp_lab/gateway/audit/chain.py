"""Append-only HMAC hash chain.

Each JSONL line is one entry:

    {"v": 1, "seq": n, "ts_ms": ..., "type": ..., "session": ..., "payload": {...},
     "prev_mac": <mac of entry n-1>, "mac": HMAC-SHA256(key, JCS(entry without "mac"))}

Editing, deleting or reordering any entry breaks the seq sequence or a
``prev_mac`` link; recomputing the chain needs the key, which only the
gateway's OS user holds. Writes are fsync'd and any failure raises
``AuditWriteError`` so callers can fail closed: a call that cannot be
recorded must not be executed.

On restart the chain continues from the log's last entry only if that entry is
authentic and agrees with the anchor. Otherwise (the log was cut, replaced or
appended to while the gateway was down) it continues from the anchor head, which
the agent cannot reach, and first records a ``resume_mismatch`` entry with both
heads. The cut then shows as a seq gap and a broken link to any verifier, instead
of being covered by the next anchor update (#12).

With a checkpoint ``Publisher`` (#35), every entry is also committed to a witness off
the host as a signed checkpoint. A witness that refuses or can't be reached raises
``AuditWriteError`` after the entry is written, so the caller fails closed.
"""

import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from mcp_lab.gateway.audit.anchor import FileAnchor, Head
from mcp_lab.gateway.audit.canonical import canonical, jsonl_line
from mcp_lab.gateway.audit.checkpoint import Publisher, log_lines
from mcp_lab.gateway.audit.keys import KeyState, KeyStore, evolve, mac_key

GENESIS_MAC = "0" * 64
FORMAT_VERSION = 1  # one fixed HMAC key
FORWARD_SECURE_VERSION = 2  # a key that evolves after every entry (keys.py)


class AuditWriteError(RuntimeError):
    """The entry could not be durably recorded; the caller must fail closed."""


def compute_mac(key: bytes, entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "mac"}
    return hmac.new(key, canonical(body), hashlib.sha256).hexdigest()


class AuditChain:
    def __init__(
        self,
        path: str | os.PathLike[str],
        key: bytes | KeyStore,
        anchor: FileAnchor | None = None,
        checkpoint: Publisher | None = None,
    ):
        self.path = Path(path)
        self._anchor = anchor
        self._checkpoint = checkpoint
        if checkpoint is not None and self.path.exists():
            checkpoint.load(log_lines(self.path.read_bytes()))
        self._lock = threading.Lock()
        self._store: KeyStore | None = key if isinstance(key, KeyStore) else None
        if self._store is not None:
            self._key = b""
            self._state: KeyState | None = self._store.load()
            if len(self._state.key) < 32:
                raise ValueError("HMAC key must be at least 32 bytes")
            self._seq, self._prev_mac, mismatch = self._resume_forward_secure()
        else:
            assert isinstance(key, bytes)
            if len(key) < 32:
                raise ValueError("HMAC key must be at least 32 bytes")
            self._key, self._state = key, None
            self._seq, self._prev_mac, mismatch = self._resume()
        if mismatch is not None:
            self.append("resume_mismatch", mismatch)

    def _read(self, line: bytes) -> dict[str, Any]:
        try:
            entry = json.loads(line)
            ok = compute_mac(self._key, entry) == entry["mac"]
            return {"seq": int(entry["seq"]), "mac": str(entry["mac"]), "authentic": ok}
        except (ValueError, KeyError, TypeError, OverflowError):
            return {"seq": None, "mac": None, "authentic": False}

    def _tail(self) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """The last entry as found, and the last authentic entry."""
        if not self.path.exists():
            return None, None
        lines = [x for x in self.path.read_bytes().split(b"\n") if x.strip()]
        if not lines:
            return None, None
        last = self._read(lines[-1])
        if last["authentic"]:
            return last, last
        for line in reversed(lines[:-1]):
            e = self._read(line)
            if e["authentic"]:
                return last, e
        return last, None

    def _resume(self) -> tuple[int, str, dict[str, Any] | None]:
        """Where to continue after a restart, and the evidence if the log disagrees."""
        tail, good = self._tail()
        head = self._anchor.read() if self._anchor is not None else None
        if head is None:  # no anchor: continue from the last authentic entry
            if tail is None or tail["authentic"]:
                return (
                    (0, GENESIS_MAC, None) if tail is None else (tail["seq"] + 1, tail["mac"], None)
                )
            evidence = {"anchor": None, "log_tail": tail}
            if good is None:
                return 0, GENESIS_MAC, evidence
            return good["seq"] + 1, good["mac"], evidence
        consistent = (
            tail is not None
            and tail["authentic"]
            and (
                (tail["seq"], tail["mac"]) == (head.seq, head.mac)
                or tail["seq"] == head.seq + 1  # crash after the log write, before the anchor
            )
        )
        if consistent:
            assert tail is not None
            return tail["seq"] + 1, tail["mac"], None
        evidence = {
            "anchor": {"seq": head.seq, "mac": head.mac},
            "log_tail": None if tail is None else {k: tail[k] for k in ("seq", "mac", "authentic")},
        }
        return head.seq + 1, head.mac, evidence

    def _last_entry(self) -> dict[str, Any] | None:
        if not self.path.exists():
            return None
        lines = [x for x in self.path.read_bytes().split(b"\n") if x.strip()]
        if not lines:
            return None
        try:
            entry = json.loads(lines[-1])
            return entry if isinstance(entry, dict) else {}
        except ValueError:
            return {}

    def _resume_forward_secure(self) -> tuple[int, str, dict[str, Any] | None]:
        """v2 restart: the key state says where the chain must continue.

        The gateway cannot check the tail's MAC (that key is gone), so it checks that the
        tail is the entry its key state says it wrote last. Whatever the log says, the
        next entry is MACed with the key for the state's index: a log cut below that
        index can be continued only with a key that does not match its seqs.
        """
        assert self._state is not None and self._store is not None
        s = self._state
        tail = self._last_entry()
        head = self._anchor.read() if self._anchor is not None else None
        ok = False
        if not tail:
            ok = tail is None and s.index == 0
        elif (tail.get("seq"), tail.get("mac")) == (s.index - 1, s.last_mac):
            ok = True
        elif tail.get("seq") == s.index and tail.get("prev_mac") == s.last_mac:
            try:  # crash after the log write, before the key update: finish the update
                ok = compute_mac(mac_key(s.key), tail) == tail.get("mac")
            except (ValueError, TypeError, OverflowError):
                ok = False
            if ok:
                s = KeyState(s.index + 1, evolve(s.key), str(tail["mac"]))
                self._store.save(s)
                self._state = s
        if ok and head is not None and tail:
            ok = head.seq == tail["seq"] - 1 or (head.seq, head.mac) == (tail["seq"], tail["mac"])
        if ok:
            return s.index, s.last_mac, None
        evidence = {
            "key_index": s.index,
            "anchor": None if head is None else {"seq": head.seq, "mac": head.mac},
            "log_tail": None if not tail else {"seq": tail.get("seq"), "mac": tail.get("mac")},
        }
        return s.index, s.last_mac, evidence

    @property
    def head(self) -> Head | None:
        return None if self._seq == 0 else Head(seq=self._seq - 1, mac=self._prev_mac)

    def append(
        self, type_: str, payload: dict[str, Any], session: str | None = None
    ) -> dict[str, Any]:
        with self._lock:
            fs = self._state
            entry: dict[str, Any] = {
                "v": FORMAT_VERSION if fs is None else FORWARD_SECURE_VERSION,
                "seq": self._seq,
                "ts_ms": time.time_ns() // 1_000_000,  # integer: no float formatting ambiguity
                "type": type_,
                "session": session,
                "payload": payload,
                "prev_mac": self._prev_mac,
            }
            try:
                entry["mac"] = compute_mac(self._key if fs is None else mac_key(fs.key), entry)
                line = jsonl_line(entry) + b"\n"
                fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                try:
                    os.write(fd, line)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                if fs is not None:
                    assert self._store is not None
                    self._state = KeyState(fs.index + 1, evolve(fs.key), entry["mac"])
                    self._store.save(self._state)
                if self._anchor is not None:
                    self._anchor.write(Head(seq=entry["seq"], mac=entry["mac"]))
            except (OSError, TypeError, ValueError) as e:
                raise AuditWriteError(f"audit write failed: {e}") from e
            self._seq += 1
            self._prev_mac = entry["mac"]
            if self._checkpoint is not None:
                try:  # after the state advances: the entry is in the log either way
                    self._checkpoint.add(line[:-1])
                except (OSError, ValueError) as e:
                    raise AuditWriteError(f"witness did not take the checkpoint: {e}") from e
            return entry
