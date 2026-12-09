"""Forward-secure MAC keys (log format v2, #17).

With one fixed HMAC key, whoever steals it can rewrite the whole log. Here the key
evolves after every entry and the old one is overwritten (Bellare and Yee, 1997;
Schneier and Kelsey, 1999):

    k[i+1] = HMAC(k[i], "mcp-lab/v2/evolve")     entry i is MACed with
    mac_key(k[i]) = HMAC(k[i], "mcp-lab/v2/mac")  (domain-separated from evolution)

The gateway keeps only ``(index, k[index], last_mac)`` in its key-state file. A thief
who reads it at index ``i`` can MAC entries ``i`` and later, but not change entries
written before ``i``: that would need ``k[0..i-1]``, and HMAC is one-way. The
operator keeps ``k[0]`` (the verification key) away from the gateway host and gives
it to the verifier, which derives every ``k[i]``.

Limits: entries after the theft can be forged; a tail cut with no later entry
still needs an off-host witness; overwriting a file does not guarantee the old
bytes are gone from the disk.
"""

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from pathlib import Path

EVOLVE = b"mcp-lab/v2/evolve"
MAC = b"mcp-lab/v2/mac"


def evolve(k: bytes) -> bytes:
    return hmac.new(k, EVOLVE, hashlib.sha256).digest()


def mac_key(k: bytes) -> bytes:
    return hmac.new(k, MAC, hashlib.sha256).digest()


@dataclass(frozen=True)
class KeyState:
    index: int  # the seq of the next entry this key will MAC
    key: bytes
    last_mac: str  # mac of entry index-1 (or the genesis value)


class KeyStore:
    """The gateway's key-state file: rewritten atomically after every entry."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)

    @staticmethod
    def is_state_file(path: str | os.PathLike[str]) -> bool:
        return Path(path).read_text().lstrip().startswith("{")

    def load(self) -> KeyState:
        d = json.loads(self.path.read_text())
        if d.get("v") != 2:
            raise ValueError(f"{self.path}: not a v2 key-state file")
        return KeyState(int(d["index"]), bytes.fromhex(d["key"]), str(d["last_mac"]))

    def save(self, s: KeyState) -> None:
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps({"v": 2, "index": s.index, "key": s.key.hex(),
                                     "last_mac": s.last_mac}).encode())  # fmt: skip
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)  # the old key's file is gone; see the module limits


class Deriver:
    """Derive ``k[i]`` from ``k[0]`` for any i, walking forward from the last request."""

    def __init__(self, k0: bytes):
        self._k0 = k0
        self._i, self._k = 0, k0

    def key(self, index: int) -> bytes:
        if index < self._i:
            self._i, self._k = 0, self._k0
        while self._i < index:
            self._k, self._i = evolve(self._k), self._i + 1
        return self._k

    def mac_key(self, index: int) -> bytes:
        return mac_key(self.key(index))
