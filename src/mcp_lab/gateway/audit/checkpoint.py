"""Off-host head commitments: signed C2SP checkpoints sent to a witness (#35).

The anchor (``anchor.py``) stops a tail cut only while the attacker can't reach it. In
the colocated deployment the agent holds the key and the anchor, so a cut with no
later entry still verifies, even with forward-secure keys (#17). The fix the
literature agrees on is a commitment held off the host (Ma and Tsudik 2008).

After every entry the gateway publishes a checkpoint (https://c2sp.org/tlog-checkpoint)
to a witness that the agent cannot rewrite:

    <origin>
    <number of log lines>
    <base64 RFC 6962 Merkle root over the log lines>

signed as a note (https://c2sp.org/signed-note) with an Ed25519 key, separate from the
HMAC key. Leaves are the exact bytes of each log line, without its newline. The
verifier then checks the log against *every* checkpoint the witness kept: a log with
fewer lines than one of them was cut (``checkpoint_truncated``), and a log whose first
N lines hash to a different root was edited (``checkpoint_mismatch``). Holding the
signing key doesn't help an attacker: the witness keeps the old checkpoints, and they
pin the old prefix.

Limits: entries written after the last accepted checkpoint are not covered; the
witness checks signatures, rollback and same-size forks, but not consistency proofs
between sizes (that needs the log's help, as in c2sp.org/tlog-witness), so the
verifier does that check instead.
"""

import base64
import hashlib
import json
import os
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ED25519 = 0x01  # signed-note signature type
SIG_PREFIX = chr(0x2014) + " "  # signature lines start with an em dash and a space
MAX_NOTE = 4096


class CheckpointError(ValueError):
    """A note or checkpoint that doesn't parse or verify."""


# ---- RFC 6962 Merkle tree -------------------------------------------------------


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


class CompactRange:
    """The roots of the perfect subtrees covering leaves [0, size): O(log n) state."""

    def __init__(self) -> None:
        self.size = 0
        self._stack: list[tuple[int, bytes]] = []  # (height, hash), heights decreasing

    def append(self, data: bytes) -> None:
        node = (0, leaf_hash(data))
        while self._stack and self._stack[-1][0] == node[0]:
            height, left = self._stack.pop()
            node = (height + 1, node_hash(left, node[1]))
        self._stack.append(node)
        self.size += 1

    def root(self) -> bytes:
        """MTH(D[0:size]) per RFC 6962 section 2.1; the empty tree hashes to SHA-256('')."""
        if not self._stack:
            return hashlib.sha256(b"").digest()
        h = self._stack[-1][1]
        for _, left in reversed(self._stack[:-1]):
            h = node_hash(left, h)
        return h


def log_lines(raw: bytes) -> list[bytes]:
    """The leaves: every line of the log file, without the newline that ends the last."""
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def merkle_roots(lines: list[bytes], sizes: set[int]) -> dict[int, bytes]:
    """The root at each requested size that the lines reach, in one pass."""
    out, r = {}, CompactRange()
    if 0 in sizes:
        out[0] = r.root()
    for line in lines:
        r.append(line)
        if r.size in sizes:
            out[r.size] = r.root()
    return out


# ---- signed notes ---------------------------------------------------------------


def _check_name(name: str) -> str:
    if not name or len(name.encode()) > 255 or any(c.isspace() or c == "+" for c in name):
        raise CheckpointError(f"invalid key name or origin: {name!r}")
    if any(ord(c) < 0x20 for c in name):
        raise CheckpointError(f"control character in name: {name!r}")
    return name


def key_id(name: str, public: bytes) -> bytes:
    return hashlib.sha256(name.encode() + b"\n" + bytes([ED25519]) + public).digest()[:4]


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    b = base64.b64decode(s, validate=True)
    if _b64(b) != s:  # the spec requires canonical base64
        raise CheckpointError("non-canonical base64")
    return b


@dataclass(frozen=True)
class Signer:
    name: str
    private: Ed25519PrivateKey

    @classmethod
    def generate(cls, name: str) -> "Signer":
        return cls(_check_name(name), Ed25519PrivateKey.generate())

    @classmethod
    def parse(cls, text: str) -> "Signer":
        """``PRIVATE+KEY+<name>+<hex id>+<base64(0x01 || 32-byte seed)>`` (Go's note format)."""
        parts = text.strip().split("+", 4)  # base64 may itself contain "+"
        if len(parts) != 5 or parts[:2] != ["PRIVATE", "KEY"]:
            raise CheckpointError("not a checkpoint signing key (PRIVATE+KEY+...)")
        raw = _unb64(parts[4])
        if len(raw) != 33 or raw[0] != ED25519:
            raise CheckpointError("not an Ed25519 signing key")
        s = cls(_check_name(parts[2]), Ed25519PrivateKey.from_private_bytes(raw[1:]))
        if parts[3] != s.key_id.hex():
            raise CheckpointError("signing key id does not match its key")
        return s

    @property
    def public(self) -> bytes:
        return self.private.public_key().public_bytes_raw()

    @property
    def key_id(self) -> bytes:
        return key_id(self.name, self.public)

    def encode(self) -> str:
        seed = self.private.private_bytes_raw()
        return f"PRIVATE+KEY+{self.name}+{self.key_id.hex()}+{_b64(bytes([ED25519]) + seed)}"

    def vkey(self) -> str:
        return f"{self.name}+{self.key_id.hex()}+{_b64(bytes([ED25519]) + self.public)}"

    def sign(self, text: str) -> str:
        if not text.endswith("\n"):
            raise CheckpointError("note text must end with a newline")
        sig = self.private.sign(text.encode())
        return f"{text}\n{SIG_PREFIX}{self.name} {_b64(self.key_id + sig)}\n"


@dataclass(frozen=True)
class Verifier:
    name: str
    key_id: bytes
    public: Ed25519PublicKey

    @classmethod
    def parse(cls, vkey: str) -> "Verifier":
        """``<name>+<hex id>+<base64(0x01 || 32-byte public key)>``."""
        parts = vkey.strip().split("+", 2)
        if len(parts) != 3:
            raise CheckpointError("verifier key must be name+id+key")
        raw = _unb64(parts[2])
        if len(raw) != 33 or raw[0] != ED25519:
            raise CheckpointError("not an Ed25519 verifier key")
        name, public = _check_name(parts[0]), raw[1:]
        if parts[1] != key_id(name, public).hex():
            raise CheckpointError("verifier key id does not match its key")
        return cls(name, key_id(name, public), Ed25519PublicKey.from_public_bytes(public))

    def open(self, note: str) -> str:
        """The note's text if a signature by this key verifies; raise otherwise.

        Signatures by other keys are ignored, as signed-note requires.
        """
        if len(note.encode()) > MAX_NOTE:
            raise CheckpointError("note too long")
        if not note.endswith("\n") or "\n\n" not in note:
            raise CheckpointError("malformed note")
        text, _, sigs = note.rpartition("\n\n")
        text += "\n"
        if any(ord(c) < 0x20 and c != "\n" for c in note):
            raise CheckpointError("control character in note")
        for line in sigs.splitlines():
            if not line.startswith(SIG_PREFIX):
                raise CheckpointError("malformed signature line")
            name, _, b64 = line[len(SIG_PREFIX) :].partition(" ")
            try:
                raw = _unb64(b64)
            except ValueError as e:
                raise CheckpointError("bad signature encoding") from e
            if name != self.name or raw[:4] != self.key_id:
                continue  # an unknown key: ignore
            try:
                self.public.verify(raw[4:], text.encode())
            except InvalidSignature as e:
                raise CheckpointError("signature does not verify") from e
            return text
        raise CheckpointError("no signature by the expected key")


# ---- checkpoints ----------------------------------------------------------------


@dataclass(frozen=True)
class Checkpoint:
    origin: str
    size: int
    root: bytes

    def text(self) -> str:
        return f"{self.origin}\n{self.size}\n{_b64(self.root)}\n"

    @classmethod
    def parse(cls, text: str) -> "Checkpoint":
        lines = text.split("\n")
        if len(lines) < 4 or lines[-1] != "" or any(not x for x in lines[:-1]):
            raise CheckpointError("a checkpoint has at least three non-empty lines")
        origin, size, root = lines[0], lines[1], lines[2]
        if not size.isdigit() or (size != "0" and size.startswith("0")) or not size.isascii():
            raise CheckpointError(f"bad tree size {size!r}")
        r = _unb64(root)
        if len(r) != 32:
            raise CheckpointError("root hash is not 32 bytes")
        return cls(_check_name(origin), int(size), r)


def open_checkpoint(note: str, verifier: Verifier) -> Checkpoint:
    cp = Checkpoint.parse(verifier.open(note))
    if cp.origin != verifier.name:
        raise CheckpointError(f"origin {cp.origin!r} is not the key's name {verifier.name!r}")
    return cp


def read_notes(path: str | os.PathLike[str]) -> list[str]:
    """Notes from a witness store (JSONL of ``{"note": ...}``) or a single note file."""
    text = Path(path).read_text(encoding="utf-8")
    if text.lstrip().startswith("{"):
        return [json.loads(line)["note"] for line in text.splitlines() if line.strip()]
    return [text]


class Publisher:
    """Signs a checkpoint after every log line and hands it to the witness.

    ``target`` is a witness URL (``http://witness:9100``, POSTed to ``/checkpoint``)
    or a local file, appended to as a witness store (for tests and single hosts).
    Any failure raises, so the chain fails closed: an entry the witness didn't take
    is reported as a write failure.
    """

    def __init__(self, signer: Signer, target: str, timeout: float = 5.0):
        self.signer, self.target, self.timeout = signer, target, timeout
        self.range = CompactRange()

    def load(self, lines: list[bytes]) -> None:
        """Rebuild the tree from the log as found at start."""
        for line in lines:
            self.range.append(line)

    def add(self, line: bytes) -> str:
        self.range.append(line)
        note = self.signer.sign(
            Checkpoint(self.signer.name, self.range.size, self.range.root()).text()
        )
        if self.target.startswith(("http://", "https://")):
            req = urllib.request.Request(
                self.target.rstrip("/") + "/checkpoint",
                data=note.encode(),
                headers={"Content-Type": "text/plain; charset=utf-8"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310
                if r.status != 200:
                    raise OSError(f"witness answered {r.status}")
        else:
            fd = os.open(self.target, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            try:
                os.write(fd, (json.dumps({"note": note}) + "\n").encode())
                os.fsync(fd)
            finally:
                os.close(fd)
        return note
