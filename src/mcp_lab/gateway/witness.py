"""A minimal checkpoint witness: keeps every signed checkpoint, never rolls back (#35).

    mcp-lab-gateway witness --vkey-file gw.vkey --store checkpoints.jsonl --port 9100

- ``POST /checkpoint`` takes one signed note. It is accepted (200) only if a signature
  by the configured key verifies, and it neither shrinks the log (409 ``rollback``) nor
  gives a different root for a size already accepted (409 ``fork``). Accepted notes are
  appended to the store and fsync'd before the answer.
- ``GET /checkpoints`` returns the store (JSONL, one ``{"note": ...}`` per line), which
  the verifier checks the log against.

Run it where the agent can't change its files (in the lab, the tool zone). It is not a
full c2sp.org/tlog-witness: it neither cosigns nor checks consistency proofs between
sizes. The verifier makes up for that by checking the log against every stored
checkpoint, so a growing but forked history is still caught.
"""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from mcp_lab.gateway.audit.checkpoint import (
    MAX_NOTE,
    Checkpoint,
    CheckpointError,
    Verifier,
    open_checkpoint,
    read_notes,
)


class Witness:
    def __init__(self, verifier: Verifier, store: Path):
        self.verifier, self.store = verifier, store
        self.lock = threading.Lock()
        self.latest: Checkpoint | None = None
        self.roots: dict[int, bytes] = {}
        if store.exists():
            for note in read_notes(store):
                self._remember(open_checkpoint(note, verifier))

    def _remember(self, cp: Checkpoint) -> None:
        self.roots[cp.size] = cp.root
        if self.latest is None or cp.size >= self.latest.size:
            self.latest = cp

    def add(self, note: str) -> tuple[int, str]:
        try:
            cp = open_checkpoint(note, self.verifier)
        except CheckpointError as e:
            return 403, f"refused: {e}"
        with self.lock:
            if self.latest is not None and cp.size < self.latest.size:
                return 409, f"rollback: size {cp.size} < accepted {self.latest.size}"
            if self.roots.get(cp.size, cp.root) != cp.root:
                return 409, f"fork: another root was accepted for size {cp.size}"
            if self.latest is not None and cp == self.latest:
                return 200, "already have it"
            fd = os.open(self.store, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            try:
                os.write(fd, (json.dumps({"note": note}) + "\n").encode())
                os.fsync(fd)
            finally:
                os.close(fd)
            self._remember(cp)
        return 200, "ok"


def make_server(witness: Witness, host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: str, ctype: str = "text/plain") -> None:
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", f"{ctype}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:  # noqa: N802 - http.server's naming
            if self.path != "/checkpoint":
                return self._send(404, "not found")
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if not 0 < n <= MAX_NOTE:
                return self._send(413, "note missing or too long")
            try:
                note = self.rfile.read(n).decode("utf-8")
            except UnicodeDecodeError:
                return self._send(400, "not UTF-8")
            self._send(*witness.add(note))

        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/checkpoints":
                return self._send(404, "not found")
            with witness.lock:
                body = witness.store.read_text() if witness.store.exists() else ""
            self._send(200, body, "application/jsonl")

        def log_message(self, *args: object) -> None:
            pass  # the store is the record; no access log

    return ThreadingHTTPServer((host, port), Handler)
