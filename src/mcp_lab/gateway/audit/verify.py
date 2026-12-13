"""Standalone log verifier.

Checks, in order of what an attacker might try:
- ``bad_json``      line is not valid JSON, not an object, or holds values that
                    RFC 8785 cannot encode
- ``duplicate_key`` an object repeats a key: readers that keep the first one would
                    see something other than what the MAC covers
- ``non_canonical`` the line is not the exact canonical form of its entry (spaces,
                    raw line separators, blank lines, re-serialised content)
- ``mac_mismatch``  entry content was edited (or wrong key)
- ``seq_gap``       an entry was deleted or entries reordered
- ``broken_link``   ``prev_mac`` doesn't match the previous entry's mac
- ``truncated``     anchor head is beyond the end of the log, or disagrees with it
- ``anchor_mismatch`` the log is longer than the anchor head, and the entry at the
                    anchor's seq does not have the anchor's MAC
- ``mixed_versions`` v1 (fixed key) and v2 (forward-secure) entries in one log
- ``resume_mismatch`` the gateway restarted on a log that disagreed with its anchor
                    (the entry records both heads)
- ``time_gap``      no entry (not even a heartbeat) for longer than ``max_gap_ms``:
                    the gateway was likely stopped
- ``checkpoint_truncated`` the log has fewer lines than a checkpoint the witness
                    accepted: it was cut after that checkpoint (#35)
- ``checkpoint_mismatch`` the log's first N lines don't hash to the root of the
                    witnessed checkpoint of size N: they were edited, replaced or
                    reordered

Integrity only covers what was logged. Whether *everything* was logged is
an architectural property tested by the lab, not by this verifier.
"""

import json
import os
from dataclasses import dataclass, field
from typing import Any

from mcp_lab.gateway.audit.anchor import Head
from mcp_lab.gateway.audit.canonical import jsonl_line
from mcp_lab.gateway.audit.chain import FORWARD_SECURE_VERSION, GENESIS_MAC, compute_mac
from mcp_lab.gateway.audit.checkpoint import Checkpoint, merkle_roots
from mcp_lab.gateway.audit.keys import Deriver

# A v2 entry's key is derived by walking forward from k[0]; refuse absurd seqs (a
# hostile line could otherwise make the verifier evolve a key 10^15 times).
MAX_SEQ_JUMP = 10_000_000

# Anything a hostile line can make the parser or the encoder raise.
_BAD = (ValueError, KeyError, TypeError, OverflowError)


class _DuplicateKey(ValueError):
    pass


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise _DuplicateKey(sorted({k for k in keys if keys.count(k) > 1}))
    return dict(pairs)


def parse_line(raw: bytes) -> tuple[dict[str, Any], list[str]]:
    """Parse one log line; return the entry and what is wrong with its bytes.

    The entry is what a last-wins parser (Python's ``json``) reads, so the chain can
    still be checked; the problems say why another reader might read something else.
    """
    problems = []
    try:
        entry = json.loads(raw, object_pairs_hook=_strict_object)
    except _DuplicateKey as e:
        problems.append(f"duplicate_key: {e}")
        entry = json.loads(raw)
    if not isinstance(entry, dict):
        raise TypeError(f"entry is a {type(entry).__name__}, not an object")
    if jsonl_line(entry) != raw:
        problems.append("non_canonical: line is not the canonical form of its entry")
    return entry, problems


@dataclass(frozen=True)
class Issue:
    line: int
    seq: int | None
    kind: str
    detail: str


@dataclass
class VerifyReport:
    entries: int = 0
    issues: list[Issue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.issues

    @property
    def first_issue(self) -> Issue | None:
        return self.issues[0] if self.issues else None


def verify_log(
    path: str | os.PathLike[str],
    key: bytes,
    anchor_head: Head | None = None,
    max_gap_ms: int | None = None,
    checkpoints: list[Checkpoint] | None = None,
) -> VerifyReport:
    """Check a log; ``checkpoints`` are witnessed checkpoints whose signatures were verified."""
    report = VerifyReport()
    expected_seq = 0
    prev_mac = GENESIS_MAC
    prev_ts: int | None = None
    last: dict | None = None
    macs: dict[int, str] = {}
    deriver = Deriver(key)
    versions: set[Any] = set()
    mixed = False

    def mac_of(entry: dict[str, Any], seq: int) -> str:
        if entry.get("v") != FORWARD_SECURE_VERSION:
            return compute_mac(key, entry)
        if seq < 0 or seq > max(expected_seq, 0) + MAX_SEQ_JUMP:
            return ""  # never matches: reported as mac_mismatch
        return compute_mac(deriver.mac_key(seq), entry)

    with open(path, "rb") as f:
        lines = f.read().split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()  # the newline that ends the last entry

    for lineno, raw in enumerate(lines, start=1):
        if not raw.strip():
            report.issues.append(Issue(lineno, None, "non_canonical", "blank line"))
            continue
        try:
            entry, problems = parse_line(raw)
            seq = int(entry["seq"])
            mac = mac_of(entry, seq)
        except _BAD as e:
            report.issues.append(Issue(lineno, None, "bad_json", str(e)[:200]))
            continue
        report.entries += 1
        versions.add(entry.get("v"))
        if len(versions) > 1 and not mixed:
            mixed = True
            versions_str = ", ".join(sorted(map(str, versions)))
            report.issues.append(Issue(lineno, seq, "mixed_versions", f"versions {versions_str}"))

        if mac != entry.get("mac"):
            report.issues.append(Issue(lineno, seq, "mac_mismatch", "entry content altered"))
        if seq != expected_seq:
            report.issues.append(
                Issue(lineno, seq, "seq_gap", f"expected seq {expected_seq}, got {seq}")
            )
        if entry.get("prev_mac") != prev_mac:
            report.issues.append(
                Issue(lineno, seq, "broken_link", "prev_mac does not match previous entry")
            )
        ts = entry.get("ts_ms")
        if max_gap_ms is not None and prev_ts is not None and isinstance(ts, int):
            if ts - prev_ts > max_gap_ms:
                report.issues.append(
                    Issue(lineno, seq, "time_gap", f"{ts - prev_ts} ms since previous entry")
                )

        if entry.get("type") == "resume_mismatch" and mac == entry.get("mac"):
            report.issues.append(
                Issue(lineno, seq, "resume_mismatch", json.dumps(entry.get("payload"))[:200])
            )
        macs[seq] = str(entry.get("mac"))
        for p in problems:
            kind, _, detail = p.partition(": ")
            report.issues.append(Issue(lineno, seq, kind, detail))

        expected_seq = seq + 1
        prev_mac = entry.get("mac", "")
        prev_ts = ts if isinstance(ts, int) else prev_ts
        last = entry

    if anchor_head is not None:
        if last is None or anchor_head.seq > int(last["seq"]):
            have = -1 if last is None else int(last["seq"])
            report.issues.append(
                Issue(
                    len(lines),
                    have,
                    "truncated",
                    f"anchor head is seq {anchor_head.seq}, log ends at seq {have}",
                )
            )
        elif anchor_head.seq == int(last["seq"]) and anchor_head.mac != last.get("mac"):
            report.issues.append(
                Issue(len(lines), anchor_head.seq, "truncated", "anchor mac differs from log head")
            )
        elif anchor_head.seq < int(last["seq"]) and macs.get(anchor_head.seq) != anchor_head.mac:
            report.issues.append(
                Issue(
                    len(lines),
                    anchor_head.seq,
                    "anchor_mismatch",
                    f"entry {anchor_head.seq} does not have the anchor's mac",
                )
            )

    cps = sorted(checkpoints or [], key=lambda c: c.size)
    roots = merkle_roots(lines, {c.size for c in cps})  # one pass over the log
    for cp in cps:
        if cp.size not in roots:
            report.issues.append(
                Issue(
                    len(lines),
                    None,
                    "checkpoint_truncated",
                    f"a witnessed checkpoint covers {cp.size} lines; the log has {len(lines)}",
                )
            )
            break  # every larger checkpoint is past the end too
        if roots[cp.size] != cp.root:
            report.issues.append(
                Issue(
                    cp.size,
                    None,
                    "checkpoint_mismatch",
                    f"the first {cp.size} lines differ from the witnessed checkpoint",
                )
            )
            break  # one is enough; larger checkpoints contain the same prefix

    return report
