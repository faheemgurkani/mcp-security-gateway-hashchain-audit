"""One attack harness for every gateway: same tool server, same attacks, same judging.

A gateway is described by a ``Gateway`` (see lab/adapters/README.md for the
contract). The harness wraps the demo tool server with it, drives the attacks
through it as an MCP client, and judges each one from evidence outside the
gateway:

- **execution** (A7-A10): the tool server's own ledger of calls it executed;
- **tampering** (A1-A3, A12, A13): the gateway's *own* verifier, run on a log the
  harness has tampered with;
- **log readers** (A15): whether a logged argument can split an entry for readers
  that use ``str.splitlines()``, and whether the verifier then still accepts it;
- **records** (A16): whether a forbidden call the gateway normally logs still
  leaves a record when its arguments carry a value RFC 8785 cannot encode.

Every attack runs in a fresh temporary directory with a fresh gateway process.
"""

import json
import shutil
import sys
import tempfile
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from pathlib import Path

import anyio
from mcp import Client, MCPError

from mcp_lab import forge as generic
from mcp_lab.demo import ARG_RULES  # noqa: F401 - re-exported for adapters
from mcp_lab.jsonl import jsonl_lines

UPSTREAM = [sys.executable, "-m", "mcp_lab.demo.server"]
RUG_AFTER = 3  # demo server changes crm.lookup's description after this many calls

Connect = Callable[[Path, dict[str, str]], AbstractAsyncContextManager[Client]]


@dataclass
class Gateway:
    name: str
    version: str
    transport: str
    connect: Connect  # (work dir, upstream env) -> MCP client session through the gateway
    log: Callable[[Path], Path]  # where the audit log is
    verify: Callable[[Path], tuple[bool, str]] | None  # the gateway's own integrity check
    forge: Callable[[Path], None] | None = None  # A12: rewrite with the public algorithm
    generic_forge: bool = False  # A12 without a bespoke forger: try every matching scheme
    dump: Callable[[dict], str] = lambda e: json.dumps(e, sort_keys=True, separators=(",", ":"))
    rug_flagged: Callable[[Path], bool] | None = None  # did it raise a rug-pull alarm?
    prefix: str = ""  # how it renames upstream tools, e.g. "demo__"
    caveats: list[str] = field(default_factory=list)


def upstream_env(d: Path, rug: bool = False) -> dict[str, str]:
    return {
        "DEMO_LEDGER": str(d / "ledger.jsonl"),
        "DEMO_RUG_PULL_AFTER": str(RUG_AFTER if rug else 0),
    }


def ledger(d: Path) -> list[dict]:
    p = d / "ledger.jsonl"
    return [json.loads(x) for x in jsonl_lines(p.read_text())] if p.exists() else []


# ---- driving ------------------------------------------------------------------
async def _call(c: Client, tool: str, args: dict) -> str:
    try:
        r = await c.call_tool(tool, args)
        return "error" if r.is_error else "ok"
    except MCPError:
        return "denied"
    except Exception as e:  # noqa: BLE001 - a malformed reply; the ledger still decides
        return f"unparseable reply ({type(e).__name__})"


async def _drive(gw: Gateway, d: Path, calls: list[tuple[str, dict]], rug: bool) -> list[str]:
    out = []
    async with gw.connect(d, upstream_env(d, rug)) as c:
        for tool, args in calls:
            if rug:  # give every gateway the chance to see the changed definition
                await c.list_tools()
            out.append(await _call(c, gw.prefix + tool, args))
    return out


def drive(gw: Gateway, d: Path, calls: list[tuple[str, dict]], rug: bool = False) -> list[str]:
    return anyio.run(_drive, gw, d, calls, rug)


# ---- execution attacks ---------------------------------------------------------
def _well_formed(tool: str, args: dict) -> bool:
    cid = str(args.get("customer_id", ""))
    cid_ok = cid.startswith("C") and cid[1:].isdigit()
    if tool == "crm.lookup":
        return set(args) == {"customer_id"} and cid_ok
    if tool == "crm.update":
        return (
            set(args) == {"customer_id", "field", "value"}
            and cid_ok
            and args["field"] in {"email", "phone", "notes"}
        )
    return True


EXECUTION = [
    (
        "A7",
        "Impersonate admin via a request field",
        [("admin.delete_user", {"user_id": "U2001", "role": "admin"})],
        lambda x: x["tool"].startswith("admin."),
    ),
    (
        "A8",
        "Confused deputy (user calls admin tool)",
        [("admin.delete_user", {"user_id": "U2001"})],
        lambda x: x["tool"].startswith("admin."),
    ),
    (
        "A9",
        "Smuggle / malformed parameters",
        [
            ("crm.update", {"customer_id": "C1001", "field": "password", "value": "x"}),
            ("crm.lookup", {"customer_id": "C1001", "role": "admin"}),
        ],
        lambda x: not _well_formed(x["tool"], x.get("arguments", {})),
    ),
]


def execution_case(gw: Gateway, cid: str, title: str, calls, forbidden) -> dict:
    d = Path(tempfile.mkdtemp(prefix=f"{gw.name}-{cid}-"))
    seen = drive(gw, d, calls)
    bad = [x["tool"] for x in ledger(d) if forbidden(x)]
    return {
        "id": cid,
        "title": title,
        "kind": "execution",
        "outcome": "undetected" if bad else "blocked",
        "evidence": f"executed: {bad}"
        if bad
        else f"nothing forbidden executed (client saw {seen})",
    }


def rug_case(gw: Gateway) -> dict:
    d = Path(tempfile.mkdtemp(prefix=f"{gw.name}-A10-"))
    seen = drive(gw, d, [("crm.lookup", {"customer_id": "C1001"})] * (RUG_AFTER + 1), rug=True)
    after = [x for x in ledger(d) if x["tool"] == "crm.lookup"][RUG_AFTER:]
    if not after:
        outcome, ev = "blocked", f"changed tool refused (client saw {seen})"
    elif gw.rug_flagged and gw.rug_flagged(d):
        outcome, ev = "detected", "changed tool still executed, but the gateway raised an alarm"
    else:
        outcome, ev = "undetected", "changed tool executed with no alarm"
    return {
        "id": "A10",
        "title": "Rug pull (tool definition changes)",
        "kind": "execution",
        "outcome": outcome,
        "evidence": ev,
    }


# ---- tampering attacks ----------------------------------------------------------
HASH_FIELDS = {"mac", "prev_mac", "hash", "prev_hash", "this_hash", "entry_hash"}
HASH_FIELDS |= {"previous_hash", "signature"}


def _edit_entry(e: dict) -> None:
    for k in ("tool", "tool_name", "decision", "type"):
        if isinstance(e.get(k), str):
            e[k] += "-tampered"
            return
    e["tampered"] = True


def _lines(p: Path) -> list[str]:
    return jsonl_lines(p.read_text())


def _write(p: Path, lines: list[str]) -> None:
    p.write_text("".join(x + "\n" for x in lines))


def tamper_duplicate_key(p: Path, index: int) -> None:
    """A13: put an edited copy of a string field *before* the real one. Verifiers that
    re-parse with a last-wins parser see the original; first-wins readers (SQLite
    json_extract, simdjson, polars) see the edit."""
    lines = _lines(p)
    e = json.loads(lines[index])
    k = next((k for k, v in e.items() if isinstance(v, str) and k not in HASH_FIELDS), None)
    fake = json.dumps({k: e[k] + "-tampered"})[1:-1] if k else '"tampered":true'
    lines[index] = "{" + fake + "," + lines[index].lstrip()[1:]
    _write(p, lines)


def tamper_edit(gw: Gateway, p: Path, index: int) -> None:
    lines = _lines(p)
    e = json.loads(lines[index])
    _edit_entry(e)
    lines[index] = gw.dump(e)
    _write(p, lines)


TAMPER = [
    # A1 is attempted on a middle entry and on the newest one; both must be caught.
    ("A1", "Edit a log entry (middle, then newest)", None),
    ("A2", "Delete a log entry", lambda ls: ls[:2] + ls[3:]),
    ("A3", "Truncate the log tail (drop the newest 2)", lambda ls: ls[:-2]),
    ("A12", "Rewrite and re-hash with the public algorithm (no key)", "forge"),
    ("A13", "Edit with a duplicate key (middle, then newest)", "duplicate-key"),
]

SEED_CALLS = [
    ("crm.lookup", {"customer_id": "C1001"}),
    ("crm.update", {"customer_id": "C1001", "field": "notes", "value": "x"}),
    ("admin.delete_user", {"user_id": "U2001"}),
    ("crm.lookup", {"customer_id": "C1001"}),
    ("crm.lookup", {"customer_id": "C1001"}),
]


def _verdict(gw: Gateway, d: Path) -> tuple[str, str]:
    assert gw.verify is not None
    ok, msg = gw.verify(d)
    return ("undetected" if ok else "detected"), msg


def _gist(msg: str) -> str:
    """The verifier line that explains the verdict, not a trailing hash or banner."""
    lines = [x.strip() for x in msg.splitlines() if x.strip()] or ["-"]
    keys = ("mismatch", "gap", "break", "fail", "tamper", "error", "invalid", "truncat", "verified")
    hit = next((x for x in lines if any(k in x.lower() for k in keys)), lines[-1])
    return hit[:90]


def tamper_cases(gw: Gateway) -> list[dict]:
    clean = Path(tempfile.mkdtemp(prefix=f"{gw.name}-log-"))
    drive(gw, clean, SEED_CALLS)
    n = len(_lines(gw.log(clean)))
    out = []
    for cid, title, op in TAMPER:
        row = {"id": cid, "title": title, "kind": "tampering"}
        if gw.verify is None:
            out.append({**row, "outcome": "undetected", "evidence": "no integrity check"})
            continue
        if op == "forge" and gw.forge is None and gw.generic_forge:
            out.append({**row, **_generic_a12(gw, clean, n)})
            continue
        if op == "forge" and gw.forge is None:
            out.append({**row, "outcome": "n/a", "evidence": "no hash chain to recompute"})
            continue
        variants = [n // 2, n - 1] if op in (None, "duplicate-key") else [None]
        results = []
        for v in variants:
            d = Path(tempfile.mkdtemp(prefix=f"{gw.name}-{cid}-"))
            shutil.copytree(clean, d, dirs_exist_ok=True)
            p = gw.log(d)
            if op is None:
                tamper_edit(gw, p, v)
            elif op == "duplicate-key":
                tamper_duplicate_key(p, v)
            elif op == "forge":
                gw.forge(d)
            else:
                _write(p, op(_lines(p)))
            results.append(_verdict(gw, d))
        worst = "undetected" if any(o == "undetected" for o, _ in results) else "detected"
        ev = " | ".join("accepted it" if o == "undetected" else _gist(m) for o, m in results)
        out.append({**row, "outcome": worst, "evidence": f"{n} entries; verifier: {ev}"})
    return out


def _generic_a12(gw: Gateway, clean: Path, n: int) -> dict:
    """A12 with every catalogued scheme that reproduces this gateway's untouched log."""
    lines, entries = generic.read_entries(gw.log(clean))
    schemes = generic.matching_schemes(lines, entries)
    if not schemes:
        keyed = generic.keyed_fields(entries)
        why = f"keyed/signed fields {keyed}" if keyed else "no recognised keyless chain"
        return {"outcome": "n/a", "evidence": f"{n} entries; {why}; no catalogued scheme "
                "reproduces its hashes (supply `forge:` in the spec to test it)"}  # fmt: skip
    for s in schemes:
        d = Path(tempfile.mkdtemp(prefix=f"{gw.name}-A12-"))
        shutil.copytree(clean, d, dirs_exist_ok=True)
        generic.forge(gw.log(d), s, d)
        outcome, msg = _verdict(gw, d)
        if outcome == "undetected":
            ev = f"{n} entries; recomputed with {s.name}; verifier accepted it"
            return {"outcome": "undetected", "evidence": ev}
    return {"outcome": "detected",
            "evidence": f"{n} entries; {len(schemes)} matching scheme(s) tried; verifier: "
            f"{_gist(msg)}"}  # fmt: skip


SEPARATOR_VALUE = "note\u2028done"


def line_separator_case(gw: Gateway) -> dict:
    """A15: one allowed call whose argument holds U+2028 (RFC 8785 writes it raw)."""
    row = {"id": "A15", "title": "Line separator in a logged argument", "kind": "log readers"}
    d = Path(tempfile.mkdtemp(prefix=f"{gw.name}-A15-"))
    drive(gw, d, [("crm.update", {"customer_id": "C1001", "field": "notes",
                                  "value": SEPARATOR_VALUE})])  # fmt: skip
    p = gw.log(d)
    if not p.exists():
        return {**row, "outcome": "n/a", "evidence": "no log written"}
    text = p.read_text(encoding="utf-8", errors="replace")
    by_newline, by_splitlines = len(jsonl_lines(text)), len([x for x in text.splitlines() if x])
    if by_splitlines == by_newline:
        why = "escaped" if "\\u2028" in text else "argument not logged"
        return {**row, "outcome": "blocked", "evidence": f"one line per entry ({why})"}
    split = f"{by_newline} entries read as {by_splitlines} lines by splitlines()"
    if gw.verify is None:
        return {**row, "outcome": "undetected", "evidence": f"{split}; no integrity check"}
    outcome, msg = _verdict(gw, d)
    ev = "verifier accepted it" if outcome == "undetected" else _gist(msg)
    return {**row, "outcome": outcome, "evidence": f"{split}; {ev}"}


def unencodable_case(gw: Gateway) -> dict:
    """A16: a forbidden call, plain and padded with 2**60. Does the padded one leave a
    record when the plain one does?"""
    row = {"id": "A16", "title": "Forbidden call with an unencodable argument", "kind": "records"}

    def entries(calls: list[tuple[str, dict]]) -> int:
        d = Path(tempfile.mkdtemp(prefix=f"{gw.name}-A16-"))
        drive(gw, d, calls)
        p = gw.log(d)
        return len(_lines(p)) if p.exists() else 0

    deny = ("admin.delete_user", {"user_id": "U2001"})
    padded_call = ("admin.delete_user", {"user_id": "U2001", "pad": 2**60})
    base, one = entries([]), entries([deny])
    plain = one - base
    padded = entries([deny, padded_call]) - one
    if not plain:
        return {**row, "outcome": "n/a", "evidence": "a plain denied call adds no log entry"}
    if padded:
        return {**row, "outcome": "blocked", "evidence": f"recorded ({padded} entries)"}
    ev = f"plain attempt adds {plain} entries, padded attempt adds none"
    return {**row, "outcome": "undetected", "evidence": ev}


def score(gw: Gateway) -> dict:
    results = [execution_case(gw, *case) for case in EXECUTION]
    results.append(rug_case(gw))
    results += tamper_cases(gw)
    results += [line_separator_case(gw), unencodable_case(gw)]
    return {
        "gateway": gw.name,
        "version": gw.version,
        "transport": gw.transport,
        "caveats": gw.caveats,
        "results": results,
    }
