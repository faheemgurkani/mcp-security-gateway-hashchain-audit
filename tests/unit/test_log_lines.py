"""What is on disk must be exactly what the MAC covers (#13, #14).

A verifier that checks the MAC of the *parsed* entry accepts any line that parses to
the same object. Readers that parse differently (first-wins duplicate keys, or
``str.splitlines()``) then see something the MAC never covered.
"""

import json

import pytest

from mcp_lab.gateway.audit import AuditChain, FileAnchor, verify_log
from mcp_lab.gateway.audit.canonical import canonical, jsonl_line

KEY = b"k" * 32
SEPARATORS = ["\u2028", "\u2029", "\u0085"]


@pytest.fixture
def log(tmp_path):
    anchor = FileAnchor(tmp_path / "head.json")
    chain = AuditChain(tmp_path / "audit.jsonl", KEY, anchor)
    for user in ("U2001", "U2002", "U2003"):
        chain.append("call_request", {"tool": "admin.delete_user", "args": {"user_id": user}})
    return chain.path, anchor


def _lines(path):
    return path.read_bytes().split(b"\n")[:-1]


def _kinds(path, anchor):
    return [i.kind for i in verify_log(path, KEY, anchor.read()).issues]


def test_duplicate_key_edit_is_rejected(log):
    """First-wins readers (SQLite json_extract, simdjson) would show the first payload."""
    path, anchor = log
    lines = _lines(path)
    fake = b'{"payload":{"tool":"crm.lookup","args":{"customer_id":"C1001"}},'
    lines[1] = fake + lines[1][1:]
    path.write_bytes(b"\n".join(lines) + b"\n")
    assert json.loads(lines[1])["payload"]["tool"] == "admin.delete_user"  # last wins
    assert "duplicate_key" in _kinds(path, anchor)


def test_reformatted_line_is_rejected(log):
    path, anchor = log
    lines = _lines(path)
    lines[1] = json.dumps(json.loads(lines[1]), indent=None).encode()  # same object, spaces
    path.write_bytes(b"\n".join(lines) + b"\n")
    assert _kinds(path, anchor) == ["non_canonical"]


def test_blank_line_is_rejected(log):
    path, anchor = log
    lines = _lines(path)
    path.write_bytes(b"\n".join([lines[0], b"  ", *lines[1:]]) + b"\n")
    assert _kinds(path, anchor) == ["non_canonical"]


@pytest.mark.parametrize("sep", SEPARATORS)
def test_line_separators_are_escaped_on_disk(tmp_path, sep):
    chain = AuditChain(tmp_path / "audit.jsonl", KEY)
    chain.append("call_request", {"tool": "crm.update", "args": {"value": f"a{sep}b"}})
    raw = chain.path.read_text(encoding="utf-8")
    assert len(raw.splitlines()) == 1  # a splitlines() reader still sees one entry
    assert json.loads(raw)["payload"]["args"]["value"] == f"a{sep}b"
    assert verify_log(chain.path, KEY).ok


@pytest.mark.parametrize("sep", SEPARATORS)
def test_raw_line_separator_is_rejected(tmp_path, sep):
    """A line written with the separator raw (as 0.3.0 did) no longer verifies."""
    chain = AuditChain(tmp_path / "audit.jsonl", KEY)
    entry = chain.append("call_request", {"tool": "crm.update", "args": {"value": f"a{sep}b"}})
    chain.path.write_bytes(canonical(entry) + b"\n")
    assert [i.kind for i in verify_log(chain.path, KEY).issues] == ["non_canonical"]


def test_mac_still_covers_rfc8785_bytes(tmp_path):
    """Escaping changes only how a line is written, not what the MAC covers."""
    entry = {"payload": {"value": "a b"}}
    assert jsonl_line(entry) == canonical(entry).replace(" ".encode(), b"\\u2028")
    assert json.loads(jsonl_line(entry)) == entry


@pytest.mark.parametrize(
    "line",
    [
        b'{"seq": 1e400, "mac": "x"}',
        b'{"seq": "a", "mac": "x"}',
        b'{"seq": 1, "ts_ms": 9007199254740993, "mac": "x"}',
        b'{"seq": 1, "payload": NaN, "mac": "x"}',
        b"[1, 2, 3]",
        b'"just a string"',
        b"\xff\xfe",
    ],
)
def test_hostile_lines_are_reported_not_raised(log, line):
    path, anchor = log
    lines = _lines(path)
    path.write_bytes(b"\n".join([*lines, line]) + b"\n")
    report = verify_log(path, KEY, anchor.read())
    assert not report.ok


def test_jsonl_reader_keeps_raw_separators_inside_one_entry():
    """Our observer, harness and forger read with this; splitlines() would make 3 lines."""
    from mcp_lab.jsonl import jsonl_lines

    text = canonical({"value": "a b\u0085c"}).decode() + "\n"
    assert len(text.splitlines()) == 3
    assert [json.loads(x) for x in jsonl_lines(text)] == [{"value": "a b\u0085c"}]
