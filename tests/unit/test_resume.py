"""A restart must not launder a tampered log (#12).

0.3.0 resumed from whatever the last line said and then overwrote the anchor with
the new head, so "cut the tail, wait for a restart" verified clean.
"""

import json

import pytest

from mcp_lab.gateway.audit import AuditChain, FileAnchor, verify_log

KEY = b"k" * 32


@pytest.fixture
def started(tmp_path):
    anchor = FileAnchor(tmp_path / "head.json")
    chain = AuditChain(tmp_path / "audit.jsonl", KEY, anchor)
    for i in range(6):
        chain.append("call_request", {"tool": "admin.delete_user", "i": i}, session="s")
    return chain.path, anchor


def _lines(path):
    return path.read_bytes().split(b"\n")[:-1]


def _restart(path, anchor):
    chain = AuditChain(path, KEY, anchor)
    chain.append("proxy_start", {})
    chain.append("heartbeat", {"n": 1})
    return verify_log(path, KEY, anchor.read())


def test_truncate_then_restart_is_detected(started):
    path, anchor = started
    path.write_bytes(b"\n".join(_lines(path)[:3]) + b"\n")
    report = _restart(path, anchor)
    kinds = {i.kind for i in report.issues}
    assert "resume_mismatch" in kinds
    assert {"seq_gap", "broken_link"} <= kinds  # visible to any chain verifier too


def test_resume_mismatch_records_both_heads(started):
    path, anchor = started
    path.write_bytes(b"\n".join(_lines(path)[:3]) + b"\n")
    _restart(path, anchor)
    rec = next(json.loads(x) for x in _lines(path) if b"resume_mismatch" in x)["payload"]
    assert rec["anchor"]["seq"] == 5 and rec["log_tail"]["seq"] == 2


def test_deleted_log_then_restart_is_detected(started):
    path, anchor = started
    path.unlink()
    assert "resume_mismatch" in {i.kind for i in _restart(path, anchor).issues}


def test_garbage_tail_then_restart_is_detected(started):
    path, anchor = started
    lines = _lines(path)
    forged = json.loads(lines[-1])
    forged.update(seq=6, prev_mac=forged["mac"], mac="0" * 64)
    path.write_bytes(b"\n".join([*lines, json.dumps(forged).encode()]) + b"\n")
    assert "resume_mismatch" in {i.kind for i in _restart(path, anchor).issues}


def test_plain_restart_is_clean(started):
    path, anchor = started
    assert _restart(path, anchor).ok


def test_crash_between_log_and_anchor_write_is_clean(started, tmp_path):
    """The log is written before the anchor: one authentic entry ahead is a crash, not
    an attack."""
    path, anchor = started
    head = anchor.read()
    AuditChain(path, KEY, None).append("heartbeat", {"n": 9})  # log advances, anchor not
    assert anchor.read() == head
    assert _restart(path, anchor).ok


def test_verifier_checks_the_anchor_against_a_longer_log(started):
    """An anchor that is behind the log must still match the entry at its seq."""
    path, anchor = started
    stale = FileAnchor(path.parent / "stale.json")
    stale.write(anchor.read().__class__(seq=2, mac="f" * 64))
    issues = verify_log(path, KEY, stale.read()).issues
    assert [i.kind for i in issues] == ["anchor_mismatch"]


def test_garbage_tail_without_anchor_does_not_stop_the_gateway(tmp_path):
    """No anchor: continue from the last authentic entry and record what was found."""
    chain = AuditChain(tmp_path / "audit.jsonl", KEY)
    chain.append("heartbeat", {"n": 1})
    with open(chain.path, "ab") as f:
        f.write(b'{"seq": 1, "mac": "00"}\n')
    restarted = AuditChain(chain.path, KEY)
    assert restarted.head is not None and restarted.head.seq == 1  # the resume_mismatch
    kinds = {i.kind for i in verify_log(chain.path, KEY).issues}
    assert "resume_mismatch" in kinds and "mac_mismatch" in kinds
