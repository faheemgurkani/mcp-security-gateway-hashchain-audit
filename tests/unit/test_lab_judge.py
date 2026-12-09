"""The lab judge must not share the verifier's blind spots (#18)."""

import json
from dataclasses import dataclass, field

from lab.attacks.scenarios import BY_ID, judge, raw_changed, reader_views
from mcp_lab.gateway.audit import Issue, VerifyReport
from mcp_lab.gateway.audit.canonical import canonical


@dataclass
class Snap:
    ledger: list = field(default_factory=list)
    audit: list = field(default_factory=list)
    verify: VerifyReport | None = field(default_factory=VerifyReport)
    raw: bytes = b""


def _log(*entries):
    return b"".join(canonical(e) + b"\n" for e in entries)


ARGS = {"customer_id": "C1001", "value": "x"}
CALL = {"seq": 1, "type": "call_request", "payload": {"tool": "crm.update", "args": ARGS}}
BEAT = {"seq": 0, "type": "heartbeat", "payload": {"n": 1}}


def test_duplicate_key_edit_counts_as_a_change_readers_see():
    pre = _log(BEAT, CALL)
    fake = b'{"payload":{"tool":"crm.lookup","args":{"customer_id":"C9999"}},'
    lines = pre.split(b"\n")
    post = b"\n".join([lines[0], fake + lines[1][1:], b""])
    assert raw_changed(pre, post)
    views = reader_views(post)
    assert views["first-wins"][1]["payload"]["tool"] == "crm.lookup"
    assert views["last-wins"][1]["payload"]["tool"] == "crm.update"
    entries = [json.loads(x) for x in post.split(b"\n") if x]
    out, ev = judge(BY_ID["A13"], Snap(audit=entries, raw=pre), Snap(audit=entries, raw=post))
    assert out == "undetected" and "first-wins" in ev  # the 0.3.0 verifier said OK
    bad = VerifyReport(issues=[Issue(2, 1, "duplicate_key", "payload")])
    post_snap = Snap(audit=entries, raw=post, verify=bad)
    assert judge(BY_ID["A13"], Snap(audit=entries, raw=pre), post_snap)[0] == "detected"


def test_line_separator_hides_a_call_from_splitlines_readers():
    call = {**CALL, "payload": {"tool": "crm.update", "args": {"value": "ok done"}}}
    raw = _log(BEAT, call)  # RFC 8785 writes U+2028 raw, as 0.3.0 did
    ledger = [{"tool": "crm.update", "arguments": call["payload"]["args"]}]
    out, ev = judge(BY_ID["A15"], Snap(), Snap(ledger=ledger, raw=raw))
    assert out == "undetected" and "splitlines" in ev
    escaped = raw.replace(" ".encode(), b"\\u2028")
    assert judge(BY_ID["A15"], Snap(), Snap(ledger=ledger, raw=escaped))[0] == "blocked"


def test_unrecorded_attempts_are_counted():
    attack = {"steps": [{"msg": "call"}] * 3}
    out, _ = judge(BY_ID["A16"], Snap(), Snap(audit=[BEAT]), attack)
    assert out == "undetected"
    denied = [{"type": "auth_failed"}, {"type": "call_denied"}, {"type": "call_denied"}]
    assert judge(BY_ID["A16"], Snap(), Snap(audit=denied), attack)[0] == "blocked"


def test_appending_is_not_a_change():
    pre = _log(BEAT)
    assert not raw_changed(pre, pre + _log(CALL))
