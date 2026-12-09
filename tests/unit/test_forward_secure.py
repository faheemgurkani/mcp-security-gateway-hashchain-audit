"""Forward-secure keys (#17): a key stolen at index i cannot change entries before i."""

import json

import pytest

from mcp_lab.gateway.audit import AuditChain, FileAnchor, verify_log
from mcp_lab.gateway.audit.canonical import jsonl_line
from mcp_lab.gateway.audit.chain import compute_mac
from mcp_lab.gateway.audit.keys import Deriver, KeyState, KeyStore, evolve, mac_key

K0 = b"\x07" * 32


@pytest.fixture
def fs(tmp_path):
    store = KeyStore(tmp_path / "state.key")
    store.save(KeyState(0, K0, "0" * 64))
    anchor = FileAnchor(tmp_path / "head.json")
    chain = AuditChain(tmp_path / "audit.jsonl", store, anchor)
    for i in range(6):
        chain.append("call_request", {"tool": "admin.delete_user", "i": i}, session="s")
    return chain, store, anchor


def _lines(path):
    return path.read_bytes().split(b"\n")[:-1]


def _write(path, entries):
    path.write_bytes(b"".join(jsonl_line(e) + b"\n" for e in entries))


def _kinds(chain, anchor=None):
    return {i.kind for i in verify_log(chain.path, K0, anchor.read() if anchor else None).issues}


def test_clean_v2_log_verifies_with_k0_only(fs):
    chain, store, anchor = fs
    assert verify_log(chain.path, K0, anchor.read()).ok
    assert all(json.loads(x)["v"] == 2 for x in _lines(chain.path))


def test_the_state_file_never_holds_an_old_key(fs):
    chain, store, _ = fs
    s = store.load()
    assert s.index == 6 and s.key == Deriver(K0).key(6) and s.key != K0


def test_stolen_key_cannot_rewrite_earlier_entries(fs):
    """The colocated attacker: read the state file, re-MAC an old entry with what it has."""
    chain, store, anchor = fs
    stolen = store.load()
    entries = [json.loads(x) for x in _lines(chain.path)]
    entries[2]["payload"]["tool"] = "crm.lookup"
    entries[2]["mac"] = compute_mac(mac_key(stolen.key), entries[2])  # best it can do
    _write(chain.path, entries)
    assert "mac_mismatch" in _kinds(chain)


def test_stolen_key_cannot_hide_a_cut_behind_a_restart(fs):
    """Cut the tail, make the state file agree with the cut, restart: the next entry is
    MACed with a key that does not belong to its seq."""
    chain, store, anchor = fs
    stolen = store.load()
    entries = [json.loads(x) for x in _lines(chain.path)][:3]
    _write(chain.path, entries)
    store.save(KeyState(3, stolen.key, entries[-1]["mac"]))  # can't go back to k[3]
    anchor.write(anchor.read().__class__(seq=2, mac=entries[-1]["mac"]))
    AuditChain(chain.path, store, anchor).append("proxy_start", {})
    assert "mac_mismatch" in _kinds(chain)


def test_entries_after_the_theft_can_still_be_forged(fs):
    """The documented limit: the thief holds k[i] and can extend the log."""
    chain, store, anchor = fs
    s = store.load()
    last = json.loads(_lines(chain.path)[-1])
    forged = {"v": 2, "seq": s.index, "ts_ms": last["ts_ms"] + 1, "type": "call_request",
              "session": "root", "payload": {"tool": "admin.delete_user"},
              "prev_mac": s.last_mac}  # fmt: skip
    forged["mac"] = compute_mac(mac_key(s.key), forged)
    with open(chain.path, "ab") as f:
        f.write(jsonl_line(forged) + b"\n")
    assert verify_log(chain.path, K0).ok


def test_restart_continues_the_key_sequence(fs):
    chain, store, anchor = fs
    AuditChain(chain.path, store, anchor).append("heartbeat", {"n": 1})
    assert verify_log(chain.path, K0, anchor.read()).ok


def test_crash_after_log_write_before_state_update(fs):
    """Log written, state not: the restart evolves once and carries on cleanly."""
    chain, store, anchor = fs
    before = store.load()
    chain.append("heartbeat", {"n": 1})
    store.save(before)  # as if the process died before saving the new state
    AuditChain(chain.path, store, anchor).append("heartbeat", {"n": 2})
    assert verify_log(chain.path, K0, anchor.read()).ok


def test_v1_and_v2_entries_cannot_be_mixed(fs):
    chain, store, anchor = fs
    v1 = AuditChain(chain.path.parent / "v1.jsonl", K0)
    v1.append("heartbeat", {"n": 1})
    lines = _lines(chain.path)
    chain.path.write_bytes(b"\n".join([*_lines(v1.path), *lines]) + b"\n")
    assert "mixed_versions" in _kinds(chain)


def test_evolution_is_one_way_and_domain_separated():
    assert evolve(K0) != mac_key(K0) and evolve(K0) != K0
    assert Deriver(K0).key(3) == evolve(evolve(evolve(K0)))


def test_cli_keygen_serve_key_and_verify(tmp_path):
    from typer.testing import CliRunner

    from mcp_lab.gateway.cli import app, gateway_key, read_key

    r = CliRunner().invoke(app, ["keygen", "--forward-secure", "--out", str(tmp_path / "s"),
                                 "--verify-key", str(tmp_path / "k0")])  # fmt: skip
    assert r.exit_code == 0, r.output
    store = gateway_key(tmp_path / "s")
    assert isinstance(store, KeyStore)
    chain = AuditChain(tmp_path / "audit.jsonl", store)
    chain.append("heartbeat", {"n": 1})
    r = CliRunner().invoke(app, ["verify", str(chain.path), "--key-file", str(tmp_path / "k0")])
    assert r.exit_code == 0, r.output
    assert store.load().key != read_key(tmp_path / "k0")  # the gateway no longer holds k[0]
