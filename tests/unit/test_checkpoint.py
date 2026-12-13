"""#35: signed checkpoints to a witness catch tail cuts the anchor can't."""

import hashlib
import json
import threading
import urllib.error
import urllib.request

import pytest
from typer.testing import CliRunner

from mcp_lab.gateway.audit import AuditChain, AuditWriteError, FileAnchor, Head, verify_log
from mcp_lab.gateway.audit.canonical import jsonl_line
from mcp_lab.gateway.audit.chain import compute_mac
from mcp_lab.gateway.audit.checkpoint import (
    SIG_PREFIX,
    Checkpoint,
    CheckpointError,
    CompactRange,
    Publisher,
    Signer,
    Verifier,
    leaf_hash,
    log_lines,
    node_hash,
    open_checkpoint,
    read_notes,
)
from mcp_lab.gateway.cli import app
from mcp_lab.gateway.witness import Witness, make_server

KEY = b"k" * 32
ORIGIN = "example.com/gateway-test"


def _mth(leaves: list[bytes]) -> bytes:
    """RFC 6962 section 2.1, written as the spec states it."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaf_hash(leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return node_hash(_mth(leaves[:k]), _mth(leaves[k:]))


def test_compact_range_matches_rfc6962_for_every_size():
    leaves = [f"entry {i}".encode() for i in range(70)]
    r = CompactRange()
    assert r.root() == _mth([])
    for n in range(1, 71):
        r.append(leaves[n - 1])
        assert r.root() == _mth(leaves[:n]), n


def test_signed_note_round_trip_and_tampering():
    s = Signer.parse(Signer.generate(ORIGIN).encode())  # the key file format round-trips
    v = Verifier.parse(s.vkey())
    note = s.sign(Checkpoint(ORIGIN, 3, b"\x01" * 32).text())
    lines = note.split("\n")
    assert lines[3] == "" and lines[4].startswith(SIG_PREFIX + ORIGIN + " ")
    assert open_checkpoint(note, v) == Checkpoint(ORIGIN, 3, b"\x01" * 32)
    with pytest.raises(CheckpointError, match="does not verify"):
        open_checkpoint(note.replace("\n3\n", "\n4\n", 1), v)


def test_only_a_known_key_counts():
    mine, other = Signer.generate(ORIGIN), Signer.generate("example.com/other")
    text = Checkpoint(ORIGIN, 1, b"\x02" * 32).text()
    with pytest.raises(CheckpointError, match="no signature by the expected key"):
        open_checkpoint(other.sign(text), Verifier.parse(mine.vkey()))
    both = mine.sign(text) + other.sign(text).split("\n\n")[1]  # extra unknown signature
    assert open_checkpoint(both, Verifier.parse(mine.vkey())).size == 1


@pytest.mark.parametrize("name", ["", "has space", "has+plus", "x" * 256])
def test_bad_names_are_refused(name):
    with pytest.raises(CheckpointError):
        Signer.generate(name)


def _chain(tmp_path, target, anchor=True):
    signer = Signer.parse((tmp_path / "ckpt.key").read_text())
    return AuditChain(
        tmp_path / "audit.jsonl",
        KEY,
        FileAnchor(tmp_path / "head.json") if anchor else None,
        Publisher(signer, str(target)),
    )


@pytest.fixture
def keys(tmp_path):
    s = Signer.generate(ORIGIN)
    (tmp_path / "ckpt.key").write_text(s.encode())
    (tmp_path / "ckpt.vkey").write_text(s.vkey())
    return Verifier.parse(s.vkey())


def _witnessed(store, v):
    return [open_checkpoint(n, v) for n in read_notes(store)]


def _cut(tmp_path, keep: int) -> None:
    """The colocated attacker: drop the tail and make the anchor agree."""
    log = tmp_path / "audit.jsonl"
    lines = log.read_bytes().split(b"\n")[:keep]
    log.write_bytes(b"\n".join(lines) + b"\n")
    last = json.loads(lines[-1])
    FileAnchor(tmp_path / "head.json").write(Head(seq=last["seq"], mac=last["mac"]))


def test_tail_cut_with_the_key_and_anchor_is_caught_only_by_checkpoints(tmp_path, keys):
    store = tmp_path / "checkpoints.jsonl"
    chain = _chain(tmp_path, store)
    for i in range(8):
        chain.append("call_request", {"tool": "crm.lookup", "i": i})
    cps = _witnessed(store, keys)
    assert [c.size for c in cps] == list(range(1, 9))
    log, head = tmp_path / "audit.jsonl", FileAnchor(tmp_path / "head.json")
    assert verify_log(log, KEY, head.read(), checkpoints=cps).ok

    _cut(tmp_path, 5)
    assert verify_log(log, KEY, head.read()).ok  # the gap #35 is about
    kinds = [i.kind for i in verify_log(log, KEY, head.read(), checkpoints=cps).issues]
    assert kinds == ["checkpoint_truncated"]


def test_an_edit_resigned_with_the_key_is_caught(tmp_path, keys):
    store = tmp_path / "checkpoints.jsonl"
    chain = _chain(tmp_path, store)
    for i in range(6):
        chain.append("call_request", {"tool": "admin.delete_user", "i": i})
    log = tmp_path / "audit.jsonl"
    entries = [json.loads(x) for x in log_lines(log.read_bytes())]
    entries[2]["payload"]["tool"] = "crm.lookup"  # hide the call, recompute the chain
    prev = entries[1]["mac"]
    for e in entries[2:]:
        e["prev_mac"] = prev
        e["mac"] = compute_mac(KEY, e)
        prev = e["mac"]
    log.write_bytes(b"".join(jsonl_line(e) + b"\n" for e in entries))
    FileAnchor(tmp_path / "head.json").write(Head(seq=5, mac=prev))
    cps = _witnessed(store, keys)
    assert verify_log(log, KEY, FileAnchor(tmp_path / "head.json").read()).ok
    report = verify_log(log, KEY, FileAnchor(tmp_path / "head.json").read(), checkpoints=cps)
    assert [i.kind for i in report.issues] == ["checkpoint_mismatch"]
    assert report.issues[0].line == 3  # the first witnessed size that covers the edit


@pytest.fixture
def witness(tmp_path, keys):
    w = Witness(keys, tmp_path / "witness.jsonl")
    server = make_server(w, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield w, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def _post(url, note):
    req = urllib.request.Request(url + "/checkpoint", data=note.encode(), method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def test_witness_refuses_rollback_fork_and_strangers(tmp_path, keys, witness):
    w, url = witness
    s = Signer.parse((tmp_path / "ckpt.key").read_text())
    assert _post(url, s.sign(Checkpoint(ORIGIN, 5, b"\x05" * 32).text())) == 200
    assert _post(url, s.sign(Checkpoint(ORIGIN, 4, b"\x04" * 32).text())) == 409  # rollback
    assert _post(url, s.sign(Checkpoint(ORIGIN, 5, b"\x06" * 32).text())) == 409  # fork
    stranger = Signer.generate(ORIGIN)  # same name, another key
    assert _post(url, stranger.sign(Checkpoint(ORIGIN, 9, b"\x09" * 32).text())) == 403
    assert _post(url, s.sign(Checkpoint(ORIGIN, 6, b"\x07" * 32).text())) == 200
    assert [c.size for c in _witnessed(w.store, keys)] == [5, 6]
    again = Witness(keys, w.store)  # a restarted witness remembers what it accepted
    assert again.add(s.sign(Checkpoint(ORIGIN, 5, b"\x05" * 32).text()))[0] == 409


def test_gateway_fails_closed_when_the_witness_refuses_a_cut_log(tmp_path, keys, witness):
    w, url = witness
    chain = _chain(tmp_path, url)
    for i in range(6):
        chain.append("heartbeat", {"i": i})
    _cut(tmp_path, 3)
    restarted = _chain(tmp_path, url)  # rebuilds its tree from the cut log
    with pytest.raises(AuditWriteError, match="witness did not take"):
        restarted.append("call_request", {"tool": "crm.lookup"})
    assert max(c.size for c in _witnessed(w.store, keys)) == 6  # history kept


def test_a_forged_larger_checkpoint_cannot_hide_a_cut(tmp_path, keys):
    """Holding the signing key, the attacker re-grows the log and gets a new checkpoint."""
    store = tmp_path / "checkpoints.jsonl"
    chain = _chain(tmp_path, store, anchor=False)
    for i in range(6):
        chain.append("call_request", {"i": i})
    _cut(tmp_path, 3)
    regrown = _chain(tmp_path, store, anchor=False)  # attacker's own gateway, same keys
    for i in range(5):
        regrown.append("heartbeat", {"i": i})
    cps = _witnessed(store, keys)
    report = verify_log(tmp_path / "audit.jsonl", KEY, checkpoints=cps)
    assert "checkpoint_mismatch" in [i.kind for i in report.issues]


def test_verify_cli_with_checkpoints(tmp_path, keys):
    store = tmp_path / "checkpoints.jsonl"
    chain = _chain(tmp_path, store)
    for i in range(4):
        chain.append("heartbeat", {"i": i})
    (tmp_path / "k").write_text(KEY.hex())
    (tmp_path / "k").chmod(0o600)
    argv = ["verify", str(tmp_path / "audit.jsonl"), "--key-file", str(tmp_path / "k")]
    argv += ["--checkpoints", str(store), "--checkpoint-vkey", str(tmp_path / "ckpt.vkey")]
    assert CliRunner().invoke(app, argv).exit_code == 0
    _cut(tmp_path, 2)
    r = CliRunner().invoke(app, argv)
    assert r.exit_code == 1 and "checkpoint_truncated" in r.output
    with store.open("a") as f:  # a note nobody signed is reported, not trusted
        f.write(json.dumps({"note": Checkpoint(ORIGIN, 99, b"\x00" * 32).text() + "\n"}) + "\n")
    r = CliRunner().invoke(app, argv)
    assert "checkpoint_unverified" in r.output


def test_checkpoint_keygen_writes_a_private_key_and_a_public_vkey(tmp_path):
    argv = ["checkpoint-keygen", "--origin", ORIGIN, "--out", str(tmp_path / "s")]
    argv += ["--vkey-out", str(tmp_path / "v")]
    assert CliRunner().invoke(app, argv).exit_code == 0
    assert oct((tmp_path / "s").stat().st_mode & 0o777) == "0o600"
    signer = Signer.parse((tmp_path / "s").read_text())
    assert Verifier.parse((tmp_path / "v").read_text()).name == signer.name == ORIGIN


def test_matches_gos_note_package_reference_vector():
    """golang.org/x/mod/sumdb/note's documented example (Ed25519 signatures are deterministic)."""
    skey = "PRIVATE+KEY+PeterNeumann+c74f20a3+AYEKFALVFGyNhPJEMzD1QIDr+Y7hfZx09iUvxdXHKDFz"
    vkey = "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW"
    text = (
        "If you think cryptography is the answer to your problem,\n"
        "then you don't know what your problem is.\n"
    )
    sig = (
        "x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZ"
        "SNXgKvqfqdngotpRZb6KE6RyyBwJnAM="
    )
    signer = Signer.parse(skey)
    assert signer.vkey() == vkey
    assert signer.encode() == skey
    note = signer.sign(text)
    assert note == text + "\n" + SIG_PREFIX + "PeterNeumann " + sig + "\n"
    assert Verifier.parse(vkey).open(note) == text
