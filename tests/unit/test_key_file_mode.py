"""#59: the gateway refuses trust files other users can change, and secrets they can read."""

import json
import os
import sys

import pytest
from typer.testing import CliRunner

from mcp_lab.gateway.cli import app, gateway_key
from mcp_lab.gateway.identity import SessionRegistry, hash_token

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")

KEY = "ab" * 32
TOKEN = "user-token-59"


def _file(path, text, mode):
    path.write_text(text)
    path.chmod(mode)
    return path


def _sessions(path, mode=0o644):
    entry = {"principal": "alice", "role": "user", "token_sha256": hash_token(TOKEN)}
    return _file(path, json.dumps({"sessions": [entry]}), mode)


def _serve(tmp_path, key_mode=0o600, sessions_mode=0o644, *extra):
    key = _file(tmp_path / "audit.key", KEY, key_mode)
    sessions = _sessions(tmp_path / "sessions.yaml", sessions_mode)
    argv = ["serve", "--upstream", "true", "--sessions", str(sessions), "--key-file", str(key)]
    argv += ["--log", str(tmp_path / "audit.jsonl"), *extra]
    return CliRunner().invoke(app, argv)


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604])
def test_serve_refuses_a_key_others_can_read(tmp_path, mode):
    r = _serve(tmp_path, key_mode=mode)
    assert r.exit_code == 2, r.output
    assert "audit.key" in r.output and "readable by group or others" in r.output
    assert not (tmp_path / "audit.jsonl").exists()  # refused before the log is opened


@pytest.mark.parametrize("mode", [0o620, 0o602, 0o666])
def test_serve_refuses_a_key_others_can_write_even_when_shared(tmp_path, mode):
    r = _serve(tmp_path, mode, 0o644, "--allow-shared-key")
    assert r.exit_code == 2, r.output
    assert "writable by group or others" in r.output


def test_serve_refuses_a_sessions_file_others_can_write(tmp_path):
    r = _serve(tmp_path, 0o600, 0o666)
    assert r.exit_code == 2, r.output
    assert "sessions.yaml" in r.output and "writable" in r.output


def test_serve_refuses_a_shared_upstream_token(tmp_path):
    tok = _file(tmp_path / "upstream_token", "secret-upstream", 0o644)
    r = _serve(tmp_path, 0o600, 0o644, "--upstream-token-file", str(tok))
    assert r.exit_code == 2, r.output
    assert "upstream_token" in r.output


def test_owner_only_and_explicitly_shared_keys_load(tmp_path):
    assert gateway_key(_file(tmp_path / "a", KEY, 0o600)) == bytes.fromhex(KEY)
    assert gateway_key(_file(tmp_path / "b", KEY, 0o400)) == bytes.fromhex(KEY)
    shared = _file(tmp_path / "c", KEY, 0o644)
    assert gateway_key(shared, allow_shared=True) == bytes.fromhex(KEY)


def test_forward_secure_state_is_checked_too(tmp_path):
    k0 = tmp_path / "k0"
    state = tmp_path / "state"
    argv = ["keygen", "--forward-secure", "--out", str(state), "--verify-key", str(k0)]
    assert CliRunner().invoke(app, argv).exit_code == 0
    assert oct(state.stat().st_mode & 0o777) == "0o600"  # keygen's own files pass
    gateway_key(state)
    state.chmod(0o644)
    with pytest.raises(ValueError, match="readable by group or others"):
        gateway_key(state)


def test_symlinked_key_is_judged_by_its_target(tmp_path):
    """Kubernetes mounts Secrets through symlinks: follow them, check the real file."""
    target = _file(tmp_path / "real", KEY, 0o600)
    link = tmp_path / "link"
    link.symlink_to(target)
    assert gateway_key(link) == bytes.fromhex(KEY)
    target.chmod(0o644)
    with pytest.raises(ValueError, match="readable"):
        gateway_key(link)


def test_a_fifo_is_refused(tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)  # a writer, so opening it can't block
    try:
        with pytest.raises(ValueError, match="not a regular file"):
            gateway_key(fifo)
    finally:
        os.close(fd)


def test_verify_refuses_a_key_others_can_replace(tmp_path):
    key = _file(tmp_path / "k", KEY, 0o664)
    (tmp_path / "log").write_text("")
    r = CliRunner().invoke(app, ["verify", str(tmp_path / "log"), "--key-file", str(key)])
    assert r.exit_code == 2, r.output
    assert "writable by group or others" in r.output


def test_sessions_reload_fails_closed_when_the_file_becomes_writable(tmp_path):
    f = _sessions(tmp_path / "sessions.yaml")
    reg = SessionRegistry.from_yaml(f)
    assert reg.resolve(TOKEN) is not None
    f.chmod(0o666)
    f.write_text(f.read_text() + "\n")  # a change the registry notices
    assert reg.check(TOKEN)[1] == "unknown"
