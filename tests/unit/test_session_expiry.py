"""Session tokens expire and can be revoked without a restart (#49)."""

import json
import os
import time

import pytest
import typer
from typer.testing import CliRunner

from mcp_lab.gateway.cli import app, parse_ttl
from mcp_lab.gateway.identity import SessionRegistry, hash_token
from mcp_lab.gateway.identity.session import parse_expiry


def _write(path, sessions):
    path.write_text(json.dumps({"sessions": sessions}))
    st = path.stat()  # make the change visible even on coarse-mtime filesystems
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))


def _entry(token, **kw):
    return {"principal": "alice", "role": "user", "token_sha256": hash_token(token), **kw}


def test_expired_token_is_refused(tmp_path):
    f = tmp_path / "s.yaml"
    _write(
        f,
        [
            _entry("old", expires_at=time.time() - 1),
            _entry("new", expires_at="2999-01-01T00:00:00Z"),
        ],
    )
    reg = SessionRegistry.from_yaml(f)
    assert reg.check("old") == (None, "expired")
    assert reg.check("new")[1] == "ok"
    assert reg.check("forged") == (None, "unknown")
    assert reg.check(None) == (None, "missing")


def test_yaml_timestamps_and_naive_times_are_utc():
    assert parse_expiry("1970-01-01T00:01:00") == 60.0
    assert parse_expiry("1970-01-01T00:01:00Z") == 60.0
    assert parse_expiry(None) is None
    with pytest.raises(ValueError):
        parse_expiry(True)


def test_editing_the_file_revokes_without_a_restart(tmp_path):
    f = tmp_path / "s.yaml"
    _write(f, [_entry("tok")])
    reg = SessionRegistry.from_yaml(f)
    assert reg.resolve("tok") is not None
    _write(f, [])
    assert reg.resolve("tok") is None


def test_unreadable_file_fails_closed(tmp_path):
    f = tmp_path / "s.yaml"
    _write(f, [_entry("tok")])
    reg = SessionRegistry.from_yaml(f)
    f.write_text("sessions: [ {unclosed")
    st = f.stat()
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000))
    assert reg.resolve("tok") is None


@pytest.mark.parametrize("text,seconds", [("90", 90), ("30m", 1800), ("8h", 28800), ("7d", 604800)])
def test_parse_ttl(text, seconds):
    assert parse_ttl(text) == seconds


@pytest.mark.parametrize("text", ["0", "-5", "8x", "h", ""])
def test_parse_ttl_rejects(text):
    with pytest.raises(typer.BadParameter):
        parse_ttl(text)


def test_issue_with_ttl_then_revoke(tmp_path):
    f, run = tmp_path / "s.yaml", CliRunner()
    r = run.invoke(
        app,
        [
            "issue-token",
            "--sessions",
            str(f),
            "--principal",
            "bob",
            "--role",
            "user",
            "--ttl",
            "1h",
        ],
    )
    assert r.exit_code == 0, r.output
    token = r.output.strip()
    reg = SessionRegistry.from_yaml(f)
    p = reg.resolve(token)
    assert p is not None and 3500 < p.expires_at - time.time() <= 3600
    r = run.invoke(app, ["revoke-token", "--sessions", str(f), "--token", token])
    assert r.exit_code == 0 and "revoked 1" in r.output
    assert SessionRegistry.from_yaml(f).resolve(token) is None
    r = run.invoke(app, ["revoke-token", "--sessions", str(f), "--principal", "nobody"])
    assert r.exit_code == 1
