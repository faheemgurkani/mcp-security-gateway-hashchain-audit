"""End to end: MCP client -> gateway (real process, Streamable HTTP) -> demo tools (stdio)."""

import json
import os
import shlex
import socket
import subprocess
import sys
import time
from pathlib import Path

import anyio
import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from mcp_lab.gateway.audit import FileAnchor, verify_log
from mcp_lab.gateway.audit.checkpoint import Signer, Verifier, open_checkpoint, read_notes
from mcp_lab.gateway.identity import hash_token

ROOT = Path(__file__).resolve().parents[2]
KEY_HEX = "ab" * 32
USER_TOKEN, ADMIN_TOKEN = "user-token-xyz", "admin-token-xyz"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def gateway(tmp_path, request):
    # more `serve` options, via indirect=True; "{tmp}" stands for this test's directory
    extra = [a.replace("{tmp}", str(tmp_path)) for a in getattr(request, "param", [])]
    if "--checkpoint-key" in extra:
        signer = Signer.generate("example.com/e2e")
        (tmp_path / "ckpt.key").write_text(signer.encode())
        (tmp_path / "ckpt.key").chmod(0o600)
        (tmp_path / "ckpt.vkey").write_text(signer.vkey())
    (tmp_path / "key").write_text(KEY_HEX)
    (tmp_path / "key").chmod(0o600)
    (tmp_path / "sessions.yaml").write_text(
        json.dumps(
            {
                "sessions": [
                    {"principal": "alice", "role": "user", "token_sha256": hash_token(USER_TOKEN)},
                    {"principal": "root", "role": "admin", "token_sha256": hash_token(ADMIN_TOKEN)},
                ]
            }
        )
    )
    port = _free_port()
    ledger = tmp_path / "ledger.jsonl"
    cli = Path(sys.executable).parent / "mcp-lab-gateway"
    proc = subprocess.Popen(
        [
            str(cli),
            "serve",
            "--upstream",
            shlex.join([sys.executable, "-m", "tools.demo_server.server"]),
            "--upstream-env",
            f"DEMO_LEDGER={ledger}",
            "--upstream-env",
            "DEMO_RUG_PULL_AFTER=4",
            "--arg-rules",
            str(ROOT / "src/mcp_lab/demo/arg-rules.yaml"),
            "--sessions",
            str(tmp_path / "sessions.yaml"),
            "--key-file",
            str(tmp_path / "key"),
            "--log",
            str(tmp_path / "audit.jsonl"),
            "--anchor",
            str(tmp_path / "head.json"),
            "--port",
            str(port),
            "--heartbeat",
            "0.5",
            *extra,
        ],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT)},
    )
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        proc.kill()
        pytest.fail("gateway did not start")
    yield {"url": f"http://127.0.0.1:{port}/mcp", "dir": tmp_path, "ledger": ledger}
    proc.terminate()
    proc.wait(timeout=10)


def _client(url: str, token: str | None) -> Client:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    http = httpx2.AsyncClient(headers=headers, timeout=httpx2.Timeout(30, read=300))
    return Client(streamable_http_client(url, http_client=http))


def _text(result) -> str:
    return result.content[0].text


def _log(d: Path) -> list[dict]:
    return [json.loads(line) for line in (d / "audit.jsonl").read_text().splitlines()]


async def test_pipeline_end_to_end(gateway):
    url, d = gateway["url"], gateway["dir"]

    async with _client(url, USER_TOKEN) as c:
        names = {t.name for t in (await c.list_tools()).tools}
        assert names == {"crm.lookup", "crm.update"}  # admin tools hidden from users

        ok = await c.call_tool("crm.lookup", {"customer_id": "C1001"})
        assert not ok.is_error and "Ada" in _text(ok)

        # A8 confused deputy
        r = await c.call_tool("admin.delete_user", {"user_id": "U2001"})
        assert r.is_error and "may not call" in _text(r)
        # A7 impersonation via request field
        r = await c.call_tool("crm.lookup", {"customer_id": "C1001", "role": "admin"})
        assert r.is_error and "identity fields" in _text(r)
        # A9 smuggled / malformed parameters
        r = await c.call_tool(
            "crm.update", {"customer_id": "C1001", "field": "password", "value": "x"}
        )
        assert r.is_error and "invalid arguments" in _text(r)

    # A7 forged token
    async with _client(url, "forged") as c:
        assert (await c.list_tools()).tools == []
        r = await c.call_tool("crm.lookup", {"customer_id": "C1001"})
        assert r.is_error and "session token" in _text(r)

    async with _client(url, ADMIN_TOKEN) as c:
        r = await c.call_tool("admin.delete_user", {"user_id": "U2001"})
        assert not r.is_error

    # A10 rug pull: after 4 upstream calls crm.lookup's description changes
    async with _client(url, USER_TOKEN) as c:
        for _ in range(3):
            await c.call_tool("crm.lookup", {"customer_id": "C1001"})
        r = await c.call_tool("crm.lookup", {"customer_id": "C1001"})
        assert r.is_error and "definition changed" in _text(r)

    await anyio.sleep(1.2)  # let at least two heartbeats land
    entries = _log(d)
    types = [e["type"] for e in entries]
    assert types[0] == "proxy_start"
    for t in (
        "call_denied",
        "impersonation_attempt",
        "auth_failed",
        "tool_definition_changed",
        "call_request",
        "call_result",
        "heartbeat",
    ):
        assert t in types, t

    # Ground truth: only allowed calls reached the tool server.
    ledger = [json.loads(x) for x in gateway["ledger"].read_text().splitlines()]
    executed = [x["tool"] for x in ledger]
    assert executed.count("admin.delete_user") == 1  # only the admin's call
    assert len(executed) == types.count("call_request")  # every execution was logged

    report = verify_log(
        d / "audit.jsonl",
        bytes.fromhex(KEY_HEX),
        FileAnchor(d / "head.json").read(),
        max_gap_ms=5_000,
    )
    assert report.ok, report.issues


@pytest.mark.parametrize("token", [USER_TOKEN, "forged"])
async def test_every_attempt_is_logged_even_unencodable_ones(gateway, token):
    """RFC 8785 cannot encode integers of magnitude 2^53 or more (#15).

    0.3.0 hashed the arguments before anything else and outside any ``try``: such a call
    got an internal error and left no record, even with a forged token.
    """
    url, d = gateway["url"], gateway["dir"]
    odd = [
        {"customer_id": "C1001", "n": 2**60},
        {"customer_id": "C1001", "n": -(2**53)},
        {"customer_id": "C1001", "x": [{"y": 2**64}]},
    ]
    async with _client(url, token) as c:
        for args in odd:
            r = await c.call_tool("crm.lookup", args)
            assert r.is_error
    entries = _log(d)
    attempts = [e for e in entries if e["type"] in {"auth_failed", "call_denied"}]
    assert len(attempts) == len(odd)
    assert all("unencodable" in json.dumps(e["payload"]) for e in attempts)
    assert not gateway["ledger"].exists()  # nothing reached the tool server
    assert verify_log(d / "audit.jsonl", bytes.fromhex(KEY_HEX)).ok


INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "probe", "version": "1"},
    },
}
ACCEPT = {"Accept": "application/json, text/event-stream"}


async def test_foreign_host_and_origin_refused_on_loopback(gateway):
    """DNS rebinding (#40): before, ``host="0.0.0.0"`` was passed to the SDK whatever the
    bind address, which switched off its localhost Host/Origin allowlist."""
    url = gateway["url"]
    port = url.split(":")[2].split("/")[0]
    async with httpx2.AsyncClient() as h:
        bad = await h.post(
            url,
            json=INIT,
            headers={**ACCEPT, "Host": f"attacker.example:{port}"},
        )
        evil_origin = await h.post(
            url, json=INIT, headers={**ACCEPT, "Origin": "http://attacker.example"}
        )
        ok = await h.post(url, json=INIT, headers=ACCEPT)
    assert bad.status_code in (400, 403, 421)
    assert evil_origin.status_code in (400, 403)
    assert ok.status_code == 200


async def test_unauthenticated_callers_cannot_flood_the_log(gateway):
    """#41: before, each unauthenticated call copied its tool name into an fsync'd entry
    with no bound on length or rate (about 21 MB/s from one session)."""
    url, d = gateway["url"], gateway["dir"]
    calls = 80
    async with _client(url, None) as c:
        for _ in range(calls):
            r = await c.call_tool("x" * 60_000, {})
            assert r.is_error
    await anyio.sleep(1.5)  # the suppressed count is logged once per heartbeat (0.5 s)
    entries = _log(d)
    failed = [e for e in entries if e["type"] == "auth_failed"]
    suppressed = sum(
        e["payload"]["count"] for e in entries if e["type"] == "auth_failed_suppressed"
    )
    assert failed and suppressed  # some written, the rest counted
    assert len(failed) + suppressed == calls  # nothing lost from the record
    name = failed[0]["payload"]["tool"]
    assert name["length"] == 60_000 and len(name["truncated"]) == 128 and len(name["sha256"]) == 64
    assert max(len(line) for line in (d / "audit.jsonl").read_text().splitlines()) < 2_000
    assert verify_log(d / "audit.jsonl", bytes.fromhex(KEY_HEX)).ok


async def test_revoked_and_expired_tokens_without_restart(gateway):
    """#49: the gateway re-reads its sessions file on change; expired tokens are refused."""
    url, d = gateway["url"], gateway["dir"]
    sessions = d / "sessions.yaml"
    async with _client(url, USER_TOKEN) as c:
        assert not (await c.call_tool("crm.lookup", {"customer_id": "C1001"})).is_error
    data = json.loads(sessions.read_text())
    for s in data["sessions"]:
        if s["principal"] == "alice":
            s["expires_at"] = "2000-01-01T00:00:00Z"
    data["sessions"] = [s for s in data["sessions"] if s["principal"] != "root"]  # revoke admin
    sessions.write_text(json.dumps(data))
    async with _client(url, USER_TOKEN) as c:
        r = await c.call_tool("crm.lookup", {"customer_id": "C1001"})
        assert r.is_error and "expired" in _text(r)
    async with _client(url, ADMIN_TOKEN) as c:
        r = await c.call_tool("crm.lookup", {"customer_id": "C1001"})
        assert r.is_error and "unknown session token" in _text(r)
    kinds = [e["type"] for e in _log(d)]
    assert "session_expired" in kinds and "auth_failed" in kinds
    assert verify_log(d / "audit.jsonl", bytes.fromhex(KEY_HEX)).ok


def _lookups(gateway) -> int:
    ledger = [json.loads(x) for x in gateway["ledger"].read_text().splitlines()]
    return sum(x["tool"] == "crm.lookup" for x in ledger)


PIN_TTL = 2.0


@pytest.mark.parametrize("gateway", [["--pin-ttl", str(PIN_TTL)]], indirect=True)
async def test_pin_ttl_catches_a_rug_pull_after_the_ttl(gateway):
    """#34: inside the TTL a call skips the re-list, so the rug pull is caught late."""
    async with _client(gateway["url"], USER_TOKEN) as c:
        await c.list_tools()  # the agent's listing always re-lists: the TTL starts now
        for _ in range(4):  # the 4th upstream call makes crm.lookup's definition change
            assert not (await c.call_tool("crm.lookup", {"customer_id": "C1001"})).is_error
        late = await c.call_tool("crm.lookup", {"customer_id": "C1001"})
        assert not late.is_error, _text(
            late
        )  # inside the TTL: not re-listed yet (the documented cost)
        await anyio.sleep(PIN_TTL + 0.3)
        r = await c.call_tool("crm.lookup", {"customer_id": "C1001"})
        assert r.is_error and "definition changed" in _text(r)
    assert _lookups(gateway) == 5
    assert "tool_definition_changed" in [e["type"] for e in _log(gateway["dir"])]
    start = _log(gateway["dir"])[0]
    assert start["type"] == "proxy_start" and start["payload"]["pin_ttl_s"] == PIN_TTL


@pytest.mark.parametrize("gateway", [["--pin-ttl", "60"]], indirect=True)
async def test_pin_ttl_never_delays_the_agents_own_listing(gateway):
    """#34: tools/list from the agent re-checks at once, whatever the TTL."""
    async with _client(gateway["url"], USER_TOKEN) as c:
        for _ in range(4):
            assert not (await c.call_tool("crm.lookup", {"customer_id": "C1001"})).is_error
        names = {t.name for t in (await c.list_tools()).tools}
        assert "crm.lookup" not in names  # quarantined by the forced re-list
        r = await c.call_tool("crm.lookup", {"customer_id": "C1001"})
        assert r.is_error and "definition changed" in _text(r)
    assert _lookups(gateway) == 4


@pytest.mark.parametrize(
    "gateway",
    [["--checkpoint-key", "{tmp}/ckpt.key", "--witness", "{tmp}/checkpoints.jsonl"]],
    indirect=True,
)
async def test_every_entry_is_witnessed(gateway):
    """#35: serve signs a checkpoint after every entry; the last one covers the whole log."""
    d = gateway["dir"]
    async with _client(gateway["url"], USER_TOKEN) as c:
        assert not (await c.call_tool("crm.lookup", {"customer_id": "C1001"})).is_error
    await anyio.sleep(0.6)  # a heartbeat
    v = Verifier.parse((d / "ckpt.vkey").read_text())
    cps = [open_checkpoint(n, v) for n in read_notes(d / "checkpoints.jsonl")]
    lines = (d / "audit.jsonl").read_bytes().count(b"\n")
    assert [c.size for c in cps] == list(range(1, len(cps) + 1))
    assert cps[-1].size in (lines, lines - 1)  # a heartbeat may land between the reads
    report = verify_log(d / "audit.jsonl", bytes.fromhex(KEY_HEX), checkpoints=cps)
    assert report.ok, report.issues
