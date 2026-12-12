"""mcp-lab-gateway: serve | verify | keygen | issue-token."""

import json
import os
import secrets
from pathlib import Path

import typer
import yaml

from mcp_lab.gateway.audit import AuditChain, FileAnchor, verify_log
from mcp_lab.gateway.audit.chain import GENESIS_MAC
from mcp_lab.gateway.audit.keys import KeyState, KeyStore
from mcp_lab.gateway.identity import SessionRegistry, hash_token
from mcp_lab.gateway.identity.session import new_token
from mcp_lab.gateway.policy import Policy
from mcp_lab.gateway.validation import load_rules_file

app = typer.Typer(no_args_is_help=True, add_completion=False)

DEFAULT_POLICY = Path(__file__).parent / "policy" / "policy.yaml"
LOOPBACK = ("127.0.0.1", "localhost", "::1")


def read_key(path: Path) -> bytes:
    return bytes.fromhex(path.read_text().strip())


def gateway_key(path: Path) -> bytes | KeyStore:
    """A hex key (log format v1) or a forward-secure key-state file (v2)."""
    return KeyStore(path) if KeyStore.is_state_file(path) else read_key(path)


def _write_new(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


@app.command()
def keygen(
    out: Path = typer.Option(..., help="The gateway's key file (mode 0600)."),
    forward_secure: bool = typer.Option(
        False,
        help="Evolve the key after every entry (log format v2): a stolen key cannot change "
        "entries written before the theft. Needs --verify-key.",
    ),
    verify_key: Path | None = typer.Option(
        None,
        help="With --forward-secure: where to write k[0] for the verifier. Keep it off "
        "the gateway host; the gateway never needs it again.",
    ),
):
    """Generate a 256-bit key for the audit chain."""
    k0 = secrets.token_bytes(32)
    if not forward_secure:
        _write_new(out, k0.hex() + "\n")
        typer.echo(f"wrote {out}")
        return
    if verify_key is None:
        raise typer.BadParameter("--forward-secure needs --verify-key")
    _write_new(verify_key, k0.hex() + "\n")
    _write_new(out, "")
    KeyStore(out).save(KeyState(0, k0, GENESIS_MAC))
    typer.echo(f"wrote {out} (gateway key state) and {verify_key} (verification key k[0])")


@app.command("issue-token")
def issue_token(
    sessions: Path = typer.Option(..., help="Gateway sessions file (YAML) to append to."),
    principal: str = typer.Option(...),
    role: str = typer.Option(...),
):
    """Create a session token; only its SHA-256 is stored. Prints the token once."""
    data = yaml.safe_load(sessions.read_text()) if sessions.exists() else None
    data = data or {"sessions": []}
    token = new_token()
    data["sessions"].append(
        {"principal": principal, "role": role, "token_sha256": hash_token(token)}
    )
    sessions.write_text(yaml.safe_dump(data, sort_keys=False))
    typer.echo(token)


@app.command()
def serve(
    upstream: str = typer.Option(..., help="Command that starts the stdio MCP tool server."),
    sessions: Path = typer.Option(...),
    key_file: Path = typer.Option(
        ..., help="Hex key, or a forward-secure key-state file from keygen --forward-secure."
    ),
    log: Path = typer.Option(Path("audit.jsonl")),
    anchor: Path | None = typer.Option(None, help="Log-head anchor file (outside agent reach)."),
    policy: Path = typer.Option(DEFAULT_POLICY),
    host: str = "127.0.0.1",
    port: int = 8000,
    heartbeat: float = 5.0,
    upstream_env: list[str] = typer.Option([], help="KEY=VALUE passed to the tool server."),
    upstream_token_file: Path | None = typer.Option(
        None, help="Bearer token the gateway presents to an HTTP tool server."
    ),
    allowed_host: list[str] = typer.Option([], help="Accepted Host headers, e.g. gateway:*"),
    arg_rules: Path | None = typer.Option(
        None,
        help="JSON Schema per tool (YAML/JSON, {tools: {name: schema}}); overrides the "
        "tool's own schema.",
    ),
    upstream_schemas: bool = typer.Option(
        True, help="Validate tools without an --arg-rules entry against their own pinned schema."
    ),
):
    """Run the reference gateway (Streamable HTTP at /mcp)."""
    import uvicorn

    from mcp_lab.gateway.proxy import GatewayConfig, build_app

    cfg = GatewayConfig(
        upstream_command=upstream,
        policy=Policy.from_yaml(policy),
        sessions=SessionRegistry.from_yaml(sessions),
        chain=AuditChain(log, gateway_key(key_file), FileAnchor(anchor) if anchor else None),
        heartbeat_s=heartbeat,
        upstream_env=dict(kv.split("=", 1) for kv in upstream_env) or None,
        upstream_token=upstream_token_file.read_text().strip() if upstream_token_file else None,
        allowed_hosts=allowed_host or None,
        arg_rules=load_rules_file(arg_rules) if arg_rules else None,
        upstream_schemas=upstream_schemas,
        host=host,
    )
    if host not in LOOPBACK and not allowed_host:
        typer.echo(
            f"warning: serving on {host} without --allowed-host: Host and Origin headers "
            "are not checked (DNS-rebinding protection is off)",
            err=True,
        )
    uvicorn.run(build_app(cfg), host=host, port=port, log_level="warning")


@app.command()
def verify(
    log: Path,
    key_file: Path = typer.Option(
        ..., help="The hex key; for a forward-secure log, the verification key k[0]."
    ),
    anchor: Path | None = typer.Option(None),
    max_gap_ms: int | None = typer.Option(None, help="Flag silences longer than this."),
    as_json: bool = typer.Option(False, "--json"),
):
    """Verify a log; exit code 1 on any issue."""
    head = FileAnchor(anchor).read() if anchor else None
    report = verify_log(log, read_key(key_file), head, max_gap_ms)
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "ok": report.ok,
                    "entries": report.entries,
                    "issues": [i.__dict__ for i in report.issues],
                }
            )
        )
    else:
        typer.echo(f"{'OK' if report.ok else 'FAIL'}: {report.entries} entries")
        for i in report.issues:
            typer.echo(f"  line {i.line} seq {i.seq}: {i.kind}: {i.detail}")
    raise typer.Exit(0 if report.ok else 1)


if __name__ == "__main__":
    app()
