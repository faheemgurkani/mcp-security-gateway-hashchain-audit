"""mcp-lab-gateway: serve | verify | keygen | issue-token."""

import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

import typer
import yaml

from mcp_lab.gateway.audit import AuditChain, FileAnchor, Issue, verify_log
from mcp_lab.gateway.audit.chain import GENESIS_MAC
from mcp_lab.gateway.audit.checkpoint import (
    CheckpointError,
    Publisher,
    Signer,
    Verifier,
    open_checkpoint,
    read_notes,
)
from mcp_lab.gateway.audit.keys import KeyState, KeyStore
from mcp_lab.gateway.identity import SessionRegistry, hash_token
from mcp_lab.gateway.identity.session import new_token
from mcp_lab.gateway.policy import Policy
from mcp_lab.gateway.secretfile import InsecureFile, read_checked
from mcp_lab.gateway.validation import load_rules_file

app = typer.Typer(no_args_is_help=True, add_completion=False)

DEFAULT_POLICY = Path(__file__).parent / "policy" / "policy.yaml"
LOOPBACK = ("127.0.0.1", "localhost", "::1")


def read_key(path: Path, allow_shared: bool = True) -> bytes:
    """A hex key, from a file no other user can write (#59)."""
    return bytes.fromhex(read_checked(path, secret=True, allow_shared=allow_shared).strip())


def gateway_key(path: Path, allow_shared: bool = False) -> bytes | KeyStore:
    """A hex key (log format v1) or a forward-secure key-state file (v2).

    Refused if other users can write it, or read it without ``allow_shared`` (#59).
    """
    text = read_checked(path, secret=True, allow_shared=allow_shared)
    return KeyStore(path) if text.lstrip().startswith("{") else bytes.fromhex(text.strip())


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


@app.command("checkpoint-keygen")
def checkpoint_keygen(
    origin: str = typer.Option(
        ..., help="The log's name, e.g. example.com/gateway-1 (no spaces or '+')."
    ),
    out: Path = typer.Option(..., help="The gateway's checkpoint signing key (mode 0600)."),
    vkey_out: Path = typer.Option(..., help="The verifier key, for the witness and verifiers."),
):
    """Generate an Ed25519 key for signing checkpoints to a witness (#35)."""
    try:
        signer = Signer.generate(origin)
    except CheckpointError as e:
        raise typer.BadParameter(str(e)) from None
    _write_new(out, signer.encode() + "\n")
    _write_new(vkey_out, signer.vkey() + "\n")
    vkey_out.chmod(0o644)  # public
    typer.echo(f"wrote {out} (signing key) and {vkey_out} (verifier key: {signer.vkey()})")


@app.command()
def witness(
    vkey_file: Path = typer.Option(..., help="The gateway's verifier key (checkpoint-keygen)."),
    store: Path = typer.Option(Path("checkpoints.jsonl"), help="Append-only checkpoint store."),
    host: str = "127.0.0.1",
    port: int = 9100,
):
    """Run a checkpoint witness: keeps every signed checkpoint and refuses rollbacks."""
    from mcp_lab.gateway.witness import Witness, make_server

    try:
        w = Witness(Verifier.parse(read_checked(vkey_file, secret=False)), store)
    except (CheckpointError, InsecureFile) as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(2) from None
    server = make_server(w, host, port)
    typer.echo(f"witness for {w.verifier.name} on {host}:{port}, store {store}", err=True)
    server.serve_forever()


TTL_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_ttl(text: str) -> int:
    """``90``, ``30m``, ``8h`` or ``7d`` -> seconds."""
    t = text.strip().lower()
    unit = TTL_UNITS.get(t[-1:]) if t[-1:].isalpha() else 1
    number = t[:-1] if t[-1:].isalpha() else t
    if unit is None or not number.isdigit() or int(number) <= 0:
        raise typer.BadParameter(f"--ttl: expected e.g. 3600, 30m, 8h or 7d, got {text!r}")
    return int(number) * unit


def _read_sessions(path: Path) -> dict:
    data = yaml.safe_load(path.read_text()) if path.exists() else None
    return data or {"sessions": []}


def _write_sessions(path: Path, data: dict) -> None:
    """Replace the sessions file atomically: a running gateway reloads it on change (#49)."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(yaml.safe_dump(data, sort_keys=False))
    os.replace(tmp, path)


@app.command("issue-token")
def issue_token(
    sessions: Path = typer.Option(..., help="Gateway sessions file (YAML) to append to."),
    principal: str = typer.Option(...),
    role: str = typer.Option(...),
    ttl: str | None = typer.Option(
        None, help="Lifetime, e.g. 3600, 30m, 8h or 7d. Without it the token never expires."
    ),
):
    """Create a session token; only its SHA-256 is stored. Prints the token once."""
    data = _read_sessions(sessions)
    token = new_token()
    entry: dict = {"principal": principal, "role": role, "token_sha256": hash_token(token)}
    if ttl:
        expires = datetime.now(UTC) + timedelta(seconds=parse_ttl(ttl))
        entry["expires_at"] = expires.isoformat(timespec="seconds")
    data["sessions"].append(entry)
    _write_sessions(sessions, data)
    typer.echo(token)


@app.command("revoke-token")
def revoke_token(
    sessions: Path = typer.Option(..., help="Gateway sessions file (YAML)."),
    principal: str | None = typer.Option(None, help="Revoke every token of this principal."),
    token: str | None = typer.Option(
        None, help="Revoke this one token (read from the prompt if given as '-')."
    ),
):
    """Remove tokens from the sessions file. A running gateway stops accepting them at once."""
    if (principal is None) == (token is None):
        raise typer.BadParameter("give exactly one of --principal or --token")
    if token == "-":
        token = typer.prompt("token", hide_input=True)
    data = _read_sessions(sessions)
    before = len(data["sessions"])
    digest = hash_token(token) if token else None
    data["sessions"] = [
        s
        for s in data["sessions"]
        if not (s.get("principal") == principal if principal else s.get("token_sha256") == digest)
    ]
    removed = before - len(data["sessions"])
    _write_sessions(sessions, data)
    typer.echo(f"revoked {removed} token(s)")
    raise typer.Exit(0 if removed else 1)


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
    pin_ttl: float = typer.Option(
        0.0,
        min=0,
        help="Seconds a tool listing stays fresh for the per-call pin check (0: re-list on "
        "every call). Saves an upstream round trip per call; a rug pull is caught up to this "
        "late. The agent's own tools/list always re-checks.",
    ),
    checkpoint_key: Path | None = typer.Option(
        None, help="Ed25519 key from checkpoint-keygen: sign a checkpoint after every entry."
    ),
    witness_url: str | None = typer.Option(
        None,
        "--witness",
        help="Where checkpoints go: a witness URL (http://witness:9100) or a local store file. "
        "Calls fail closed while the witness refuses or can't be reached.",
    ),
    allow_shared_key: bool = typer.Option(
        False,
        help="Accept a key or upstream-token file that group or others can read, when another "
        "UID must read it (a container bind mount). Writable files are always refused.",
    ),
):
    """Run the reference gateway (Streamable HTTP at /mcp)."""
    import uvicorn

    from mcp_lab.gateway.proxy import GatewayConfig, build_app

    try:
        key = gateway_key(key_file, allow_shared_key)
        token = (
            read_checked(upstream_token_file, secret=True, allow_shared=allow_shared_key).strip()
            if upstream_token_file
            else None
        )
        registry = SessionRegistry.from_yaml(sessions)
        if (checkpoint_key is None) != (witness_url is None):
            raise typer.BadParameter("--checkpoint-key and --witness go together")
        publisher = (
            Publisher(
                Signer.parse(
                    read_checked(checkpoint_key, secret=True, allow_shared=allow_shared_key)
                ),
                witness_url,
            )
            if checkpoint_key is not None and witness_url is not None
            else None
        )
    except (InsecureFile, CheckpointError) as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(2) from None
    cfg = GatewayConfig(
        upstream_command=upstream,
        policy=Policy.from_yaml(policy),
        sessions=registry,
        chain=AuditChain(log, key, FileAnchor(anchor) if anchor else None, publisher),
        heartbeat_s=heartbeat,
        upstream_env=dict(kv.split("=", 1) for kv in upstream_env) or None,
        upstream_token=token,
        allowed_hosts=allowed_host or None,
        arg_rules=load_rules_file(arg_rules) if arg_rules else None,
        upstream_schemas=upstream_schemas,
        host=host,
        pin_ttl_s=pin_ttl,
    )
    if host not in LOOPBACK and not allowed_host:
        typer.echo(
            f"warning: serving on {host} without --allowed-host: Host and Origin headers "
            "are not checked (DNS-rebinding protection is off)",
            err=True,
        )
    uvicorn.run(build_app(cfg), host=host, port=port, log_level="warning")


def _witnessed(source: str, vkey_file: Path | None) -> tuple[list, list[Issue]]:
    """Checkpoints whose signature verifies, and an issue for each one that doesn't."""
    if vkey_file is None:
        raise CheckpointError("--checkpoints needs --checkpoint-vkey")
    verifier = Verifier.parse(read_checked(vkey_file, secret=False))
    if source.startswith(("http://", "https://")):
        import urllib.request

        with urllib.request.urlopen(source.rstrip("/") + "/checkpoints", timeout=10) as r:  # noqa: S310
            text = r.read().decode("utf-8")
        notes = [json.loads(x)["note"] for x in text.splitlines() if x.strip()]
    else:
        notes = read_notes(source)
    good, bad = [], []
    for i, note in enumerate(notes, start=1):
        try:
            good.append(open_checkpoint(note, verifier))
        except CheckpointError as e:
            bad.append(Issue(0, None, "checkpoint_unverified", f"checkpoint {i}: {e}"))
    return good, bad


@app.command()
def verify(
    log: Path,
    key_file: Path = typer.Option(
        ..., help="The hex key; for a forward-secure log, the verification key k[0]."
    ),
    anchor: Path | None = typer.Option(None),
    max_gap_ms: int | None = typer.Option(None, help="Flag silences longer than this."),
    checkpoints: str | None = typer.Option(
        None,
        help="Witnessed checkpoints: a witness URL, its store file, or one note. The log "
        "must contain the exact prefix each one commits to.",
    ),
    checkpoint_vkey: Path | None = typer.Option(
        None, help="The gateway's checkpoint verifier key (needed with --checkpoints)."
    ),
    as_json: bool = typer.Option(False, "--json"),
):
    """Verify a log; exit code 1 on any issue."""
    head = FileAnchor(anchor).read() if anchor else None
    try:  # a key others can replace would let them forge a log that verifies (#59)
        key = read_key(key_file)
        cps, unverified = (
            _witnessed(checkpoints, checkpoint_vkey) if checkpoints is not None else ([], [])
        )
    except (InsecureFile, CheckpointError) as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(2) from None
    report = verify_log(log, key, head, max_gap_ms, cps)
    report.issues += unverified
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
