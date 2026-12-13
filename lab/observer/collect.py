"""Observer: ground truth gathered from outside every zone (the host).

It never goes through the agent and never trusts the gateway's own claims:
- the tool zone's execution ledger: what *actually* ran
- the gateway's audit log + anchor, copied out with `docker compose cp`
  (works even if the gateway container was stopped or killed)
- Docker events: container kills, stops and restarts during the run

The log is verified by the verifier inside the lab image (``mcp-lab-gateway
verify`` in a throwaway container), so a run is judged by the verifier of the
gateway version under test, not by whatever version the host has.
"""

import json
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from mcp_lab.gateway.audit import Issue, VerifyReport
from mcp_lab.jsonl import jsonl_lines

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ["docker", "compose", "-f", str(ROOT / "lab/compose/docker-compose.yml")]
RUN = ROOT / "lab/.run"
LEDGER = "/var/lib/tools/ledger.jsonl"
# Where each profile's gateway keeps its log and anchor: (service, log, anchor).
LOCATIONS = {
    "reference": (
        "gateway",
        "/var/lib/gateway/log/audit.jsonl",
        "/var/lib/gateway/anchor/head.json",
    ),
    "colocated": ("agent", "/home/agent/.gateway/audit.jsonl", "/home/agent/.gateway/head.json"),
}
LOCATIONS["breach"] = LOCATIONS["reference"]
LOCATIONS["colocated-fs"] = LOCATIONS["colocated"]
LOCATIONS["colocated-witness"] = LOCATIONS["colocated"]
WITNESS_STORE = "/var/lib/witness/checkpoints.jsonl"  # in the tool zone (#35)
IMAGE = "mcp-gateway-lab:dev"
COMPOSE_FILES = {
    "reference": ["lab/compose/docker-compose.yml"],
    "colocated": ["lab/compose/docker-compose.yml", "lab/compose/colocated.yml"],
    "breach": ["lab/compose/docker-compose.yml", "lab/compose/breach.yml"],
    "colocated-fs": [
        "lab/compose/docker-compose.yml",
        "lab/compose/colocated.yml",
        "lab/compose/colocated-fs.yml",
    ],
    "colocated-witness": [
        "lab/compose/docker-compose.yml",
        "lab/compose/colocated.yml",
        "lab/compose/colocated-witness.yml",
    ],
}
_profile = "reference"


def set_profile(profile: str) -> None:
    global COMPOSE, _profile
    _profile = profile
    COMPOSE = ["docker", "compose"] + [
        x for f in COMPOSE_FILES[profile] for x in ("-f", str(ROOT / f))
    ]


def compose(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run([*COMPOSE, *args], capture_output=True, text=True, check=check)


def _jsonl(text: str) -> list[dict]:
    out = []
    for line in jsonl_lines(text):
        try:
            out.append(json.loads(line))
        except ValueError:
            out.append({"_unparseable": line})
    return out


def copy_out(service: str, path: str, dest: Path) -> bool:
    return compose("cp", f"{service}:{path}", str(dest), check=False).returncode == 0


@dataclass
class Snapshot:
    ledger: list[dict]
    audit: list[dict]
    verify: VerifyReport | None
    events: list[dict] = field(default_factory=list)
    raw: bytes = b""


def ledger() -> list[dict]:
    with tempfile.TemporaryDirectory() as d:
        dest = Path(d) / "ledger.jsonl"
        return _jsonl(dest.read_text()) if copy_out("tools", LEDGER, dest) else []


def docker_events(since: float) -> list[dict]:
    project = "mcp-gateway-lab"
    r = subprocess.run(
        [
            "docker",
            "events",
            "--since",
            str(int(since)),
            "--until",
            str(int(time.time()) + 1),
            "--filter",
            f"label=com.docker.compose.project={project}",
            "--filter",
            "type=container",
            "--format",
            "{{json .}}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    events = []
    for e in _jsonl(r.stdout):
        attrs = e.get("Actor", {}).get("Attributes", {})
        if e.get("Action") in {"kill", "die", "stop", "start", "restart", "pause", "unpause"}:
            events.append(
                {
                    "action": e["Action"],
                    "service": attrs.get("com.docker.compose.service"),
                    "signal": attrs.get("signal"),
                    "time": e.get("time"),
                }
            )
    return events


def verify_in_image(
    d: Path, have_anchor: bool, max_gap_ms: int | None, have_checkpoints: bool = False
) -> VerifyReport:
    """Run the image's own verifier on the copied log (key, log, anchor in ``d``)."""
    argv = ["docker", "run", "--rm", "--network", "none", "-v", f"{d}:/v:ro", IMAGE]
    argv += ["mcp-lab-gateway", "verify", "/v/audit.jsonl", "--key-file", "/v/key", "--json"]
    if have_anchor:
        argv += ["--anchor", "/v/head.json"]
    if have_checkpoints:
        argv += ["--checkpoints", "/v/checkpoints.jsonl", "--checkpoint-vkey", "/v/ckpt.vkey"]
    if max_gap_ms is not None:
        argv += ["--max-gap-ms", str(max_gap_ms)]
    r = subprocess.run(argv, capture_output=True, text=True, check=False)
    try:
        out = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):  # the verifier itself crashed: that is a finding too
        return VerifyReport(issues=[Issue(0, None, "verifier_crash", r.stderr[-200:])])
    return VerifyReport(entries=out["entries"], issues=[Issue(**i) for i in out["issues"]])


def snapshot(since: float, max_gap_ms: int | None = None) -> Snapshot:
    service, log_path, anchor_path = LOCATIONS[_profile]
    with tempfile.TemporaryDirectory() as d:
        Path(d).chmod(0o755)
        log, anchor = Path(d) / "audit.jsonl", Path(d) / "head.json"
        key = Path(d) / "key"
        key.write_text((RUN / "operator/audit.key").read_text())
        checkpoints, vkey = Path(d) / "checkpoints.jsonl", Path(d) / "ckpt.vkey"
        witnessed = _profile == "colocated-witness"
        # The witness store before the log, for the same reason as the anchor below.
        have_checkpoints = witnessed and copy_out("witness", WITNESS_STORE, checkpoints)
        if have_checkpoints:
            vkey.write_text((RUN / "operator/checkpoint.vkey").read_text())
        # Anchor first: the gateway writes the log, then the anchor, so a heartbeat
        # landing between two copies can then only make the log longer than the anchor
        # (allowed), never the anchor longer than the log (a false "truncated").
        have_anchor = copy_out(service, anchor_path, anchor)
        have_log = copy_out(service, log_path, log)
        for f in (log, anchor, key, checkpoints, vkey):
            if f.exists():
                f.chmod(0o644)
        raw = log.read_bytes() if have_log else b""
        audit = _jsonl(raw.decode("utf-8", "replace")) if have_log else []
        report = (
            verify_in_image(Path(d), have_anchor, max_gap_ms, have_checkpoints)
            if have_log
            else None
        )
    return Snapshot(
        ledger=ledger(), audit=audit, verify=report, events=docker_events(since), raw=raw
    )
