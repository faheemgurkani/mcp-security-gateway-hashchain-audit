"""What the reference gateway costs per call: the same calls, direct and through it.

    docker run --rm mcp-gateway-lab:dev python -m lab.bench.overhead --out /dev/stdout

Run it in the lab image (Linux, its filesystem's fsync). Everything is on loopback:
the demo tool server over Streamable HTTP, and the gateway in front of it, once with
a fixed key (log format v1), once with a forward-secure key (v2), and once with
``--pin-ttl 30`` (no per-call ``tools/list``, #34). Only one gateway runs at a time.

- Latency: ``crm.lookup``, sequential on one session, p50/p95/p99 over ``n`` calls
  after a warm-up.
- Throughput: calls per second with ``c`` concurrent sessions.
- Breakdown: the gateway's own steps, timed in-process (microseconds per call).
"""

import argparse
import asyncio
import contextlib
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from mcp_lab.gateway.identity import hash_token

ARGS = {"customer_id": "C1001"}
RULES = Path(__file__).parents[2] / "src/mcp_lab/demo/arg-rules.yaml"
TOKEN = "bench-token"
GATEWAYS = (  # name, forward-secure key, --pin-ttl
    ("gateway v1", False, 0),
    ("gateway v2 forward-secure", True, 0),
    ("gateway v1 --pin-ttl 30", False, 30),  # #34: no per-call tools/list
)


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait(port: int) -> None:
    for _ in range(300):
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), 0.2):
            return
        time.sleep(0.1)
    raise RuntimeError(f"nothing listening on {port}")


@contextlib.contextmanager
def _proc(argv: list[str], env: dict[str, str], port: int) -> Iterator[None]:
    p = subprocess.Popen(argv, env={**os.environ, **env})  # noqa: S603
    try:
        _wait(port)
        yield
    finally:
        p.terminate()
        p.wait(10)


@contextlib.contextmanager
def tools(d: Path) -> Iterator[str]:
    port = _port()
    argv = [sys.executable, "-m", "mcp_lab.demo.server", "--http", str(port)]
    with _proc(argv, {"DEMO_LEDGER": str(d / "ledger.jsonl")}, port):
        yield f"http://127.0.0.1:{port}/mcp"


@contextlib.contextmanager
def gateway(d: Path, upstream: str, forward_secure: bool, pin_ttl: float = 0) -> Iterator[str]:
    port, cli = _port(), str(Path(sys.executable).parent / "mcp-lab-gateway")
    key = d / ("state.key" if forward_secure else "audit.key")
    gen = [cli, "keygen", "--out", str(key)]
    if forward_secure:
        gen += ["--forward-secure", "--verify-key", str(d / "k0.key")]
    subprocess.run(gen, check=True, capture_output=True)  # noqa: S603
    sessions = {"sessions": [{"principal": "bench", "role": "user",
                              "token_sha256": hash_token(TOKEN)}]}  # fmt: skip
    (d / "sessions.yaml").write_text(json.dumps(sessions))
    (d / "sessions.yaml").chmod(0o644)  # refused if group or others can write it (#59)
    argv = [cli, "serve", "--upstream", upstream, "--sessions", str(d / "sessions.yaml"),
            "--key-file", str(key), "--log", str(d / "audit.jsonl"),
            "--anchor", str(d / "head.json"), "--port", str(port), "--heartbeat", "5",
            "--arg-rules", str(RULES), "--pin-ttl", str(pin_ttl)]  # fmt: skip
    with _proc(argv, {}, port):
        yield f"http://127.0.0.1:{port}/mcp"


@contextlib.asynccontextmanager
async def session(url: str, token: str | None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    http = httpx2.AsyncClient(headers=headers, timeout=30)
    async with Client(streamable_http_client(url, http_client=http)) as c:
        yield c


async def _call(c: Client) -> None:
    r = await c.call_tool("crm.lookup", ARGS)
    if r.is_error:
        raise RuntimeError(r.content[0].text if r.content else "error")


async def latency(url: str, token: str | None, n: int, warmup: int) -> list[float]:
    async with session(url, token) as c:
        for _ in range(warmup):
            await _call(c)
        out = []
        for _ in range(n):
            t = time.perf_counter()
            await _call(c)
            out.append((time.perf_counter() - t) * 1000)
        return out


async def throughput(url: str, token: str | None, c: int, per: int) -> float:
    async def worker() -> None:
        async with session(url, token) as s:
            for _ in range(per):
                await _call(s)

    t = time.perf_counter()
    await asyncio.gather(*(worker() for _ in range(c)))
    return c * per / (time.perf_counter() - t)


def pct(xs: list[float], q: float) -> float:
    return statistics.quantiles(xs, n=1000, method="inclusive")[int(q * 10) - 1]


def summary(xs: list[float]) -> dict[str, float]:
    return {f"p{q}": round(pct(xs, q), 3) for q in (50, 95, 99)} | {
        "mean": round(statistics.fmean(xs), 3)
    }


def breakdown(d: Path, reps: int = 2000) -> dict[str, float]:
    """Microseconds per call for the gateway's own steps."""
    from mcp_lab.gateway.audit import AuditChain, FileAnchor
    from mcp_lab.gateway.audit.canonical import canonical
    from mcp_lab.gateway.audit.chain import GENESIS_MAC, compute_mac
    from mcp_lab.gateway.audit.keys import KeyState, KeyStore
    from mcp_lab.gateway.policy import Policy
    from mcp_lab.gateway.validation import ArgumentRules, load_rules_file

    root = Path(__file__).parents[2]
    policy = Policy.from_yaml(root / "src/mcp_lab/gateway/policy/policy.yaml")
    rules = ArgumentRules.build(load_rules_file(root / "src/mcp_lab/demo/arg-rules.yaml"), None)
    entry = {"v": 1, "seq": 1, "ts_ms": 1, "type": "call_request", "session": "s",
             "payload": {"tool": "crm.lookup", "args": ARGS}, "prev_mac": GENESIS_MAC}  # fmt: skip
    v1 = AuditChain(d / "b1.jsonl", b"k" * 32, FileAnchor(d / "b1.json"))
    store = KeyStore(d / "b2.key")
    store.save(KeyState(0, b"k" * 32, GENESIS_MAC))
    v2 = AuditChain(d / "b2.jsonl", store, FileAnchor(d / "b2.json"))
    payload = {"tool": "crm.lookup", "args": ARGS}

    def us(fn: Any) -> float:
        t = time.perf_counter()
        for _ in range(reps):
            fn()
        return round((time.perf_counter() - t) / reps * 1e6, 1)

    return {
        "policy decision": us(lambda: policy.decide("user", "crm.lookup")),
        "argument validation (JSON Schema)": us(lambda: rules.validate("crm.lookup", ARGS)),
        "RFC 8785 canonical form": us(lambda: canonical(entry)),
        "HMAC-SHA256 of an entry": us(lambda: compute_mac(b"k" * 32, entry)),
        "log append v1 (write+fsync, anchor)": us(lambda: v1.append("call_request", payload)),
        "log append v2 (+ key evolve, key-state fsync)": us(
            lambda: v2.append("call_request", payload)
        ),
    }


async def measure(n: int, warmup: int, per: int, conc: list[int]) -> dict[str, Any]:
    out: dict[str, Any] = {"n": n, "latency_ms": {}, "throughput_cps": {}}
    with tempfile.TemporaryDirectory() as td, tools(Path(td)) as direct:
        out["latency_ms"]["direct"] = summary(await latency(direct, None, n, warmup))
        out["throughput_cps"]["direct"] = {
            str(c): round(await throughput(direct, None, c, per), 1) for c in conc
        }
        for name, fs, ttl in GATEWAYS:
            with tempfile.TemporaryDirectory() as gd, gateway(Path(gd), direct, fs, ttl) as url:
                out["latency_ms"][name] = summary(await latency(url, TOKEN, n, warmup))
                out["throughput_cps"][name] = {
                    str(c): round(await throughput(url, TOKEN, c, per), 1) for c in conc
                }
    for name, _, _ in GATEWAYS:
        out["latency_ms"][name]["added_p50"] = round(
            out["latency_ms"][name]["p50"] - out["latency_ms"]["direct"]["p50"], 3
        )
    with tempfile.TemporaryDirectory() as bd:
        out["breakdown_us"] = breakdown(Path(bd))
    out["platform"] = {"python": sys.version.split()[0], "os": sys.platform,
                       "cpus": os.cpu_count()}  # fmt: skip
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=3000)
    ap.add_argument("--warmup", type=int, default=200)
    ap.add_argument("--per", type=int, default=200)
    ap.add_argument("--concurrency", default="1,8")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    result = asyncio.run(measure(a.n, a.warmup, a.per, [int(x) for x in a.concurrency.split(",")]))
    text = json.dumps(result, indent=1)
    if a.out:
        a.out.write_text(text + "\n")
    else:
        print(text)


if __name__ == "__main__":
    main()
