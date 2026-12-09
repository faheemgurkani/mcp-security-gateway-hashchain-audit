"""Periodic heartbeat entries.

A gap between consecutive entries longer than a few heartbeat intervals means
the gateway was not running (killed or paused): attack A5. ``verify_log``
reports it as ``time_gap`` when given ``max_gap_ms``.

A failed write must not end the heartbeat (#16): in 0.3.0 one failure killed the
task while the gateway kept serving, so a stopped gateway and an idle one looked
the same from then on. The heartbeat keeps trying, and the first write that works
again records the outage as a ``log_write_outage`` entry.
"""

import time

import anyio

from mcp_lab.gateway.audit.chain import AuditChain, AuditWriteError


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


async def run_heartbeat(chain: AuditChain, interval_s: float) -> None:
    n = 0
    first_failure_ms: int | None = None
    failures = 0
    while True:
        await anyio.sleep(interval_s)
        n += 1
        try:
            if first_failure_ms is not None:
                chain.append(
                    "log_write_outage",
                    {"first_failure_ms": first_failure_ms, "recovered_ms": _now_ms(),
                     "failed_heartbeats": failures},
                )  # fmt: skip
                first_failure_ms, failures = None, 0
            chain.append("heartbeat", {"n": n})
        except AuditWriteError:
            first_failure_ms = first_failure_ms or _now_ms()
            failures += 1
