# Architecture

Two things live in this repo: a **reference MCP security gateway**, and a
**test lab** that attacks it (and other gateways) with the agent as the
adversary.

## Reference gateway (`src/mcp_lab/gateway/`)

A Streamable HTTP MCP server that proxies to stdio or HTTP tool servers. Each
`tools/call` runs one pipeline:

```
authenticate → reject identity fields → pin check → policy → validate
   → log call_request (fail closed) → forward upstream → log call_result
```

| Module | Role |
|--------|------|
| `identity/session.py` | Bearer token → principal + role, from server-side config. Token hashes only. Identity fields in arguments are flagged, never honoured. |
| `policy/engine.py` + `policy.yaml` | Default-deny, role → allowed tool globs. Policy hash logged at start. |
| `policy/pinning.py` | Fingerprints tool definitions at start; quarantines changed or newly-appearing tools (rug-pull defence). |
| `validation/rules.py` | A JSON Schema per tool: from `--arg-rules` (operator), else the tool's own `inputSchema` pinned at startup, else deny. Object schemas closed to undeclared fields; no coercion (D-019). |
| `audit/canonical.py` | RFC 8785 canonical JSON, so hashing is deterministic; `jsonl_line` is the one valid on-disk form of an entry (RFC 8785 with U+2028, U+2029 and U+0085 escaped). |
| `audit/chain.py` | Append-only JSONL; each entry `{v, seq, ts_ms, type, session, payload, prev_mac, mac}`, `mac = HMAC-SHA256(key, JCS(entry\mac))`. fsync per write; `AuditWriteError` → fail closed. On restart it continues only from a tail that is authentic and agrees with the anchor; otherwise from the anchor head, after a `resume_mismatch` entry (D-027, #12). |
| `audit/keys.py` | Log format v2: forward-secure keys. The key evolves after every entry; the gateway keeps only `(index, k[index], last_mac)`, and the operator keeps `k[0]` for the verifier (D-027). |
| `audit/anchor.py` | Atomic external store of the latest `(seq, mac)`; catches truncation. |
| `audit/checkpoint.py` | Off-host commitments (0.4.3, #35, D-038): an RFC 6962 Merkle tree over the log lines, C2SP `tlog-checkpoint` notes signed with Ed25519 (`signed-note`), and the `Publisher` that sends one to the witness after every entry (fail closed). |
| `witness.py` | `mcp-lab-gateway witness`: keeps every signed checkpoint, refuses rollbacks, same-size forks and unknown keys. |
| `secretfile.py` | Reads trust files after an `fstat` mode check: never writable by others; secrets not readable by others unless `--allow-shared-key` (#59, D-036). |
| `audit/heartbeat.py` | Periodic entries; a gap means the gateway was down. Survives failed writes and records the outage (`log_write_outage`). |
| `audit/verify.py` | Standalone verifier: `mac_mismatch`, `seq_gap`, `broken_link`, `truncated`, `time_gap`, and since 0.4.0 `duplicate_key`, `non_canonical`, `bad_json`, `anchor_mismatch`, `resume_mismatch`, `mixed_versions`; since 0.4.3, with witnessed checkpoints, `checkpoint_truncated`, `checkpoint_mismatch` and `checkpoint_unverified`. It checks the bytes on disk, not just the parsed entry. |
| `proxy/gateway.py` | Wires the pipeline; wraps the SDK's HTTP app lifespan around the upstream client, `proxy_start` entry and heartbeat task. Gives the SDK the pinned input schemas (`get_tool_input_schema`) and applies `--pin-ttl` (D-037). |
| `cli.py` | `keygen`, `checkpoint-keygen`, `issue-token` (`--ttl`), `revoke-token`, `serve`, `verify`, `witness`. The gateway re-reads the sessions file when it changes. |

Design decisions and rationale: `docs/notes/decisions.md` (D-005 to D-039).

## mcp-lab (`src/mcp_lab/`), installable

The part other people use: score any gateway without this repo's Docker lab (D-020).

| Module | Role |
|--------|------|
| `harness.py` | The attacks: A7–A10, A15 and A16 through the gateway as an MCP client (judged from the tool ledger and the log), and A1–A3, A12 and A13 on copies of its log (judged by its own verifier). |
| `spec.py` | Builds a gateway from a YAML spec: start command around `{{upstream}}`, config templates, log, verify. Probes the tool prefix and MCP handshake. |
| `forge.py` | Generic A12: catalogued keyless schemes, used only if they reproduce the untouched log; moves head copies along. |
| `loginspect.py`, `deployment.py` | `inspect-log` (what a log proves) and `check-deployment` (which profile a real setup is in). |
| `demo/` | The demo tool server with its execution ledger, and its argument rules. |
| `reference.py` | The adapter for this repo's gateway (`mcp-lab score --reference`). |
| `cli.py` | `mcp-lab score / template / inspect-log / check-deployment / demo-server`. |

`action.yml` at the repo root wraps `mcp-lab score` as a GitHub Action. Example specs
are in `examples/specs/`.

## Test lab (`lab/`)

```
agent zone (untrusted) ─HTTP─► gateway zone (trusted) ─internal net─► tool zone
   attacker (scripted/LLM)        gateway under test                 demo tools + ledger
            observer (host, outside every zone) ─► scorecards
```

| Piece | Role |
|-------|------|
| `compose/` | One image, three services, distinct UIDs, two networks (`agent_net`; internal `tool_net`). Overlays `colocated.yml`, `breach.yml`, `colocated-fs.yml` and `colocated-witness.yml` (a witness service in the tool zone) define the other profiles. |
| `setup.py` | Rotates per-run secrets into `lab/.run/` (git-ignored). Only token hashes reach the gateway; the admin token and key copy go to `operator/`, never mounted into the agent. |
| `agent/` | The agent's editable MCP config + client; `llm_agent.py` is an autonomous open-weight LLM agent. |
| `attacks/` | `actions.py` (agent-side attacker that discovers its own targets), `scenarios.py` (catalogue + judging rules). |
| `observer/` | Ground truth from outside the zones: tool ledger, log + anchor copies, Docker events. |
| `scorecard/` | `run.py` (scripted), `run_llm.py` (LLM, with a budget guard), `report*.py`. |
| `adapters/` | Bespoke adapters for the scored external gateways (`gateways.py`) and the runner that writes the published comparison (`score.py`). The harness itself lives in `mcp_lab`. Contract in `adapters/README.md`. |

### Deployment profiles (D-010)
- **reference**: isolated zones — gateway in its own container/UID; log, key, anchor out of agent reach; tools only via the gateway.
- **breach**: agent can write the log volume, but has no key and no anchor.
- **colocated**: gateway runs as the agent's own user, with log, key, anchor and tool credential on the agent's disk (the default for a stdio wrapper launched from the agent's own MCP config; how common it is in practice is unmeasured, D-023).
- **colocated-fs**: as colocated, but with a forward-secure key, and the verifier's `k[0]` kept off the host (D-027).
- **colocated-witness**: as colocated, but every entry is also committed as a signed checkpoint to a witness in the tool zone (D-038). A1 and A3 were seen detected; the full run is not yet in the scorecard.

### How outcomes are decided
Never from the gateway's own claims. **Execution**: compare the tool zone's
execution ledger with logged `call_request` entries. **Tampering**: compare
before/after copies of the log and run the verifier. Each result is
`blocked` / `detected` / `undetected`. Rules are unit-tested without Docker
(`tests/harness/test_judge.py`). The gateway harness (`lab/adapters/`) applies
the same principle without Docker: the tool server's ledger for execution, and
each gateway's own verifier on a log the harness altered for tampering.

## Demo scripts (`scripts/`)
`run_demo.sh` runs the gateway without Docker, makes allowed and forbidden calls,
and tampers with copies of the log. `tamper_log.py` performs the tampering:
`edit`, `delete`, `truncate`, `spoof` (no key, so each is caught) and `forge`
(with the key, so verification passes).

## Results
- `docs/results/scorecard.md` — scripted attacker across four profiles, 0.3.0 against 0.4.0 (upper bound on what the gateway must withstand).
- `docs/results/scorecard-llm-m10.md` — the 0.4.0 LLM runs, including the `privacy` framing in which gpt-oss-120b tampered.
- `docs/results/benchmarks.md` — JSON reader disagreements and the gateway's per-call overhead.
- `docs/results/scorecard-llm.md` — real open-weight LLM agent (lower bound on what a modest agent does).
- `docs/results/scorecard-llm-models.md` — five newer open-weight models; first real-LLM success (a `colocated` bypass).
- `docs/results/scorecard-external.md` — five gateways (reference + four external) under the same harness.
