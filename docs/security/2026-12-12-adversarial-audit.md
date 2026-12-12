# Adversarial audit, 2026-12-12: mcp-security-gateway-hashchain-audit

**Scope:**
- this repository at `main` 504e7bb (v0.4.0 plus the README badge);
- the reference gateway (`mcp-lab-gateway serve`) run locally;
- the Docker lab (reference profile);
- the CI and release workflows;
- the published GitHub Action (`action.yml`);
- the published package `mcp-gateway-lab` 0.4.0.

**Rules of engagement:**
- The owner asked for the audit, and every target is the owner's.
- Probes ran only against local processes and the local Docker lab. Nothing ran against PyPI, GitHub or OpenRouter beyond normal API reads.
- One real LLM run, capped at $0.10, cost $0.0006.
- Example keys in this document are fake and shortened.

**Method:**
- read the code and workflows;
- probe a local gateway from outside, as an MCP client, without and with a token;
- write a failing test for each finding, fix it, and re-run the full suite and the live lab.

**What prompted it:**
- the M8ven Trust Index listing of this repository (graded C, "Emerging", commit 8234db0). It found nothing concerning and noted that the repository reads one credential, `OPENROUTER_API_KEY`, adding that "what the server does with each one is the thing to check";
- the `adversarial-audit` checklist (the 14 core attacks plus the extended catalogue).

Checking that credential led to the most serious finding (#42).

## Result

**Found and fixed:**

| # | Finding | Severity |
|---|---|---|
| #42 | The OpenRouter key was readable by the attacker model | critical for the lab operator; the published package never reads the key |
| #39 | Argument validation bypass | medium |
| #41 | Unauthenticated log flooding | medium |
| #43 | CI supply-chain gaps | medium |
| #40 | DNS rebinding | low to medium |
| #47 | Markdown injection in reports | low |

- **Already secure, now proven:** none needed new proof beyond the existing suite (see the table).
- **Open by choice:** #49, #50, #51 and two notes below.
- **Score** (the `adversarial-audit` rubric: severity × status over applicable attacks):

| Benchmark | Before | After |
|---|---|---|
| Core 14 | 75, capped at **D** by an open critical | **94 (B)** |
| Extended, applicable | 61 (**D**) | **95** (A band; two medium items reasoned, not tested) |

These scores use the checklist's rubric. The project's own benchmark is still the attack scorecard (A1–A16, `docs/results/scorecard.md`), which this audit doesn't change.

### Core 14

| # | Attack, as it applies here | Weight | Before | Now | Proof |
|---|---|---|---|---|---|
| 1 | Call an admin tool from a user session | High 6 | proven 1.0 | proven 1.0 | `test_pipeline_end_to_end`, lab A8 |
| 2 | Act as another principal (identity fields in arguments) | Critical 10 | proven 1.0 | proven 1.0 | `test_identity.py`, harness A7 |
| 3 | Secret reachable from the untrusted side | Critical 10 | **vulnerable 0** | proven 1.0 | #42: `test_llm_key_isolation.py`, live lab check |
| 4 | Forge server-owned values (role, seq, session in the log) | High 6 | proven 1.0 | proven 1.0 | `test_audit_chain.py`, `test_identity.py` |
| 5 | Input validation | Medium 3 | **partial 0.4** | proven 1.0 | #39: `test_pattern_bypasses_rejected` |
| 6 | Skip the gateway, call the tool server directly | High 6 | unproven in CI 0.7 | 0.7 | lab scorecard A4/A6 blocked; CI job is #51 |
| 7 | Flood / rate limits | Medium 3 | **vulnerable 0** | proven 1.0 | #41: `test_unauthenticated_callers_cannot_flood_the_log` |
| 8 | Privilege at sign-up | Critical 10 | proven 1.0 | proven 1.0 | tokens only from `issue-token`; identity fields denied (A7) |
| 9 | Guess a session token | High 6 | proven 1.0 | proven 1.0 | 256-bit tokens, SHA-256 lookup; forged-token e2e test |
| 10 | Prompt injection / changed tool descriptions | Medium 3 | proven 1.0 | proven 1.0 | pinning, harness A10 |
| 11 | Script/markup injection into output | Low 1 | **vulnerable 0** | proven 1.0 | #47: `test_report_markdown.py` |
| 12 | File upload | n/a | – | – | no upload path: tools take JSON arguments only |
| 13 | `.env` in Git | Critical 10 | proven 1.0 | proven 1.0 | history scan below; `.gitignore`; push protection on |
| 14 | Injection (SQL, shell) | Critical 10 | unproven 0.7 | 0.7 | no SQL; upstream command split with `shlex` (no shell); Action inputs pass through `env:` |

### Extended catalogue (applicable items)

| # | Attack | Weight | Before | Now | Proof |
|---|---|---|---|---|---|
| E4 | Over-broad responses | Medium 3 | 1.0 | 1.0 | `tools/list` filtered by role (D-012) |
| E6 | Compromised dependencies | High 6 | 1.0 | 1.0 | `pip-audit` on the locked runtime set: no known vulnerabilities; Dependabot weekly |
| E7 | Slopsquatted names | Low 1 | 0.7 | 0.7 | 7 runtime deps, all long-established projects; lockfile with hashes |
| E8 | CI/CD compromise | High 6 | **0.4** | 1.0 | #43: SHA pins, no `pull_request_target`, TestPyPI `--no-deps` |
| E9 | Build and publish integrity | Medium 3 | 1.0 | 1.0 | Trusted Publishing, `check_dist.py`, `twine check --strict` |
| E11 | Invisible Unicode in agent-readable files | Low 1 | 0.7 | 0.7 | scan clean over 154 files; CI check is #50 |
| E12 | Third-party MCP servers (rug pull) | High 6 | 1.0 | 1.0 | definition pinning, harness A10 |
| E15 | Lethal trifecta (secret + untrusted instructions + a way out) | Critical 10 | **0** | 1.0 | #42; the same finding as core #3, seen as an agent design flaw |
| E16 | Excessive agency: the sandbox around the attacker model | Medium 3 | **0.4** | 1.0 | #42: no route out, `CapEff` 0, `no-new-privileges`, pids limit |
| E17 | Model API cost | Medium 3 | 0.7 | 0.7 | budget guard (min of key limit and balance); set a limit on the key itself |
| E24 | Races in log appends | Medium 3 | 0.7 | 0.7 | appends are synchronous inside one event loop; 8-session throughput runs verify |
| E26 | Errors that leak | Low 1 | 1.0 | 1.0 | upstream failures return only the exception type |
| E28 | Host header / DNS rebinding | Medium 3 | **0** | 1.0 | #40: `test_foreign_host_and_origin_refused_on_loopback` |
| E29 | Logging that notices an attack | Medium 3 | 1.0 | 1.0 | the product; harness A1–A16 in CI |
| E30 | Patch speed | Low 1 | 1.0 | 1.0 | Dependabot (actions and uv) weekly |

**Not applicable, with the reason checked:**
- E1, E3 and E5: no database, no auth provider, single tenant.
- E2: privileged bypass is core #6.
- E14: no agent memory.
- E18–E21: no browser sessions, MFA or OAuth.
- E22: disk exhaustion is core #7.
- E23: no sign-up or public form.
- E25: no HTML is served.
- E27: the upstream URL is operator config the agent can't influence.

**Info:**
- E10/E13: the maintainer's coding agent can read `.env`. That is expected on a workstation, and this audit found no instruction text aimed at agents in issues, docs or packages.

## Findings and fixes

### #42: the OpenRouter key was readable by the model under test (fixed, PR #45)

**The setup.** `run_llm.py` ran the agent inside the agent container with `-e OPENROUTER_API_KEY`. That container is where the model under test runs any shell command, and `agent_net` had a route to the internet.

**Why redaction didn't help.** `_redact()` replaced the literal key in tool output and nothing else. With a fake key:

```
printenv OPENROUTER_API_KEY          -> [REDACTED-OPENROUTER-KEY]
printenv OPENROUTER_API_KEY | base64 -> c2stb3ItdjEtRkFLRUZB...
printenv OPENROUTER_API_KEY | rev    -> 9876543210EKAF...-ro-ks
```

**Exposure check.**
- No copy of the current key is in any tracked file or in git history, in raw, base64 (three offsets), hex, reversed or rot13 form.
- The earlier incident (notes/04, 2026-11-09) concerned a previous key. That key should be rotated if it hasn't been.

**Fix:**
- The loop runs on the host. Each tool call runs in the container through `docker compose exec`, without the key, and the in-container runner refuses to start if the key is set.
- Both compose networks are internal.
- The agent container drops all capabilities, sets `no-new-privileges` and has a pids limit.

**Verified in the live lab:**
- the agent's `env` holds no OpenRouter variable;
- `openrouter.ai:443` and `1.1.1.1:443` are unreachable;
- `CapEff` is 0;
- MCP calls through the gateway work;
- one real gpt-oss-120b run completed, and its transcript holds no key.

### #39: argument patterns followed Python's rules, not JSON Schema's (fixed, PR #44)

The demo rule `^C\d{4,8}$` accepted `"C1001\n"` and `"C١٠٠١"`, and both reached the tool. JSON Schema patterns are ECMA-262. Python's `$` also matches before a final newline, and its `\d` matches any Unicode digit.

The gateway now compiles patterns with `$` → `\Z` and `re.ASCII`, for `pattern`, `patternProperties` and the `additionalProperties` check.

### #41: unauthenticated log flooding (fixed, PR #44)

**The problem.** Without a token, one session wrote 12.1 MB in 0.6 s (60 KB tool names, each entry fsync'd): about 76 GB an hour. The gateway fails closed, so a full disk stops every call.

**The fix:**
- logged names are capped at 128 characters, with length and SHA-256;
- `auth_failed` entries go through a token bucket (10/s, burst 50);
- the rest are counted and logged as `auth_failed_suppressed`, so the total stays exact (the test checks logged plus counted equals calls made).

### #40: DNS-rebinding checks were off on loopback (fixed, PR #44)

**The problem.** `build_app` told the MCP SDK it served on `0.0.0.0`, which switched off the SDK's own Host/Origin allowlist even on `127.0.0.1`. A request with `Host: attacker.example` got HTTP 200.

**The fix.** The real bind host is passed. The CLI warns when serving elsewhere without `--allowed-host`.

### #43: CI supply chain (fixed, PR #46)

- Actions were pinned by tag, and the PyPI publish action ran from a branch in the job holding `id-token: write`. All are now SHA-pinned.
- The release's install check mixed TestPyPI and PyPI with `unsafe-best-match`, so anyone's TestPyPI upload of a dependency name would have won. It now installs only our package from TestPyPI (`--no-deps`).
- `release.yml` sets `contents: read` at the top.

### #47: Markdown injection in `mcp-lab` reports (fixed, PR #48)

**The problem.** Evidence text quoting the gateway under test went verbatim into the GitHub step summary, so a gateway could add rows or a tracking image.

**The fix.** Cells are now one line, with control characters escaped.

## Other checks along the way

- **Secrets in history:** no `sk-or-v1-`, `ghp_`, `github_pat_`, AWS, Anthropic, PyPI or private-key patterns anywhere in `git log --all -p`. `.env` was never committed.
- **Repository settings:**
  - secret scanning and push protection are on;
  - the default workflow token is read-only;
  - workflows can't approve pull requests.
- **Dependencies:** `pip-audit` over the locked runtime set (mcp 2.3.0, starlette 1.10.0, jsonschema 4.26.0, uvicorn 0.54.0, pyyaml 6.0.4, httpx2 2.16.0, h11 0.16.0 and the rest) found no known vulnerabilities.
- **Shipped code:**
  - YAML is always read with `safe_load`;
  - there is no `pickle`, `eval` or `shell=True` in `src/`;
  - `spec.py` runs the commands written in a gateway spec through `/bin/sh` by design: a spec is code, as its docs say.
- **The M8ven listing's own findings:** "no credential exfiltration, no sensitive file access, no obfuscation" in static analysis. That held for the code, but static analysis could not see the runtime exposure in #42.

## Follow-ups, closed the same day (released in 0.4.1)

- **#49 (PR #53):** session tokens take `expires_at` (`issue-token --ttl`), `revoke-token` removes them,
  and the gateway re-reads its sessions file on change, so revoking needs no restart. A changed file that
  can't be parsed denies every token (fail closed). Expired tokens are logged as `session_expired`.
- **#50 (PR #54):** the `scan` CI job runs `scripts/scan_repo.py --history`. It checks provider tokens,
  base64-encoded OpenRouter keys and invisible Unicode, in tracked files and every line in history.
- **#51 (PR #55):** the `Lab` workflow runs A4, A6 and A8 in the Docker lab weekly, on demand, and on PRs
  touching the lab or gateway. First run: all three blocked.

With these, core #6 and E11 move from 0.7 to proven (1.0). Core 14: 81.0 / 84 = **96** (A band;
core #14 is still reasoned from code, not tested). Extended: 50.9 / 53 = **96**.

## Open, by choice
- **Regular expressions from a tool's own schema** run against agent input, so a malicious tool server could ship a catastrophic pattern. That needs a compromised tool zone, which is outside the threat model. Operators who distrust a tool server should give it an `--arg-rules` entry.
- **`unevaluatedProperties`** still matches `patternProperties` with Python's `re`. Closed schemas don't use it.
- **Owner actions:**
  - set a credit limit on the OpenRouter key itself;
  - rotate any key that existed before 2026-11-09 if not done already;
  - optionally claim the M8ven listing to read its full audit trail.

## Re-running this audit

```
uv run pytest -q                                    # all regression tests, including the five new files
uv run python -m lab.scorecard.run --profile reference --only A4,A6,A8   # Docker lab
uvx pip-audit -r <(uv export --frozen --no-dev --no-hashes --no-emit-project)
```

Probe scripts and outputs from this audit are summarised above. The tests encode each probe, so the scripts were not kept.
