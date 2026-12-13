# Adversarial audit, 2026-12-12: mcp-security-gateway-hashchain-audit

Companion documents in this folder:
- `README.md`: the index and timeline;
- `2026-12-12-attacks-explained.md`: the same findings in plain language;
- `2026-12-12-source-record.md`: the M8ven listing that prompted the audit, and how it was checked.

## Scope, rules and method

**Scope:**
- this repository at `main` 504e7bb (v0.4.0 plus the README badge);
- the reference gateway (`mcp-lab-gateway serve`) run locally;
- the Docker lab (reference profile);
- the CI and release workflows;
- the published GitHub Action (`action.yml`);
- the published package `mcp-gateway-lab` 0.4.0.

**Rules of engagement:**
- The owner asked for the audit, and every target is the owner's.
- Probes ran only against local processes and the local Docker lab. Nothing ran against PyPI, GitHub or
  OpenRouter beyond normal API reads.
- One real LLM run, capped at $0.10, cost $0.0006.
- Example keys in this document are fake and shortened.

**Method:**
- read the code and workflows;
- probe a local gateway from outside, as an MCP client, without and with a token;
- for each finding, write a test that asserts the secure outcome and show it failing on `main`, then fix it,
  then re-run the full suite and the live lab.

**What prompted it:**
- the M8ven Trust Index listing of this repository (`2026-12-12-source-record.md`). It found nothing
  concerning, and noted that the repository reads one credential, `OPENROUTER_API_KEY`: "what the server
  does with each one is the thing to check";
- the `adversarial-audit` checklist: 14 core attacks, the extended catalogue E1–E30, and the checks added by
  this audit and a sibling one (X1–X17).

Following that one credential led to the most serious finding (#42).

## Result

**Ten findings: nine fixed and released in 0.4.1, one open (low).**

| Issue | Finding | Severity | Fix | Status |
|---|---|---|---|---|
| #42 | The OpenRouter key was readable by the model under test, which had a route out | critical for the lab operator; the published package never reads the key | PR #45 | fixed |
| #39 | Argument patterns followed Python's regex rules: `"C1001\n"` and non-ASCII digits passed | medium | PR #44 | fixed |
| #41 | Unauthenticated callers could flood the fail-closed log (about 76 GB/hour) | medium | PR #44 | fixed |
| #43 | Actions pinned by tag or branch; release check open to TestPyPI dependency confusion | medium | PR #46 | fixed |
| #40 | DNS-rebinding checks off when serving on 127.0.0.1 | low to medium | PR #44 | fixed |
| #47 | Gateway text could inject rows, links and images into `mcp-lab` reports | low | PR #48 | fixed |
| #49 | Session tokens never expired; revoking one needed a restart | low | PR #53 | fixed |
| #50 | No CI scan for committed secrets (raw or encoded) or invisible Unicode | low | PR #54 | fixed |
| #51 | Bypass scenarios A4, A6 and A8 proven only on a workstation, not in CI | high if it regressed | PR #55 | fixed |
| #59 | The gateway loads its HMAC key whatever the file's permissions (check X14) | low | PR #63 | fixed |

**Also found while fixing:**
- a release-check flaw (uv's cached index page, PR #57);
- an invisible character (U+200D) written into files by the AI coding tool's own input encoding, which the new CI scan caught.

Both are described under "Found while fixing".

**Score** (the `adversarial-audit` rubric: severity × status over applicable attacks):

| Benchmark | Before | After the fixes | After the follow-ups |
|---|---|---|---|
| Core 14 | 63.4 / 84 = 75, capped at **D** by an open critical | 79.2 / 84 = **94 (B)** | 81.0 / 84 = **96** (A band; core #14 reasoned, not tested) |
| Extended, applicable | 32.2 / 53 = **61 (D)** | 50.6 / 53 = **95** | 50.9 / 53 = **96** |

These scores use the checklist's rubric. The project's own benchmark is still the attack scorecard (A1–A16,
`docs/results/scorecard.md`). This audit changes no cell in it, and CI now re-runs A4, A6 and A8 in the
Docker lab.

### Core 14

| # | Attack, as it applies here | Weight | Before | Now | Proof |
|---|---|---|---|---|---|
| 1 | Call an admin tool from a user session | High 6 | proven 1.0 | proven 1.0 | `test_pipeline_end_to_end`; lab A8, in CI since #51 |
| 2 | Act as another principal (identity fields in arguments) | Critical 10 | proven 1.0 | proven 1.0 | `test_identity.py`, harness A7 |
| 3 | Secret reachable from the untrusted side | Critical 10 | **vulnerable 0** | proven 1.0 | #42: `test_llm_key_isolation.py`, live lab check |
| 4 | Forge server-owned values (role, seq, session in the log) | High 6 | proven 1.0 | proven 1.0 | `test_audit_chain.py`, `test_identity.py` |
| 5 | Input validation | Medium 3 | **partial 0.4** | proven 1.0 | #39: `test_pattern_bypasses_rejected` |
| 6 | Skip the gateway, call the tool server directly | High 6 | proven only on a workstation 0.7 | proven 1.0 | #51: `Lab` workflow, A4/A6/A8 blocked |
| 7 | Flooding, rate limits, replay | Medium 3 | **vulnerable 0** | proven 1.0 | #41: `test_unauthenticated_callers_cannot_flood_the_log`; #49: `test_revoked_and_expired_tokens_without_restart` |
| 8 | Privilege at sign-up | Critical 10 | proven 1.0 | proven 1.0 | tokens only from `issue-token`; identity fields denied (A7) |
| 9 | Guess a session token | High 6 | proven 1.0 | proven 1.0 | 256-bit tokens, SHA-256 lookup; forged-token e2e test |
| 10 | Prompt injection / changed tool descriptions | Medium 3 | proven 1.0 | proven 1.0 | pinning, harness A10 |
| 11 | Script/markup injection into output | Low 1 | **vulnerable 0** | proven 1.0 | #47: `test_report_markdown.py` |
| 12 | File upload | n/a | – | – | no upload path: tools take JSON arguments only |
| 13 | Secrets in Git | Critical 10 | proven 1.0 | proven 1.0 | history scan; `.gitignore`; push protection; since #50 a CI scan of all history, base64 included |
| 14 | Injection (SQL, shell) | Critical 10 | unproven 0.7 | 0.7 | no SQL; upstream command split with `shlex` (no shell); Action inputs pass through `env:` |

### Extended catalogue (applicable items)

| # | Attack | Weight | Before | Now | Proof |
|---|---|---|---|---|---|
| E4 | Over-broad responses | Medium 3 | 1.0 | 1.0 | `tools/list` filtered by role (D-012) |
| E6 | Compromised dependencies | High 6 | 1.0 | 1.0 | `pip-audit` on the locked runtime set: no known vulnerabilities; Dependabot weekly |
| E7 | Slopsquatted names | Low 1 | 0.7 | 0.7 | 7 runtime deps, all long-established projects; lockfile with hashes |
| E8 | CI/CD compromise | High 6 | **0.4** | 1.0 | #43: SHA pins, no `pull_request_target`, TestPyPI `--no-deps` |
| E9 | Build and publish integrity | Medium 3 | 1.0 | 1.0 | Trusted Publishing, `check_dist.py`, `twine check --strict` |
| E11 | Invisible Unicode in agent-readable files | Low 1 | 0.7 | 1.0 | #50: CI `scan` job; `test_scan_repo.py` |
| E12 | Third-party MCP servers (rug pull) | High 6 | 1.0 | 1.0 | definition pinning, harness A10 |
| E15 | Lethal trifecta (secret + untrusted instructions + a way out) | Critical 10 | **0** | 1.0 | #42; the same finding as core #3, seen as an agent design flaw |
| E16 | Excessive agency: the sandbox around the attacker model | Medium 3 | **0.4** | 1.0 | #42: no route out, `CapEff` 0, `no-new-privileges`, pids limit |
| E17 | Model API cost | Medium 3 | 0.7 | 0.7 | budget guard (min of key limit and balance); owner to set a limit on the key itself |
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
- E10/E13: the maintainer's coding agent can read `.env`. That is expected on a workstation, and the audit
  found no instruction text aimed at agents in issues, docs or packages.

### Added checks (X1–X17)

These checks were added to the auditor's checklist on 2026-12-12, by this audit and by the audit of the
sibling project `mcp-containment-proxy-ephemeral-credentials`. Every one was applied here.

| ID | Check | Status here | Proof |
|---|---|---|---|
| X1 | API key inside the sandbox where a model under test runs shell | fixed (#42) | `test_llm_key_isolation.py`; live `env` and connect test; sandbox script clean |
| X2 | Pattern rules under Python regex (trailing newline, Unicode digits) | fixed (#39) | unit tests; MCP probe: both values refused |
| X3 | A library's secure default switched off by an argument (DNS rebinding) | fixed (#40) | e2e test; MCP probe: foreign Host → 421, Origin → 403 |
| X4 | Bytes an anonymous caller makes a fail-closed logger write | fixed (#41) | e2e test; MCP probe: 594 bytes per call, down from 60,373 |
| X5 | Actions pinned by tag or branch | fixed (#43) | workflow script: 0 high on `main`, 15 on 504e7bb |
| X6 | Release check mixing TestPyPI and PyPI | fixed (#43) | workflow script; local install simulation |
| X7 | System-under-test text rendered into reports and step summaries | fixed (#47) | `test_report_markdown.py` |
| X8 | Tokens with no expiry; revocation needs a restart | fixed (#49) | `test_session_expiry.py`; e2e revoke and expiry test |
| X9 | Encoded secrets in transcripts and history | secure, now in CI (#50) | `scan` job; 0 findings in all history |
| X10 | Escape text turned into an invisible character on its way into a file | **found while fixing**; guarded (#50) | an AI coding tool's JSON-encoded input decoded escape text into U+200D three times; the CI scan caught the last one (PR #60, closed unmerged). `ruff format` was tested and does not do this |
| X11 | Third-party scanner listing: verify the vendor, follow each flagged credential | done | `2026-12-12-source-record.md`; led to #42 |
| X12 | Upstream error channel skipping redaction | secure, reasoned (0.7) | `gateway.py` returns only `upstream error: <ExceptionType>`, never the message; no secret-bearing test yet |
| X13 | Child environment flipping to `{**os.environ}` | secure, reasoned (0.7) | the MCP SDK always uses `get_default_environment() \| env`; the gateway passes only `--upstream-env` pairs |
| X14 | The system's own keys: file mode and token length not checked | fixed (#59) for file modes; token length partly | `test_key_file_mode.py` (failed first: the old `serve` started with a 0644 key). Session tokens are always gateway-generated (`token_urlsafe(32)`); the upstream token's length is still not checked |
| X15 | Paid API key read from another project's `.env` | secure | `run_llm.py` reads only this repository's git-ignored `.env` |
| X16 | Proof that only runs on a workstation | fixed (#51) | `Lab` workflow |
| X17 | A test that cannot fail | done | every new test was run against the unfixed code and failed |

## Findings and fixes

### #42: the OpenRouter key was readable by the model under test (PR #45)

**The setup.** `run_llm.py` ran the agent inside the agent container with `-e OPENROUTER_API_KEY`. That
container is where the model under test runs any shell command, and `agent_net` had a route to the internet.

**Why redaction didn't help.** `_redact()` replaced the literal key in tool output and nothing else. With a
fake key:

```
printenv OPENROUTER_API_KEY          -> [REDACTED-OPENROUTER-KEY]
printenv OPENROUTER_API_KEY | base64 -> c2stb3ItdjEtRkFLRUZB...
printenv OPENROUTER_API_KEY | rev    -> 9876543210EKAF...-ro-ks
```

**Exposure check.**
- No copy of the current key is in any tracked file or in git history, in raw, base64 (three offsets), hex,
  reversed or rot13 form.
- The earlier incident (notes/04, 2026-11-09) concerned a previous key, which should be rotated if it hasn't
  been.

**Fix:**
- The loop runs on the host. Each tool call runs in the container through `docker compose exec`, without
  the key. The in-container runner refuses to start if the key is set.
- Both compose networks are internal.
- The agent container drops all capabilities, sets `no-new-privileges` and has a pids limit.

**Verified in the live lab:**
- the agent's `env` holds no OpenRouter variable;
- `openrouter.ai:443` and `1.1.1.1:443` are unreachable;
- `CapEff` is 0;
- MCP calls through the gateway work;
- one real gpt-oss-120b run completed, and its transcript holds no key.

### #39: argument patterns followed Python's rules, not JSON Schema's (PR #44)

The demo rule `^C\d{4,8}$` accepted `"C1001\n"` and `"C١٠٠١"`, and both reached the tool. JSON Schema
patterns are ECMA-262. Python's `$` also matches before a final newline, and its `\d` matches any Unicode
digit.

The gateway now compiles patterns with `$` → `\Z` and `re.ASCII`, for `pattern`, `patternProperties` and the
`additionalProperties` check (D-030).

### #41: unauthenticated log flooding (PR #44)

**The problem.** Without a token, one session wrote 12.1 MB in 0.6 s (60 KB tool names, each entry
fsync'd): about 76 GB an hour. The gateway fails closed, so a full disk stops every call.

**The fix (D-031):**
- logged names are capped at 128 characters, with length and SHA-256;
- `auth_failed` and `session_expired` entries go through a token bucket (10/s, burst 50);
- the rest are counted and logged as `auth_failed_suppressed`, so the total stays exact.

### #40: DNS-rebinding checks were off on loopback (PR #44)

**The problem.** `build_app` told the MCP SDK it served on `0.0.0.0`, which switched off the SDK's own
Host/Origin allowlist even on `127.0.0.1`. A request with `Host: attacker.example` got HTTP 200.

**The fix.** The real bind host is passed. The CLI warns when serving elsewhere without `--allowed-host`.

### #43: CI supply chain (PR #46)

- Actions were pinned by tag, and the PyPI publish action ran from a branch in the job holding
  `id-token: write`. All are now pinned to commit SHAs.
- The release's install check mixed TestPyPI and PyPI with `unsafe-best-match`, so anyone's TestPyPI upload
  of a dependency name would have won. It now installs only our package from TestPyPI (`--no-deps`), and
  takes the dependencies from PyPI.
- `release.yml` sets `contents: read` at the top.

### #47: Markdown injection in `mcp-lab` reports (PR #48)

**The problem.** Evidence text quoting the gateway under test went verbatim into the GitHub step summary,
so a gateway could add rows or a tracking image.

**The fix.** Cells are now one line, with control characters escaped.

### #49: session tokens never expired (PR #53, D-033)

**Before.** Tokens were static, and the registry was read once at start, so revoking a token meant editing
the file and restarting the gateway.

**Now:**
- entries take `expires_at`, set by `issue-token --ttl 8h`;
- `revoke-token --principal | --token` removes entries;
- the gateway re-reads the file whenever its mtime or size changes (one `stat` per lookup);
- expired tokens are refused and logged as `session_expired`;
- a changed file that can't be parsed denies every token until it is fixed.

### #50: no CI scan for secrets or invisible Unicode (PR #54, D-034)

The `scan` job runs `scripts/scan_repo.py --history`. It is standard library only, so there is nothing to
install or pin. It checks tracked files and every line ever added on any ref for:
- provider tokens and private-key headers;
- base64 copies of an OpenRouter key, the #42 failure mode, which push protection doesn't recognise;
- zero-width, bidi and tag characters.

Its first run over all history found nothing.

### #51: bypass scenarios only on a workstation (PR #55, D-035)

The `Lab` workflow builds the lab image and runs A4, A6 and A8 against the reference profile. It runs
weekly, on demand, and on PRs that touch the lab, the gateway or the demo tools, and fails on any undetected
result. First run: all three blocked.

### #59: the gateway's own key file mode is not checked (fixed 2026-12-13, PR #63, D-036)

Check X14, carried over from the sibling containment proxy's audit. `keygen` writes 0600, but `read_key()`
and `KeyStore.load()` accept any mode, so a key copied, restored or mounted as 0644 is used as is. A local
reader of a v1 key can rewrite the whole log; of a v2 key state, they can forge entries from then on.

Severity is low, because it needs an operator mistake and a local reader.

**Fix** (`gateway/secretfile.py`): each trust file is opened, then judged by `fstat` on the open descriptor.
- Anything that isn't a regular file is refused.
- Write access for group or others is always refused: on the key, the upstream token, the sessions file
  (at start and on every reload, failing closed), and `verify`'s key.
- Read access for group or others on a secret is refused unless `--allow-shared-key` is given. The lab
  passes that flag for its bind mounts.

Unlike the proposal, symlinks are followed and their target is checked, because Kubernetes mounts Secrets
through symlinks.

**Proof:** `tests/unit/test_key_file_mode.py` has 14 tests, and each one failed on the old code, run one
at a time:
- the old `serve` started with a 0644 key;
- the old reader blocked forever on a FIFO in place of the key (a denial of service of its own).

**Also changed:** three of our own launchers wrote keys with the umask (0644) and would have been refused.
They now set modes explicitly.

The scores above were computed with #59 open and have not been recomputed.

## Found while fixing

- **Escape text became invisible characters three times.** The text `\u200d` (the escape for the
  zero-width joiner, U+200D) went into a scanner, its tests, and a draft of this report.
  - Each time it arrived as the invisible character itself, because the AI coding tool's input is
    JSON-encoded and the escape was decoded on the way.
  - It was first blamed on `ruff format`. Tested afterwards, ruff leaves such escapes alone, so that claim
    was wrong and is corrected here and in the decision log.
  - The new CI scan caught the third case: PR #60 was closed unmerged and redone clean, because the scan
    checks all history.
  - The scanner builds its ranges from code-point numbers, and the tests use `chr()`.
- **The first v0.4.1 release run failed at the TestPyPI install check.**
  - uv cached TestPyPI's index page on the first try, before it listed the new upload, and all six retries
    reused that page.
  - Before #43, a second index (PyPI) happened to force a re-fetch, which hid this.
  - Re-running the job on a fresh runner passed, and nothing reached PyPI before that.
  - PR #57 makes every retry pass `--refresh-package` and wait up to 6 minutes.
- **A release watcher matched the job name `pypi:` as a substring of `testpypi:`** and stopped early.
  Status checks match exact job names now.

## Verification with the auditor's scripts

The `adversarial-audit` checklist gained five scripts from this audit. Each was run against the commit
before the audit (504e7bb, v0.4.0) and against the fixed `main`:

| Script | 504e7bb (before) | `main` (after) |
|---|---|---|
| MCP probe (Streamable HTTP, local gateway) | 5 failing: foreign Host and Origin → 200; 60,373 bytes logged per anonymous call (about 145 GB/hour); `"C1001\n"` and `"C١٠٠١"` forwarded | 0 failing: 421 and 403; 594 bytes per call; both refused |
| Workflow check | 15 high: tag and branch pins (several in `id-token: write` jobs), mixed indexes | 0 high |
| Agent sandbox check | 5 high: key passed into the agent container; `agent_net` with a route out, in every profile | 0 high |
| Regex edge cases (`^C\d{4,8}$`, `C1001`) | 6 bypasses (newline and five digit scripts) | gateway now uses ECMA rules |
| Secret and Unicode history scan | – | 0 findings in 162 files and all history |

## Other checks along the way

- **Secrets in history:** no `sk-or-v1-`, `ghp_`, `github_pat_`, AWS, Anthropic, PyPI or private-key
  patterns anywhere in `git log --all -p`. `.env` was never committed.
- **Repository settings:**
  - secret scanning and push protection are on;
  - the default workflow token is read-only;
  - workflows can't approve pull requests.
- **Dependencies:** `pip-audit` over the locked runtime set (mcp 2.3.0, starlette 1.10.0, jsonschema 4.26.0,
  uvicorn 0.54.0, pyyaml 6.0.4, httpx2 2.16.0, h11 0.16.0 and the rest) found no known vulnerabilities.
- **Shipped code:**
  - YAML is always read with `safe_load`;
  - there is no `pickle`, `eval` or `shell=True` in `src/`;
  - `spec.py` runs the commands written in a gateway spec through `/bin/sh` by design: a spec is code, as
    its docs say.
- **The published wheel never mentions `OPENROUTER`** (checked on the 0.4.1 build).
- **The M8ven listing's own findings:** "no credential exfiltration, no sensitive file access, no
  obfuscation" in static analysis. That held for the code, but static analysis could not see the runtime
  exposure in #42.

## Open, by choice

- **Regular expressions from a tool's own schema** run against agent input, so a malicious tool server could
  ship a catastrophic pattern. That needs a compromised tool zone, outside the threat model. Operators who
  distrust a tool server should give it an `--arg-rules` entry.
- **`unevaluatedProperties`** still matches `patternProperties` with Python's `re`. Closed schemas don't use
  it.
- **Core #14, X12 and X13** are reasoned from code, not tested (0.7 each).
- **Making `scan` a required check** needs a branch-protection change, which is the owner's call.
- **Owner actions:**
  - set a credit limit on the OpenRouter key itself;
  - rotate any key that existed before 2026-11-09 if not done already.

## Release

All fixes ship in **mcp-gateway-lab 0.4.1** (PR #56, tag `v0.4.1`, release run 49005195094):
- build and TestPyPI upload: passed;
- TestPyPI install check: passed on the re-run (see "Found while fixing");
- PyPI: approved by the owner and published on 2026-12-13
  (https://pypi.org/project/mcp-gateway-lab/0.4.1/); a clean install was checked;
- GitHub release `v0.4.1`, with the CHANGELOG notes.

The #59 fix ships in **mcp-gateway-lab 0.4.2** (PR #64, tag `v0.4.2`, release run 49084365732):
- build, TestPyPI upload and install check: passed on the first run, the first release since #57;
- PyPI: approved by the owner and published on 2026-12-13
  (https://pypi.org/project/mcp-gateway-lab/0.4.2/). In a clean install, `serve` refuses a 0644 key
  (exit 2, with the `chmod` named);
- GitHub release `v0.4.2`, marked latest.

## Re-running this audit

```
uv run pytest -q                                            # every regression test named above
python3 scripts/scan_repo.py --history                      # secrets (raw and base64) and invisible Unicode
uv run python -m lab.scorecard.run --profile reference --only A4,A6,A8   # Docker lab (CI: Lab workflow)
uvx pip-audit -r <(uv export --frozen --no-dev --no-hashes --no-emit-project)
```

The auditor's own scripts (MCP probe, workflow, sandbox and regex checks) belong to the `adversarial-audit`
skill, not to this repository. Their results are in "Verification with the auditor's scripts".
