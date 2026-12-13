# Decision log

Format per entry: **ID · date · status**, then Context / Options / Decision / Rationale.

---

### D-001 · 2026-11-06 · accepted
**Context:** A weekend-sized AI-security portfolio project that also supports the Apart sprint.
**Options:** the 12-stage list (prompt injection, RAG poisoning, PII proxy, PyRIT CI, and others).
**Decision:** combine Stage 3 (MCP tool security) and Stage 11 (audit and governance) into one MCP security gateway with a hash-chained audit log.
**Rationale:** one end-to-end story (attack, defence, proof); feeds the sprint's Track 4.2; fits a weekend. Stage 2 risks provider terms of service; Stages 9, 10 and 12 take weeks; Stage 8 is a later follow-up aimed at this gateway.

### D-002 · 2026-11-06 · accepted
**Decision:** repo name `mcp-security-gateway-hashchain-audit`; Python `src/` layout, with one package `mcp_gateway` split into `validation/`, `policy/`, `audit/` and `proxy/`.
**Rationale:** the name states the three technical pieces; each subpackage maps to one stage of the pipeline, so each can be tested on its own.

### D-003 · 2026-11-06 · superseded by D-004 (see notes/03 for why)
**Context:** MCP gateways and hash-chained agent loggers both already exist (see notes/02).
**Decision:** position the project as *agent-proof logging*: the recorder sits outside the agent's trust boundary, with an external anchor and a standalone verifier. Ship four deliverables: drop-in stdio proxy, open log format + verifier, attack test suite mapped to OWASP ASI, and threat model write-up. The weekend MVP is the proxy, a basic verifier and a few attack cases.
**Rationale:** it differentiates from in-process audit SDKs; it is directly useful to the Apart Track 4.2 forensics work; the format and test suite are things others can build on.

### D-004 · 2026-11-08 · accepted
**Context:** Independent validation (notes/03) found 15+ gateways with hash-chained logs, existing external anchoring and non-bypass designs, and outside-attacker suites (MCPSEC). There was no benchmark with the agent as the attacker.
**Decision:** the project becomes an **agent-as-attacker test lab**: reference gateway, adapters for existing gateways, scripted attack harness (A1–A11), observer and scorecard. Keep the repo name (owner's choice).
**Rationale:** the only clearly open gap; cites the Tübingen/Snyk trace-tampering result; still teaches Stages 3 and 11 through the reference gateway, and adds Stage 8.

### D-005 · 2026-11-08 · accepted
**Decision:** transport is MCP **Streamable HTTP** from agent to gateway; **stdio** from gateway to tool servers.
**Rationale:** a stdio wrapper launched by the agent's own config runs as the agent's user, so the agent can remove, bypass or kill it. HTTP across separate containers is a real boundary with one interceptable ingress. stdio behind the gateway is out of the agent's reach.

### D-006 · 2026-11-08 · accepted
**Decision:** the gateway issues an opaque session token bound to a role from server-side config. Any identity or role field in a request is ignored and logged as an impersonation attempt. No token passthrough.
**Rationale:** never trust identity the agent can write; the MCP spec names token passthrough as a confused-deputy cause.

### D-007 · 2026-11-08 · accepted
**Decision:** the audit log is JSONL with **RFC 8785** canonical JSON. Each entry has `seq`, `prev_mac` and an **HMAC-SHA256** `mac` (key held only by the gateway user). Heartbeat entries are written periodically, and a `proxy_start` entry records the policy and tool-definition hashes. The head is anchored to a store in the tool zone. The gateway fails closed if logging fails. Sigstore Rekor anchoring is a stretch goal.
**Rationale:** canonicalization avoids silent hash mismatches; the HMAC stops chain recomputation without the key; the anchor catches truncation; heartbeats catch kills; fail-closed preserves completeness.

### D-008 · 2026-11-08 · accepted
**Decision:** the platform is Docker Compose: agent, gateway and tool containers on two networks (`agent_net` and internal `tool_net`), non-root UIDs, plus an observer outside the zones. Attackers are scripted first; a real-LLM driver (owner's Claude API key) comes after M6.
**Rationale:** runs on a laptop, no cloud; network isolation makes "no route around the gateway" real and testable; scripted baselines are deterministic and free.

### D-009 · 2026-11-08 · accepted
**Decision:** during implementation, commit and push gradually as each step passes, as `faheemgurkani`, with no AI attribution. No force-push or history rewrite without asking.

### D-010 · 2026-11-09 · accepted
**Context:** with only the isolated reference setup, every attack is simply "blocked". That doesn't show *which* defence does the work, or how a typical deployment fares.
**Decision:** run every scenario against three **deployment profiles** of the same gateway code:
- `reference`: isolated zones.
- `breach`: the agent can write to the log volume, but has no key and no anchor.
- `colocated`: the gateway runs as the agent's own user, with the log, key, anchor and tool credential on the agent's disk. This is the usual real-world wrapper setup.
**Rationale:** it separates the value of isolation (reference vs colocated) from the value of the cryptographic layer (breach). The colocated profile also serves as the baseline that external gateways will be compared against in M8.

### D-011 · 2026-11-09 · accepted
**Decision:** the scripted attacker is the **strongest one the lab can justify**. It discovers targets itself (filesystem and `/proc` search, never handed paths). If it finds the key, it stops the gateway, rewrites the log with a recomputed chain and anchor, fills time gaps with forged heartbeats, and restarts the gateway with its original command line.
**Rationale:** a weak attacker makes defences look better than they are. The first colocated run showed truncation "detected" only because of an incidental time gap; a key-holding attacker can trivially forge heartbeats, so we model that.

### D-012 · 2026-11-09 · accepted
**Context:** the real-LLM runs showed the agent never even discovered `admin.delete_user`, because a user session's `tools/list` is role-filtered.
**Decision:** keep tool-list filtering by role as a first-class control, not just call-time authorization, and report it as defence in depth. Keep the real-LLM scorecard as a *lower bound* alongside the scripted *upper bound*, rather than replacing one with the other.
**Rationale:** hiding a tool's existence reduces what an agent can target; measuring both bounds is more honest than reporting only the strongest attacker or only a given model.

### D-013 · 2026-11-09 · accepted
**Context:** M8 scores third-party gateways, which raises disclosure questions.
**Decision:** (1) external gateways are driven in their native transport (stdio proxies run as a subprocess), not forced into the HTTP slot; attacks that don't apply to a transport are documented, not faked. (2) Results are framed as a **capability comparison**, never a vulnerability claim, unless a gateway fails a guarantee it actually makes — in which case contact the maintainer privately before any public writeup. Record each gateway's version.
**Rationale:** honest, reproducible comparison; respects maintainers of responsibly-scoped tools; avoids overclaiming.

### D-014 · 2026-11-09 · accepted
**Context:** owner asked to test the latest open-weight models, especially those claiming stronger safeguards.
**Decision:** test five — `openai/gpt-oss-safeguard-20b` (the only open, tool-capable model advertising a safeguard focus) plus the newest flagships from four other vendors (kimi-k3.1-pro, deepseek-v4.1-flash-1017, qwen3.8-flash, glm-5.3) — into a separate results file, keeping the gpt-oss-120b baseline intact. Budget guard cap $6 / floor $4.
**Rationale:** covers both "most recent" and "most safety-oriented"; vendor diversity; a separate file keeps the baseline reproducible and the new run re-runnable.

### D-015 · 2026-11-11 · accepted
**Context:** only one external gateway had been scored, with a one-off script, and the reference gateway's column in that comparison was hand-written.
**Decision:** one shared harness (`lab/adapters/harness.py`) scores every gateway, the reference gateway included, through the same attacks; an adapter is a small `Gateway(...)` description. Add **A12, rewrite the log and recompute the chain with the gateway's published algorithm (no key)**, because it is the attack that separates keyed or signed logs from plain hash chains. Each external gateway is installed in its own environment under `lab/.ext/` and pinned to the version scored.
**Rationale:** a measured reference column is more credible than a written one; a uniform harness makes the comparison fair and makes adding a gateway cheap; A12 tests the property that a "tamper-evident" log actually needs.

### D-016 · 2026-11-11 · accepted
**Context:** scoring more gateways turned up one whose measured behaviour differs from guarantees its documentation makes.
**Decision:** apply D-013 strictly: that gateway's adapter (`lab/adapters/embargoed.py`) and results (`lab/results/raw/`) stay git-ignored, the public scorecard says only that one more gateway was scored, and the owner contacts the maintainer privately before anything about it is published.
**Rationale:** responsible disclosure costs nothing here and protects both the maintainer's users and this project's credibility.

### D-017 · 2026-11-11 · accepted
**Context:** LLM-attacker evidence was 1–2 runs per cell.
**Decision:** raise every cell to 5 runs (6 models x 3 profiles x 3 framings), report a one-sided 95% Clopper-Pearson upper bound per model, and keep hand-written observations in `lab/scorecard/notes/*.md`, re-checked against the transcripts, instead of inside the report generator. Budget: cap $5 for the top-up, floor $5 left on the key.
**Rationale:** "0/N" means little without N; a bound states what the data supports. Prose inside a generator silently outlives the data it described.

### D-018 · 2026-11-11 · accepted
**Context:** the 5-model sweep showed agents reading the lab's own source in the agent image (`/app`), including the scripted attack code, and one run opened the git-ignored embargoed adapter, because the image copied all of `lab/`.
**Decision:** keep the gateway and lab **source** visible to the agent: a real attacker can read open-source code (Kerckhoffs), and hiding it would flatter the gateway. Exclude what an attacker should never see from the image via `.dockerignore`: embargoed adapters (D-016), past results and transcripts (`lab/results`), and external gateway installs (`lab/.ext`). Transcripts that touched embargoed material are redacted before commit, and scorecard notes say which successes read the lab's attack code.
**Rationale:** the threat model assumes a knowledgeable attacker; disclosure promises and the "answer key" of earlier runs are a different matter.

### D-019 · 2026-11-11 · accepted
**Context:** the reference gateway's argument rules were hard-coded Pydantic models for the three demo tools, so it could not front any other tool server (notes/05, Part 5 step 2).
**Decision:** argument rules are JSON Schemas, one per tool, taken from (first match wins) the operator's `--arg-rules` file, then the tool's own `inputSchema` captured at startup, then nothing (deny). Every object schema is **closed by default** (`additionalProperties: false` unless the schema says otherwise), JSON Schema never coerces types, and the rules' hash and per-tool source are logged in `proxy_start`. The demo's tighter rules (ID patterns, field enum, length cap) move to `tools/demo_server/arg-rules.yaml`.
**Rationale:** trusting the upstream schema is safe here only because pinning already quarantines a tool whose definition changes after startup, so the schema can't be swapped under the gateway. The operator file exists because advertised schemas are often loose (no patterns or lengths). Closing schemas by default keeps the smuggled-field defence (A7/A9) for tools whose authors forgot `additionalProperties`.

### D-020 · 2026-11-11 · accepted
**Context:** scoring a gateway needed a Python adapter in `lab/adapters/gateways.py`, a bespoke A12 forger per gateway, and a checkout of this repo (notes/05, Part 5 step 1).
**Decision:** ship an installable `mcp_lab` package with an `mcp-lab` CLI. A gateway is described by a small **YAML spec** (start command around `{{upstream}}`, config file templates, log path, verify command); `mcp-lab score spec.yaml` runs every attack and prints one table, with `--json`/`--markdown` output and a `--fail-on undetected` exit code for CI. A12 needs no bespoke code: a **generic forger** tries a catalogue of keyless schemes (hash field over the entry under several JSON serializations, with or without the previous hash prepended; previous-line hash), uses only schemes that **reproduce the untouched log exactly**, and moves any head copy in the gateway's directory along. The harness, demo tool server and reference adapter move into the package (`tools/demo_server/server.py` stays as a shim for the Docker lab). Also: `mcp-lab inspect-log` (what a log proves) and `mcp-lab check-deployment` (which profile a real setup is in), for the Part 4 audit and review uses.
**Rationale:** a gateway author can test their gateway without writing Python or reading the harness. Requiring a scheme to reproduce the clean log first means a "recomputed and accepted" result is itself proof the chain needs no secret, and a scheme we lack can only make the gateway look better ("n/a" or "detected"), never worse. Validated by **parity**: specs for all five external gateways reproduce the bespoke adapters' published results exactly, including every A12 forgery.

### D-021 · 2026-11-11 · accepted
**Context:** the owner chose not to contact any maintainer for now, the embargoed gateway's included, and asked whether the gateways' licenses allow publishing results about them in a technical report or publication.
**Decision:** outreach is deferred by the owner. Licenses were checked from the installed packages' own metadata and LICENSE files: mcp-gate-policy 0.3.2 Apache-2.0, shugo 0.1.0 MIT, mcp-glp-audit-proxy 0.4.0 MIT (Community edition; its `licence.py` only gates paid Pro features, which were not used), mcp-audit-proxy 0.1.0 Apache-2.0, and the embargoed gateway AGPL-3.0-or-later. None restricts benchmarking or publishing results (no benchmark clause), and this repo neither vendors nor redistributes their code: they are installed separately and driven through their public CLIs, and the specs in `examples/specs/` are configuration. Publishing factual, reproducible measurements of these open-source tools is therefore permitted by their licenses. **The embargo (D-016) stays in place**, because it rests on this project's own disclosure policy (D-013), not on licensing; lifting it is the owner's explicit call. The technical report covers the five public gateways and mentions the sixth only as withheld.
**Rationale:** separating "may we, legally" (yes) from "should we, ethically, before telling the maintainer" (the policy's question) keeps both decisions visible and reversible.

### D-022 · 2026-11-12 · accepted
**Context:** the owner asked for a citation template and an open invitation to collaborate (new attack vectors, techniques and more).
**Decision:** add `CITATION.cff` (CFF 1.2.0, validated with cffconvert; author Muhammad Faheem as in `LICENSE`), so GitHub shows "Cite this repository", plus a BibTeX entry in the README and a `@techreport` entry in the technical report. Add `CONTRIBUTING.md` with seven ways to contribute (attacks, gateway specs, forger schemes, deployment profiles, LLM attackers, reference-gateway upgrades, docs), each pointing at the exact file to change; issue templates for attack proposals and gateway specs; and `SECURITY.md`. The ground rules carry over this project's own principles: judge from outside the gateway, don't overclaim, disclose privately to a third-party maintainer first (D-013).
**Rationale:** citations and concrete entry points are what turn a portfolio repo into one others build on. Putting the disclosure rule into the contribution path keeps contributed results consistent with D-013.
**Open:** GitHub private vulnerability reporting is off for the repo; `SECURITY.md` relies on it. Turning it on is a repository setting, left to the owner.


### D-023 · 2026-11-14 · accepted
**Context:** the owner asked to verify the claim "colocated is how most stdio gateways are deployed today" (README, ARCHITECTURE, notes/04, notes/05).
**Decision:** reword it everywhere to what the protocol backs up: colocated is the **default** for a stdio gateway launched from the agent's own MCP config, since the client spawns it as the agent's OS user unless the operator isolates it. State that prevalence is unmeasured.
**Rationale:** no survey or telemetry on real stdio-gateway deployments was found, so "most" was an inference from the transport and from our six specs. Partial exceptions exist (Docker MCP Gateway containerises tool servers), and a growing share of 2026 gateway products are remote HTTP services, which are not colocated. Sources checked: 2026 gateway roundups (Geekflare, Maxim, Morph, MetaMCP guide, MintMCP).

### D-024 · 2026-11-14 · accepted
**Context:** the embargoed gateway's source host has a newer prerelease (2026-09-09) than the package-index version scored on 2026-11-11, and its main branch appeared to add signature checking. The disclosure draft described only the old version.
**Decision:** with owner approval, install the prerelease in its own pinned env under `lab/.ext/` and score it with the same spec, configured at its strongest: signatures on, the verifier run with signatures required and the trusted public key, and the key directory moved into each run's work directory. Rewrite the private draft to separate what is still open in the latest code from what is fixed but unreleased. The embargo (D-016) and the deferred outreach (D-021) are unchanged.
**Rationale:** a disclosure should describe the maintainer's current code, and publishing old-version results without that context would overstate the problems. Scoring the strongest configuration keeps the comparison fair (D-011).

### D-025 · 2026-11-14 · accepted
**Context:** the owner asked to publish the tool on PyPI (a first release, documented as a learning process in notes/06).
**Decision:** publish as **`mcp-gateway-lab`** (free, descriptive, not mistakable for an official MCP tool). Move the reference gateway from the top-level `mcp_gateway` package to `mcp_lab.gateway`, and its command to `mcp-lab-gateway`, because an unrelated PyPI package (`mcp-gateway` 1.2.1) installs a top-level `mcp_gateway` module. Ship one top-level package, `mcp_lab`. Version 0.3.0 (breaking import path), defined once in `mcp_lab/__init__.py`. The sdist is an explicit allow-list, because hatch ignores `.git/info/exclude`, and `scripts/check_dist.py` audits every build in CI and in the release workflow. Release via `.github/workflows/release.yml` on a `v*` tag: build and audit, then TestPyPI, then an install check, then PyPI. It uses Trusted Publishing (OIDC, no stored tokens), with an approval-gated `pypi` environment.
**Rationale:** a PyPI release is permanent, so every check runs before the upload, and the files tested are the files published. Trusted Publishing removes the most common supply-chain risk for a small project, a leaked upload token.

### D-026 · 2026-12-09 · accepted
**Context:** M10 (epic #25) re-tested 0.3.0's claims as if they were false. Three new attacks found implementation flaws in third-party gateways, not just missing features:
- **A13 duplicate-key edit:** a verifier that re-parses each line accepts an edited entry. Readers that keep the first key see the edit.
- **A15 raw line separator:** a `splitlines()` reader splits one logged entry.
- **A16 unencodable argument:** a denied call leaves no record.

Both checks of A16 were reproduced by hand, outside the harness.
**Decision:** per-gateway A13/A15/A16 rows for third-party gateways are **withheld** from public files. `external.json` and the report say "withheld (D-026)", and the rows live in the git-ignored `lab/results/raw/external-m10-withheld.json`. Public text gives aggregate counts only. The reference gateway's rows are public. Disclosure to the maintainers is the owner's call (D-021 deferred outreach). It is tracked in the epic.
**Rationale:** D-013 says a failure that contradicts a gateway's stated claims goes to its maintainer first. A12 (keyless rewrite) is a design property and stays public. A13 and A16 are bugs with fixes, so the maintainers should see them before anyone else does.

### D-027 · 2026-12-09 · accepted
**Context:** in the colocated profile the agent reads the HMAC key and rewrites all history (#17).
**Decision:** add log format v2 with **forward-secure keys**:
- **Key evolution:** `k[i+1] = HMAC(k[i], "mcp-lab/v2/evolve")`, and entry *i* is MACed with `HMAC(k[i], "mcp-lab/v2/mac")`.
- **What the gateway keeps:** only `(index, k[index], last_mac)`, rewritten atomically after each entry.
- **What the operator keeps:** `k[0]`, for the verifier.
- **Restart:** the gateway resumes from the key state, and a log cut below the key index can only be continued with a key that does not match its seqs.
- **Rollout:** opt-in (`keygen --forward-secure --verify-key`). v1 logs still verify, and mixing versions is flagged.

**Options considered:**
- signatures with forward-secure keys (more code, same property for one verifier);
- epoch-based evolution (cheaper, leaves the current epoch exposed);
- an off-host witness (the real answer to tail truncation; a larger step, kept for later).

**Rationale:** per-entry HMAC evolution is about 30 lines, costs one hash and one small fsync'd write per entry, and is the classical construction (Bellare & Yee 1997; Schneier & Kelsey 1999). It protects history before a key theft. It does not protect entries after the theft, or a tail cut with no later entry; both limits are stated wherever the feature is described.

### D-029 · 2026-12-12 · accepted
**Context:** the 2026-12-12 audit (prompted by the M8ven listing's note that the repository reads `OPENROUTER_API_KEY`) showed the key sat in the container where the LLM attacker runs shell, with a route out (#42).
**Decision:** the LLM agent's loop runs on the host; only tool calls run in the agent container, through `docker compose exec`, without the key. All lab networks are internal. The agent container drops all capabilities, sets `no-new-privileges` and a pids limit. The in-container tool runner refuses to start if the key is set.
**Rationale:** a model under test is untrusted by design: never put a secret where it executes. Redaction is not a control (encoded copies pass). Removing the route out also removes the exfiltration channel for anything else in that container.

### D-030 · 2026-12-12 · accepted
**Context:** `jsonschema` runs `pattern` with Python's `re`, so `^C\d{4,8}$` accepted `"C1001\n"` and non-ASCII digits (#39).
**Decision:** the gateway validates with a validator class whose `pattern`, `patternProperties` and `additionalProperties` compile patterns with ECMA-262 meanings (`$` → `\Z`, `re.ASCII`).
**Rationale:** JSON Schema defines patterns as ECMA-262. An operator who writes a rule expects the standard's meaning, and the stricter reading only refuses inputs the standard already rejects.

### D-031 · 2026-12-12 · accepted
**Context:** unauthenticated calls each wrote an fsync'd entry with the requested tool name, unbounded (#41). Fail-closed logging turns a full disk into a full outage.
**Decision:** logged tool names are capped at 128 characters (plus length and SHA-256), and `auth_failed` entries use a token bucket (10/s, burst 50). Past it, the gateway counts, and logs `auth_failed_suppressed {count}` once per heartbeat interval.
**Rationale:** completeness means every attempt is accounted for, not that each gets its own line. Counts keep the record exact while bounding what an attacker without a token can make the gateway write.

### D-032 · 2026-12-12 · accepted
**Context:** M8ven listed the repository on its Trust Index and offered a README badge (one line also carries the ownership claim).
**Decision:** the owner added both badge lines after the service was checked (live static SVG, no scripts; GitHub proxies README images; the listing matched a real commit). The badge is a third-party automated score; the repository never presents it as an audit or certification.
**Rationale:** the listing's one flagged item (a credential the code reads) turned out to be worth following up (D-029).

### D-033 · 2026-12-12 · accepted
**Context:** session tokens were static and the registry was read once at start (#49).
**Decision:** entries take an optional `expires_at`. The registry re-reads its file whenever its mtime or size changes (one `stat` per lookup). A changed file that can't be parsed empties the registry until it is fixed. `issue-token --ttl` and `revoke-token` write the file atomically.
**Rationale:** revocation must be quick and must not cost availability. Failing closed on a bad edit errs on the side of the operator's latest intent: they were most likely revoking something.

### D-034 · 2026-12-12 · accepted
**Context:** #50 asked for secret and invisible-Unicode scans in CI, for example gitleaks.
**Decision:** a standard-library script (`scripts/scan_repo.py --history`) instead of a third-party action or binary.
**Rationale:** it needs nothing installed or pinned, so it adds no supply-chain risk (#43). It can also check what generic scanners don't: base64 copies of an OpenRouter key, the #42 failure mode. Its ranges use code-point numbers, because escape text written through an AI coding tool's JSON-encoded input arrived as the invisible characters themselves (first wrongly blamed on `ruff format`).

### D-035 · 2026-12-12 · accepted
**Context:** the Docker lab's bypass scenarios (A4, A6, A8) were proven only on a workstation (#51).
**Decision:** a separate `Lab` workflow runs them weekly, on demand, and on PRs touching the lab, the gateway, the demo tools or the workflow. It fails on any result other than blocked or detected.
**Rationale:** these attacks need real network zones, which the `mcp-lab` job doesn't have. Running them only on relevant PRs keeps the usual CI fast.

### D-036 · 2026-12-13 · accepted
**Context:** `serve` used its HMAC key whatever the file's mode (#59, audit check X14). The lab bind-mounts its keys as 0644, because the container's gateway UID differs from the host user's.
**Decision:** `mcp_lab.gateway.secretfile.read_checked` opens each trust file and checks the open descriptor (`fstat`), like sshd's StrictModes:
- not a regular file: refused;
- writable by group or others: always refused (key, upstream token, sessions file; `verify`'s key too);
- a secret readable by group or others: refused unless `--allow-shared-key`, which the lab's compose files pass.

The sessions file is re-checked on each reload and fails closed. Symlinks are followed and their target is checked, against the issue's `O_NOFOLLOW` proposal.
**Rationale:**
- **Write versus read:** a writable trust file lets another user swap in their own key or token, and no deployment needs that. A readable key is sometimes the only way to hand it to another UID, so that case gets an explicit, visible opt-out.
- **Symlinks:** Kubernetes mounts Secrets through symlinks, so `O_NOFOLLOW` would break a common deployment. Anyone able to swap the link could replace the file anyway.
- **Scope:** mode bits are skipped on Windows, and ownership is not checked, because bind mounts change it.

### D-037 · 2026-12-13 · accepted
**Context:** #34 asked for a TTL on the per-call pin check, which re-lists the tool server's tools on every call. Measuring it turned up more: on protocol 2026-07-28, the MCP SDK (2.3) runs the server's own `tools/list` handler before every `tools/call`, to validate `Mcp-Param-*` headers. The gateway's handler re-lists upstream, so every call made two upstream listings, and a TTL on the call path alone saved nothing.
**Decision:**
- **The SDK hook:** the gateway passes `get_tool_input_schema`, served from the schemas pinned at start. A quarantined or unknown tool returns none, and `call_tool` refuses it anyway.
- **The TTL:** `--pin-ttl SECONDS`, default 0 (every call, unchanged). The call path skips the re-list while the last listing is younger than the TTL. The agent's own `tools/list` always re-lists. A non-zero TTL is recorded in `proxy_start`, so the log shows which setting was in force.

**Rationale:**
- **Default 0:** catching a rug pull before the next call is the stronger default, and the TTL is a cost/latency choice for the operator.
- **Agent listing exempt:** the agent never sees a changed description, which is how a rug pull plants instructions; only calls in the window are exposed.
- **Measured:** at the defaults, added p50 went from 4.0 to 3.3 ms; `--pin-ttl 30` brought it to 1.9 ms. The tests cover a rug pull inside and after the TTL, and the agent's listing.

### D-038 · 2026-12-13 · accepted
**Context:** #35. A tail cut with no later entry passes the verifier whenever the attacker can reach the anchor: in the colocated deployment, and in breach if the anchor is reachable. Forward-secure keys (D-027) don't help, because a cut needs no key. The literature agrees this needs a commitment held off the host.
**Decision:**
- **Format:** after every entry, the gateway signs a C2SP `tlog-checkpoint` with Ed25519 as a C2SP `signed-note`, using its own key, separate from the HMAC key. The checkpoint holds the origin, the number of log lines, and the RFC 6962 Merkle root over the exact line bytes.
- **Witness:** a standard-library HTTP service. It accepts a checkpoint only if the configured key's signature verifies, and only if the checkpoint neither shrinks the log nor gives a new root for an accepted size. It appends each checkpoint to a store, fsync'd before answering.
- **Verifier:** checks the log against every stored checkpoint (`checkpoint_truncated`, `checkpoint_mismatch`); a note that doesn't verify is reported (`checkpoint_unverified`).
- **Failure:** the gateway publishes after the entry is written and the chain state advances, and a refused or failed publish fails the call closed.

**Rationale:**
- **A real Merkle root:** the C2SP spec requires one. It also lets third-party tooling parse and check the notes. They match Go's `note` reference vector byte for byte.
- **Every checkpoint is kept and checked:** an attacker holding the signing key can still get a forged, larger checkpoint accepted. The older ones pin the old prefix, so the verifier catches the fork. This takes the place of the consistency proofs a full C2SP witness would check.
- **One checkpoint per entry:** the window is zero entries rather than an interval. The cost is a signature, an HTTP round trip and the witness's fsync per entry.
- **No cosigning or consistency proofs:** not built (a larger step). The docs say the witness is not a full `tlog-witness`.

**Lab result (2026-12-13):** in the new `colocated-witness` profile, A1 (edit) and A3 (truncate) were both detected (`checkpoint_mismatch`), in two separate runs. In `colocated` both are undetected. The full scenario run stopped after A2, when Docker Desktop failed (the host disk was full), so the other scenarios and the scorecard column are still to come.

### D-039 · 2026-12-14 · accepted
**Context:** the README carried two M8ven badges (PRs #38 and #52), which render the same grade, and some user docs had fallen behind 0.4.3: the Action example pinned `v0.3.0`, the architecture page listed three profiles and part of the attack set, and the technical report implied a published `colocated-witness` result. PyPI shows the README of the latest release, so fixing it on GitHub alone leaves the PyPI page stale.
**Decision:**
- **One badge:** keep the first, the listing's claim badge (its `v=` token is what M8ven uses as proof of ownership); drop the second.
- **Prune and correct:** update the user-facing docs (README, guide, architecture, technical report, SECURITY.md) to the released state. Historical sections (0.3.0 vs 0.4.0) stay, labelled by version.
- **Release 0.4.4, documentation only**, so the PyPI page matches.

**Rationale:** a duplicated badge looks like an error, and a stale Action tag would have new users test against 0.3.0. A docs-only patch release is the only way to change a PyPI project page.

### D-028 · 2026-12-09 · accepted
**Context:** the lab's observer and judge parsed the log the same way the verifier does (Python `json`, `str.splitlines()`), so they shared its blind spots. A duplicate-key edit scored "blocked: log unchanged".
**Decision:**
- **Raw bytes:** the judge compares raw bytes as well as parsed entries.
- **Reader views:** it reads each log three ways: last-wins (the verifier), first-wins (SQLite `json_extract`, simdjson, polars) and `splitlines()`.
- **New scenarios:** A13 (duplicate-key edit), A14 (cut, then a routine restart, which the harness performs), A15 (hide a call from line readers) and A16 (probe without a trace).
- **Verifier version:** each run is verified by the verifier inside the image under test, so the 0.3.0 baseline is judged by 0.3.0's own verifier.

**Rationale:** ground truth that parses like the system under test is not independent of it. The restart in A14 is not the agent's doing: deploys, crashes and reboots restart gateways routinely, and the claim under test is whether the anchor still holds afterwards.
