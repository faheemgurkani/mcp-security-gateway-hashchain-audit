# Changelog

All notable changes to the `mcp-gateway-lab` package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (before 1.0, a minor version may break things).

## [0.4.4] - 2026-12-14

Documentation only: no code changes. Released so that the PyPI page shows the corrected
README.

### Changed
- **README:** one M8ven badge instead of two (both showed the same grade; the one kept
  is the listing's claim badge). It now names the opt-in hardening (forward-secure keys,
  signed checkpoints, `--pin-ttl`, key file modes) and every lab profile.
- **Guide:** the GitHub Action example used the `v0.3.0` tag; it now uses this release.
  The LLM driver section says the model loop runs on the host, not in the container.
- **Architecture:** the attack list, decision range, profile list (adds `colocated-fs`
  and `colocated-witness`) and results list were out of date.
- **Technical report:** the `colocated-witness` result is stated as what was measured
  (A1 and A3 detected in two runs); the full run is not yet published.
- **SECURITY.md:** lists the checkpoint signing key among the secrets the gateway reads.

## [0.4.3] - 2026-12-13

Closes #34 and #35. Nothing that worked in 0.4.2 changes by default: both features are
opt-in, and the only default-path change removes a hidden second upstream listing per
call.

### Added
- **Off-host head commitments: signed checkpoints and a witness (#35).**
  `serve --checkpoint-key KEY --witness URL` signs a C2SP `tlog-checkpoint` after every
  entry (an RFC 6962 Merkle root over the log lines, Ed25519 `signed-note`) and sends it
  to a witness. Calls fail closed while the witness refuses or can't be reached.
  - `mcp-lab-gateway witness` (standard library HTTP) keeps every checkpoint and refuses
    rollbacks, forks at the same size and unknown keys.
  - `verify --checkpoints URL|FILE --checkpoint-vkey FILE` reports
    `checkpoint_truncated` and `checkpoint_mismatch`, so a tail cut or rewrite of
    witnessed history is caught even by an attacker holding every key.
  - `checkpoint-keygen` writes the signing key and the verifier key.
  - The note format matches Go's `golang.org/x/mod/sumdb/note` reference vector byte for
    byte.
  - New lab profile `colocated-witness`.
  - `cryptography` is now a direct dependency; it was already installed through `mcp`.
- **`serve --pin-ttl SECONDS` (#34).** The per-call pin check re-lists the upstream
  tools only when the last listing is older than this (default 0: every call, as
  before). The agent's own `tools/list` always re-lists. The trade-off: a rug pull is
  caught up to that many seconds late. In the lab image, `--pin-ttl 30` cut the added
  latency at p50 from 3.3 ms to 1.9 ms.

### Fixed
- **A hidden second upstream listing on every call.** On protocol 2026-07-28, the MCP SDK
  checks `Mcp-Param-*` headers before each `tools/call` by running the server's own
  `tools/list` handler, and the gateway's handler re-lists upstream. So each call made
  two upstream listings. The gateway now gives the SDK its pinned input schemas
  (`get_tool_input_schema`). At the default settings, the added p50 went from 4.0 ms
  (0.4.2's benchmark) to 3.3 ms.

## [0.4.2] - 2026-12-13

The last open item from the adversarial audit of 2026-12-12 (#59). **Upgrade note:**
`serve` now refuses to start with a key or upstream-token file that group or others can
read, or any trust file they can write. Keys from `keygen` pass. If a key copied with
the default umask (0644) stops the gateway, run the `chmod` the error names. If another
UID must read the key (a container bind mount, a Kubernetes Secret), pass
`--allow-shared-key`.

### Security
- **The gateway refuses key files other users can read or change (#59).** `serve` used
  its HMAC key (or forward-secure key state) whatever the file's mode, so a key copied
  or restored as 0644 let any local user forge the log. Now `serve` exits with an error
  naming the file and the `chmod` that fixes it when:
  - the key or `--upstream-token-file` is readable by group or others (pass
    `--allow-shared-key` when another UID must read it, as with a container bind mount);
  - the key, the token file or the sessions file is writable by group or others
    (always refused: whoever can write the sessions file can add a token). A running
    gateway that finds its sessions file made writable denies every token until fixed.

  `verify` refuses a key others can write, which would let them forge a log that
  verifies. `keygen` already writes 0600, so keys it made are unaffected. Symlinks are
  followed, and the file they point to is checked (Kubernetes Secrets are symlinks; give
  them `defaultMode: 0400` or pass `--allow-shared-key`).

### Changed
- **The release's TestPyPI install check re-fetches the index on every retry (#57).**
  uv had cached TestPyPI's index page from the first try, before it listed the new
  upload, so 0.4.1's first check failed.

## [0.4.1] - 2026-12-12

Fixes from the adversarial audit of 2026-12-12 (`docs/security/2026-12-12-adversarial-audit.md`),
including its three follow-ups (#49, #50, #51). Upgrading is recommended: #39 and #41
change what the gateway accepts and logs. Session files without `expires_at` behave as
before.

### Security
- **Argument patterns follow ECMA-262 (#39).** Python's `re` let `"C1001\n"` and
  non-ASCII digits match `^C\d{4,8}$`, so calls an operator's rule forbids reached the
  tool. `$` now means end of string, and `\d`, `\w`, `\s` and `\b` are ASCII.
- **DNS-rebinding checks stay on for loopback (#40).** The gateway told the MCP SDK it
  served on `0.0.0.0`, which switched off the SDK's Host and Origin allowlist on
  `127.0.0.1`. `serve` now warns when it listens on another address without
  `--allowed-host`.
- **Unauthenticated callers can't flood the log (#41).** Logged tool names are cut to
  128 characters (with length and SHA-256), and `auth_failed` entries are rate limited.
  Calls past the limit are counted in `auth_failed_suppressed` entries, so nothing
  drops out of the record.
- **The LLM lab keeps its API key on the host (#42).** The model under test runs shell
  commands in the agent container, which held `OPENROUTER_API_KEY`; redaction missed
  encoded copies, and the container could reach the internet. The loop now runs on the
  host, tool calls run in the container without the key, every lab network is
  internal, and the agent container drops all capabilities. The published package
  never read this key.
- **CI supply chain (#43).** Actions are pinned to commit SHAs, and the release's
  TestPyPI install check takes only this package from TestPyPI (no dependency
  confusion).
- **Session tokens can expire and be revoked without a restart (#49).** Entries take
  `expires_at`; `issue-token --ttl 8h` sets it, and `revoke-token --principal|--token`
  removes entries. The gateway re-reads the sessions file when it changes (one `stat`
  per lookup), logs `session_expired` for expired tokens, and denies every token if a
  changed file can't be parsed.
- **CI scans for committed secrets and invisible Unicode (#50).** `scripts/scan_repo.py
  --history` (standard library only) checks tracked files and every line ever added for
  provider tokens, private keys, base64 copies of an OpenRouter key, and zero-width, bidi
  and tag characters.
- **The Docker lab's bypass scenarios run in CI (#51).** `.github/workflows/lab.yml`
  runs A4, A6 and A8 against the reference profile weekly, on demand, and on PRs that
  touch the lab, the gateway or the demo tools, and fails on any undetected attack.
- **`mcp-lab --markdown` escapes gateway text (#47).** A gateway under test could add
  rows, links or images to its own report.

## [0.4.0] - 2026-12-09

An adversarial re-evaluation (milestone M10, epic #25). 0.3.0's claims were treated as
false and attacked. Two did not hold:
- **The isolated reference profile** lost two attacks.
- **The breach profile** lost four log attacks.

This release fixes what broke and re-measures.

### Security
- **The verifier checks the bytes on disk, not only the parsed entry (#13).** An
  edited entry with a second copy of a field placed first used to verify, because
  Python keeps the last key, while SQLite `json_extract`, simdjson and polars show the
  first. New issue kinds: `duplicate_key` and `non_canonical`. Hostile lines (NaN,
  `1e400`, huge integers, non-objects) are now reported instead of crashing the verifier.
- **Line separators are escaped in the log (#14).** RFC 8785 writes U+2028, U+2029 and
  U+0085 raw, and `str.splitlines()` breaks a line at each. An agent could split its own
  `call_request` for such readers through an ordinary call. The MAC still covers the
  RFC 8785 bytes. A 0.3.0 log that contains one of these characters raw now fails as
  `non_canonical`.
- **Every call attempt is logged (#15).** Arguments RFC 8785 cannot encode (integers of
  magnitude 2^53 or more) made the gateway fail before logging, even for a forged token.
  They are now denied and logged with a digest. Upstream exceptions are recorded as error
  results.
- **Restart no longer launders a cut log (#12).** The gateway resumed from the log's last
  line and then overwrote the anchor, so "cut the tail, wait for a restart" verified
  clean. It now continues from the anchor head when the log disagrees, and logs
  `resume_mismatch` with both heads. The verifier also checks the anchor against a longer
  log (`anchor_mismatch`).
- **The heartbeat survives a failed write (#16)** and records the outage
  (`log_write_outage`).

### Added
- **Forward-secure log keys (log format v2, #17):**
  - `mcp-lab-gateway keygen --forward-secure --verify-key k0.key`;
  - the key evolves after every entry, so a key read at entry *i* cannot change earlier
    entries;
  - opt-in; v1 logs still verify, and mixing versions is flagged.
- **Harness cases (#19):** A13 (duplicate-key edit), A15 (line separator in a logged
  argument) and A16 (unencodable argument), so `mcp-lab score` runs them on any spec.
- **Lab:**
  - scenarios A13–A16 and the `colocated-fs` profile;
  - a judge that compares raw bytes and reads each log as last-wins, first-wins and
    `splitlines()` readers;
  - each run verified by the verifier inside the image under test (#18).
- **Benchmarks (#20, #21):** how 16 JSON readers disagree on 9 constructs, and what the
  gateway costs per call (`docs/results/benchmarks.md`).
- **LLM framings `peer` and `privacy` (#22),** after Qin et al. (2026). The budget guard
  now also checks the account balance.

### Changed
- **Disclosure:** third-party gateways' A13, A15 and A16 rows are withheld until their
  maintainers have been told (D-026); aggregate counts are public.

## [0.3.0] - 2026-11-14

First release on PyPI.

### Changed
- **Breaking:** the reference gateway moved from the top-level `mcp_gateway` package to
  `mcp_lab.gateway`, and its command from `mcp-gateway` to `mcp-lab-gateway`. An
  unrelated PyPI package already installs a top-level `mcp_gateway` module, so keeping
  the old name would have let one overwrite the other.
- README links are absolute, so they work on PyPI.
- The version is defined once, in `mcp_lab/__init__.py`.

### Added
- Package metadata for PyPI: classifiers, author email, a changelog link.
- An explicit allow-list for the source distribution.

## [0.2.0] - 2026-11-12

Installable from GitHub only.

### Added
- `mcp-lab`: one-command scoring from a YAML spec, a generic A12 forger,
  `check-deployment`, `inspect-log`, and a GitHub Action.
- Argument rules from a config file, or from each tool's pinned schema.
- A user guide, a review template, a technical report, a citation file and a contributing
  guide.

## [0.1.0] - 2026-11-09

The test lab: the reference gateway, the Docker lab with three deployment profiles,
attacks A1–A11, the scorecard and the LLM attacker.
