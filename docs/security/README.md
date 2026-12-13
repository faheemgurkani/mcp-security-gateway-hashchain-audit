# Security reviews

Security reviews of this repository: what was attacked, what broke, what was fixed and how it was proven.
To report a vulnerability, see `../../SECURITY.md` (private reporting, not public issues).

## Documents

| Document | For |
|---|---|
| `2026-12-12-adversarial-audit.md` | **The technical report.** Scope, every check (core 14, E1–E30, X1–X17) with status and proof, findings and fixes, scores, verification, release, how to re-run |
| `2026-12-12-attacks-explained.md` | The same findings in plain language, each with an everyday picture |
| `2026-12-12-source-record.md` | The M8ven Trust Index listing that prompted the audit, and how the service was checked before its badge was added |

Related:
- decisions D-029 to D-036 in `../notes/decisions.md`;
- the findings log in `../notes/04-implementation-findings.md`;
- the secrets table in `../../SECURITY.md`.

## Timeline

| Date | Event |
|---|---|
| 2026-12-07 | M8ven lists the repository (grade C, commit 8234db0) and flags that it reads `OPENROUTER_API_KEY` |
| 2026-12-12 | Badge checked and added (PR #38); the audit starts at `main` 504e7bb (v0.4.0) |
| 2026-12-12 | Six findings reproduced and filed: #39–#43, #47 |
| 2026-12-12 | Fixed with tests that failed first: PRs #44 (#39, #40, #41), #45 (#42), #46 (#43), #48 (#47); report PR #52 |
| 2026-12-12 | Follow-ups #49, #50, #51 filed, then fixed: PRs #53, #54, #55 |
| 2026-12-12 | Release 0.4.1 (PR #56, tag `v0.4.1`). The first TestPyPI install check fails on a cached index page; the re-run passes; PR #57 fixes the workflow |
| 2026-12-12 | Docs: PR #58 (D-033 to D-035). Check X14 applied: #59 opened |
| 2026-12-13 | This folder completed. The new `scan` job's first catch: an invisible character in a draft of these docs (PR #60, closed and redone clean) |
| 2026-12-13 | PyPI publish approved: 0.4.1 on PyPI, GitHub release `v0.4.1` marked latest |
| 2026-12-13 | `scan` made a required check on `main` (owner-approved); #59 fixed (PR #63, D-036) |
| 2026-12-13 | Release 0.4.2 (PR #64, tag `v0.4.2`): #59's fix on PyPI after owner approval; GitHub release `v0.4.2` marked latest |
| 2026-12-13 | #34 and #35 closed (PRs #66, #67; D-037, D-038). Release 0.4.3 (PR #68, tag `v0.4.3`): on PyPI after owner approval; GitHub release `v0.4.3` marked latest |
| 2026-12-14 | Bot PRs #69–#71 closed by the owner. Docs pruned and one README badge (PR #73, D-039); release 0.4.4, documentation only (tag `v0.4.4`): on PyPI after owner approval; GitHub release `v0.4.4` marked latest |

## Status

| Issue | Finding | Severity | Status |
|---|---|---|---|
| #42 | OpenRouter key readable by the model under test | critical (lab operator) | fixed, PR #45 |
| #39 | Regex patterns: newline and Unicode-digit bypass | medium | fixed, PR #44 |
| #41 | Unauthenticated log flooding | medium | fixed, PR #44 |
| #43 | Actions not SHA-pinned; TestPyPI dependency confusion | medium | fixed, PR #46 |
| #40 | DNS-rebinding checks off on loopback | low–medium | fixed, PR #44 |
| #47 | Markdown injection in `mcp-lab` reports | low | fixed, PR #48 |
| #49 | Tokens never expire; revocation needs a restart | low | fixed, PR #53 |
| #50 | No CI scan for secrets or invisible Unicode | low | fixed, PR #54 |
| #51 | Bypass scenarios not in CI | high if it regressed | fixed, PR #55 |
| #59 | Gateway key file mode not checked | low | fixed, PR #63 |

**Score** (`adversarial-audit` rubric): core 14 went from 75 (capped at D) to **96**, and the extended set
from 61 to **96**.

**Release:** every fix from this audit is on PyPI.

| Version | Fixes | Published |
|---|---|---|
| 0.4.1 | #39–#43, #47, #49–#51 | 2026-12-13 |
| 0.4.2 | #59 | 2026-12-13 |
| 0.4.3 | follow-ups #34 (`--pin-ttl`), #35 (signed checkpoints to an off-host witness) | 2026-12-13 |
| 0.4.4 (latest) | documentation only: one README badge, stale docs corrected (D-039) | 2026-12-14 |

A clean install of 0.4.2 was checked: `serve` refuses a 0644 key, exits 2 and names the `chmod` that
fixes it.

## What runs on every change

| Where | What |
|---|---|
| `ci.yml` → `test` | the full suite, including every audit regression test |
| `ci.yml` → `scan` | secrets (raw and base64) and invisible Unicode, in files and all history; a required check |
| `ci.yml` → `mcp-lab` | the harness (A1–A16) against the reference gateway |
| `lab.yml` → `bypass` | Docker lab A4, A6, A8: weekly, on demand, and on PRs touching the lab, gateway or demo tools |
