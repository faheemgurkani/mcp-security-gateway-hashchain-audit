# Source record: the M8ven Trust Index listing (2026-12-12)

The audit of 2026-12-12 began with an unsolicited listing of this repository on a third-party index. This
record says what the listing said, how the service was checked before its badge was added, and what came of
it.

## What arrived

- **An email from M8ven** (`notifications@m8ven.ai`), dated 2026-12-07: "mcp-security-gateway-hashchain-audit
  is now on the M8ven Trust Index". It offered three optional steps: claim the listing, add a README badge
  (which also proves ownership), and connect a read-only GitHub App ("Live").
- **The listing page** (`m8ven.ai/mcp/faheemgurkani/mcp-security-gateway-hashchain-audit`):
  - grade **C, "Emerging"**: "No concerning findings. A new project's grade rises as it builds adoption";
  - "65 code files at commit 8234db0", read on 6 Dec 2026, so before v0.4.0;
  - key findings: "No credential exfiltration, no sensitive file access, no obfuscation" and "Open source
    with a license and README";
  - one more: **"Reads 1 credential: OPENROUTER_API_KEY. What the server does with each one is the thing to
    check before you connect."**

Neither contained instructions aimed at AI agents.

## How the service was checked before adding its badge

| Question | Method | Result |
|---|---|---|
| Is the badge inert? | fetched both badge URLs and inspected the bytes | static `image/svg+xml`, about 1.1 KB, no `<script>`, event handlers or links |
| Can it track readers? | how GitHub serves README images | through its camo image proxy, so M8ven never sees readers' IP addresses |
| Does the listing describe this repository? | compared the listed commit with git history | 8234db0 is a real merge commit (PR #11); the flagged credential is really read by `lab/` |
| Who runs it? | whois, public mentions | domain registered 2025-12-12 with privacy protection; claims about 134,000 scored servers and is "in private beta"; other developers have discussed its grades on GitHub and dev.to; no reports of abuse found |
| What does it cost the repository? | the email's terms | nothing; the claim and the badge are optional, and listing happens either way |

**Verdict.** A young but genuine service, whose badge is harmless and whose grade is an automated score, not
an audit. Both badge lines were added (PRs #38 and #52). The repository never presents the grade as a
certification (D-032). The GitHub App was not connected: it is optional, and would give the service ongoing
access.

After the claim badge was added, the second badge read "M8ven Verified: C · Emerging · 8234db0".

## What came of it

The listing's one flagged item was followed to its runtime use rather than taken as a static fact (check
X11):
- `OPENROUTER_API_KEY` is read only by the LLM lab (`lab/agent/llm_agent.py`, `lab/scorecard/run_llm.py`),
  never by the published package;
- it sat in the container where the model under test runs shell commands, behind a redaction that encoded
  copies pass, with a route to the internet;
- that became **#42**, the audit's critical finding, fixed in PR #45. `SECURITY.md` now lists which component
  reads which secret.

Static analysis was right that the code doesn't exfiltrate the key. It could not see that the code handed the
key to something that might.
