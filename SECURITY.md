# Security

## Reporting a problem in this repository

Please report vulnerabilities in the reference gateway, `mcp-lab` or the lab privately,
through GitHub's private vulnerability reporting: **Security → Report a vulnerability**
on this repository. Don't open a public issue. Please include steps to reproduce, and
the commit you tested.

## Findings about other gateways

If `mcp-lab` shows that a third-party gateway fails a guarantee its own documentation
makes, report it to **that project's maintainer** privately first, not here. Results
that only show a gateway lacks a control it never claimed are a capability comparison,
and can be shared openly (see `CONTRIBUTING.md`).

## Secrets this repository reads

| Secret | Read by | Where it lives | Never |
|---|---|---|---|
| `OPENROUTER_API_KEY` | `lab/scorecard/run_llm.py` and `lab/agent/llm_agent.py` only, on the host, to call the model API for the LLM attacker | the git-ignored `.env` | in the published package (`mcp-gateway-lab` never reads it), in any container, on a command line |
| The audit HMAC key / forward-secure key state | the gateway (`--key-file`) | a 0600 file outside the agent's reach; `serve` refuses one others can read or write (#59) | in the log, the repository or the agent zone |
| The checkpoint signing key (`checkpoint-keygen`) | the gateway (`--checkpoint-key`) | a 0600 file, separate from the HMAC key; the witness holds only the public `.vkey` | in the log, the repository or the agent zone |
| Session tokens | the agent (its MCP config) | only their SHA-256 is stored by the gateway | in the gateway config in clear |

The LLM attacker is a model under test that runs shell commands. Its loop runs on the
host, and each tool call runs in the agent container, which holds no API key and has no
route to the internet (#42, `docs/security/2026-12-12-adversarial-audit.md`).

## Scope

The reference gateway's audit log is tamper-**evident**, not tamper-proof. Its
guarantees assume the deployment boundaries in `docs/threat-model/THREAT_MODEL.md`:
- the gateway runs outside the agent's control;
- the tools are reachable only through it;
- the key and the head anchor are out of the agent's reach.

Breaking a guarantee by removing one of those boundaries is the lab's documented result
(the `breach` and `colocated` profiles), not a vulnerability.
