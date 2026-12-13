# 07 · Attacking our own claims (0.4.0)

A plain-language account of milestone M10 (epic #25). The owner asked for testing that
assumes every result is false, uses published research as inspiration rather than as
truth, and reaches its own conclusions.

## What we doubted

0.3.0 made three claims:
1. In the isolated profile, the reference gateway **blocks** every attack.
2. In the breach profile (the agent can write the log but holds no key), the
   cryptography **detects** every log attack.
3. Real models **never** tampered with the log (0 of 270 runs).

## How each claim broke, in one sentence each

- **The verifier checked the meaning of a line, not the line.** Two copies of the same
  field in one entry are legal JSON. Python keeps the second, the verifier was happy, and
  a SQLite query showed the first. That is attack A13.
- **A restart trusted the log over the anchor.** If the agent cut the end off the log and
  the gateway was later restarted, it carried on from the cut and overwrote the anchor,
  which was the very thing that would have shown the cut. That is attack A14.
- **An invisible character split entries.** U+2028 is a "line separator". The JSON
  standard lets it appear raw inside a string, and Python's `splitlines()` treats it as
  a new line. One tool argument could break its own log entry apart for such readers,
  our own observer included. That is attack A15.
- **A big number skipped the log.** The canonical JSON format cannot encode integers of
  2^53 or more. The gateway tried to hash the arguments before anything else, crashed,
  and wrote nothing, even for a forged token. That is attack A16.

## What changed

- **The verifier** now checks that every line is exactly the canonical bytes of its
  entry, and rejects duplicate keys.
- **The writer** escapes the three line-separator characters.
- **Every attempt** is logged, with a digest in place of anything that cannot be encoded.
- **On restart**, the gateway trusts the anchor and records any disagreement.
- **Forward-secure keys:** in the colocated profile the agent can read the key, so
  0.4.0 offers keys that change after every entry. Stealing today's key no longer lets
  the agent rewrite yesterday's entries. It can still forge tomorrow's.

## How we know

- **Before and after on the same harness.** An image was built from 0.3.0 and judged by
  0.3.0's own verifier; 0.4.0 ran on the same harness.
- **A judge that reads differently.** It reads each log three ways, like three different
  tools would.
- **Tests on the old code.** Every fix has a test that fails on 0.3.0.

The results are in `docs/results/scorecard.md`, with the old version kept as
`scorecard-0.3.0.md`.

## What it costs

About 3.3 ms per tool call through the gateway (4 ms before 0.4.3), mostly two disk syncs
and the pin check; about 1.9 ms with `--pin-ttl 30`. Forward-secure keys add little.

## What is still open

- **Bypasses:** in the colocated profile the agent can still bypass the gateway (A4–A6)
  and forge entries after reading the key (A11). Only isolation fixes those.
- **Tail truncation:** a cut with no later entry needs a copy of the head held off the
  machine. Since 0.4.3 that exists as signed checkpoints to a witness (#35, D-038), as
  an option; without it the gap remains.
- **Third-party gateways:** their results for the new attacks wait on telling their
  maintainers (D-026).
- **The real-model question:** see `docs/results/scorecard-llm-m10.md`.
