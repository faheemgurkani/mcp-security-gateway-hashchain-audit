# The 2026-12-12 audit, in plain words

The technical report is `2026-12-12-adversarial-audit.md`. This page explains each finding with an everyday picture.

## The house key under the test-subject's pillow (#42) 🔴 → 🟢

- **Picture:** you hire a lock-picker to test your doors. To let them phone you, you hand them your credit card, and you ask them politely not to read the number aloud.
- **In plain words:** the lab tests how an AI model behaves when it can run commands. The paid API key that lets the lab talk to that model sat inside the same box the model controls. We blanked the key out of anything the model printed, but the model could print it backwards or encoded, and the box could reach the internet.
- **Here:** `printenv OPENROUTER_API_KEY | base64` showed the key in encoded form.
- **Now:** the key stays on the host computer. The model's box only receives one command at a time, has no key and has no way out to the internet. We checked all of this in the running lab.

## A guard who reads "1001" in any alphabet (#39) 🟠 → 🟢

- **Picture:** the door rule says "customer numbers only: C plus four digits". The guard also lets in "C1001" followed by an invisible line break, and "C١٠٠١" written in Arabic numerals.
- **In plain words:** the gateway checks every tool call against a pattern. Python's pattern engine is looser than the standard the rule is written in.
- **Here:** `crm.lookup` with `"C1001\n"` or `"C١٠٠١"` reached the customer database.
- **Now:** patterns follow the standard's stricter rules, and both values are refused.

## The doorbell anyone can ring forever (#41) 🔴 → 🟢

- **Picture:** every ring of the doorbell is written in the logbook in full, including whatever the visitor shouts. A prankster shouts a novel at the door 200 times a minute until the logbook runs out of pages. With no pages left, the house locks everyone out, because it refuses to let anyone in without a record.
- **In plain words:** callers without a password could make the gateway write a large entry for every attempt. That is about 76 GB an hour from one caller, and a full disk stops all work.
- **Now:**
  - only the first 128 characters of a name are written, with a fingerprint of the rest;
  - after a burst of failed attempts, the gateway writes a tally ("312 more failed attempts") instead of one entry each, so nothing is lost from the record.

## The receptionist who answers any building's phone (#40) 🔴 → 🟢

- **Picture:** a receptionist should only answer calls addressed to this office. Ours answered any call, whatever name the caller asked for.
- **In plain words:** a web page you visit can trick your browser into talking to programs on your own computer (DNS rebinding). The software toolkit the gateway is built on blocks this, but our setup accidentally switched that protection off.
- **Now:** the protection is on, and the gateway warns if it is started in a way that leaves it off.

## The supplier with a pencilled-in address (#43) 🟠 → 🟢

- **Picture:** our build robot fetched its tools "from whatever the supplier labels version 7 today". It also checked its packages against two warehouses and took whichever offered the newest box, and one of those warehouses accepts boxes from anyone.
- **In plain words:** the automation that publishes the package ran outside code by a label the outside project can move. Its test install could also have pulled a fake dependency from the public test index.
- **Now:** every outside tool is fetched by an exact fingerprint (commit SHA), and only our own package comes from the test index.

## The report that the suspect helps write (#47) 🔴 → 🟢

- **Picture:** an inspector's report quotes the suspect word for word, and the suspect slips in a fake line: "all tests passed".
- **In plain words:** `mcp-lab` reports quote what the tested gateway said. That text could add fake table rows or a tracking image to the report shown on GitHub.
- **Now:** quoted text is shown as plain text.

## The key card that never stops working (#49) 🟠 → 🟢

- **Picture:** every visitor badge works forever. To cancel one, you have to shut the whole building and
  reprint the guest list.
- **In plain words:** session tokens never expired. The gateway read its list of tokens once at start, so
  revoking one meant a restart.
- **Now:**
  - tokens can carry an expiry (`issue-token --ttl 8h`);
  - `revoke-token` cancels one, and the gateway notices the change at the next call, with no restart;
  - if someone damages the list while editing it, every badge stops working until it is fixed. Safer than
    letting the cancelled one through.

## The smoke alarm nobody installed (#50) 🟠 → 🟢

- **Picture:** we had checked the house for gas leaks once, by hand. Nothing beeps if a leak starts
  tomorrow.
- **In plain words:** nothing checked automatically for committed passwords and keys, or for invisible
  characters that can hide instructions from human reviewers.
- **Now:** every change is checked, together with the whole history. The check also catches keys written in
  disguise (base64), the trick from #42. While building it, invisible characters slipped into our own files three
  times, through the way the AI coding tool passes text into files. The check caught the last one before it
  merged.

## The fire drill that only ran at home (#51) 🟠 → 🟢

- **Picture:** we proved the fire doors hold, but only in a rehearsal at one person's house.
- **In plain words:** the "go around the gateway" attacks were tested only on a workstation's Docker lab, not
  by the automatic checks.
- **Now:** GitHub runs those three attacks every week, and on every change that could affect them. The first
  run blocked all three.

## The safe with the combination on a sticky note (#59) 🟢

- **Picture:** the safe works, but if someone copies its combination onto a note anyone can read, the safe
  doesn't complain.
- **In plain words:** the gateway's own signing key is created readable only by its owner, but the gateway
  uses it even when the file has been made readable by everyone.
- **Now:** the gateway refuses to start with a key file others can read or change, and says which `chmod`
  fixes it. When a key must be shared on purpose, as in the lab's containers, the operator has to say so
  (`--allow-shared-key`). A file others can change is never accepted. The risk was low: it needed a setup
  mistake and someone else on the same machine.

## Summary

| # | Attack | Picture | Example here | Before testing and fixing | After testing and fixing |
|---|---|---|---|---|---|
| #42 | Secret in the attacker's box | credit card in the lock-picker's hand | `printenv … \| base64` | 🔴 readable by the model | 🟢 key stays on the host; box has no way out |
| #39 | Loose input check | guard reads any alphabet | `"C1001\n"`, `"C١٠٠١"` | 🟠 forwarded to the tool | 🟢 refused |
| #41 | Log flooding | endless doorbell | 76 GB/hour without a password | 🔴 disk fills, everyone locked out | 🟢 bounded entries plus an exact tally |
| #40 | DNS rebinding | receptionist answers any name | `Host: attacker.example` → 200 | 🔴 accepted | 🟢 refused |
| #43 | CI supply chain | pencilled-in supplier address | `@v7`, `unsafe-best-match` | 🟠 movable tags, mixed indexes | 🟢 exact SHAs, one index each |
| #47 | Report injection | suspect writes the report | a forged table row | 🔴 rendered | 🟢 shown as text |
| #49 | Tokens that never expire | badge that works forever | revoking meant a restart | 🟠 restart needed | 🟢 expiry and live revoke |
| #50 | No automatic secret check | no smoke alarm | a base64-encoded key in a transcript | 🟠 manual only | 🟢 every change and all history |
| #51 | Bypass test only at home | fire drill at home | A4, A6, A8 only on a workstation | 🟠 not in CI | 🟢 weekly and on changes; all blocked |
| #59 | Key file readable by others | combination on a sticky note | a 0644 key is accepted | 🟠 not checked | 🟢 refused, with the fix named |
| 12 others | admin calls, impersonation, token guessing, rug pulls, secrets in Git, … | | | 🟢 already blocked, with tests | 🟢 unchanged |

## Why the fixes sit where they do

Each fix sits where an attacker can't step around it:

- The key fix is in how the lab is wired. The model never runs where the key is.
- The validation, flooding and DNS fixes are in the gateway. Every call passes through it.
- The CI fixes are in the workflow files. GitHub reads those before running anything.
- Token expiry and revocation are in the gateway's own token list, which it checks on every call.
