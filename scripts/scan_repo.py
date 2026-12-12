"""Scan the repository for committed secrets and invisible Unicode (#50).

    python3 scripts/scan_repo.py            # tracked files
    python3 scripts/scan_repo.py --history  # also every line ever added, on any branch
    python3 scripts/scan_repo.py --paths a b  # just these files (used by the tests)

Exit code 1 on any hit. Standard library only, so CI runs it without installing
anything.

- **Secrets:** provider token formats, private-key headers, and base64 copies of an
  OpenRouter key. #42 showed that a model can print a key base64-encoded, and push
  protection does not recognise encoded keys. Docs may show shortened examples; the
  patterns need full-length tokens.
- **Invisible Unicode:** zero-width, bidi-control and tag characters. They can hide
  instructions to AI agents from human reviewers (rules-file backdoor).
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

SECRETS = {
    "OpenRouter key": r"sk-or-v1-[0-9a-f]{32,}",
    "OpenRouter key, base64": r"c2stb3ItdjEt[A-Za-z0-9+/]{60,}",
    "Anthropic key": r"sk-ant-[A-Za-z0-9_-]{32,}",
    "OpenAI key": r"sk-(?:proj-)?[A-Za-z0-9_-]{40,}",
    "GitHub token": r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b",
    "GitHub fine-grained token": r"github_pat_[A-Za-z0-9_]{60,}",
    "PyPI token": r"pypi-AgE[A-Za-z0-9_-]{50,}",
    "AWS access key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "Slack token": r"xox[abprs]-[A-Za-z0-9-]{20,}",
    "Private key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY",
}
SECRET_RE = re.compile("|".join(f"(?P<g{i}>{p})" for i, p in enumerate(SECRETS.values())))
NAMES = list(SECRETS)

# Code points as numbers: escape text written through a tool's JSON-encoded input can arrive as the
# invisible character itself (it happened while this scanner was written).
_RANGES = [(0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x2069),
           (0xFEFF, 0xFEFF), (0xE0000, 0xE007F)]  # fmt: skip
INVISIBLE = re.compile("[" + "".join(f"\\U{a:08x}-\\U{b:08x}" for a, b in _RANGES) + "]")
BINARY = re.compile(r"\.(png|jpe?g|gif|webp|ico|woff2?|ttf|otf|pdf|zip|gz|whl|mp4)$", re.I)


def _kind(m: re.Match[str]) -> str:
    return NAMES[int(next(k for k, v in m.groupdict().items() if v)[1:])]


def scan_text(where: str, text: str) -> list[str]:
    hits = []
    for n, line in enumerate(text.splitlines(), 1):
        for m in SECRET_RE.finditer(line):
            hits.append(f"{where}:{n}: {_kind(m)} ({m.group()[:12]}...)")
        for m in INVISIBLE.finditer(line):
            hits.append(f"{where}:{n}: invisible character U+{ord(m.group()):04X}")
    return hits


def tracked(root: Path) -> list[Path]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True)
    return [root / p for p in out.stdout.decode().split("\0") if p and not BINARY.search(p)]


def scan_files(paths: list[Path]) -> list[str]:
    hits = []
    for p in paths:
        if p.is_file():
            hits += scan_text(str(p), p.read_text(encoding="utf-8", errors="replace"))
    return hits


def scan_history(root: Path) -> list[str]:
    """Every line ever added on any ref, so a secret removed later still counts."""
    log = subprocess.run(
        ["git", "log", "--all", "-p", "--no-color", "--format=commit %H"],
        cwd=root, capture_output=True, check=True,
    ).stdout.decode("utf-8", errors="replace")  # fmt: skip
    hits, commit = [], "?"
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line[7:19]
        elif line.startswith("+") and not line.startswith("+++"):
            hits += [
                h.replace("history:1:", f"history@{commit}:")
                for h in scan_text("history", line[1:])
            ]
    return hits


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--history", action="store_true")
    ap.add_argument("--paths", nargs="*", type=Path)
    a = ap.parse_args()
    root = Path(__file__).resolve().parents[1]
    files = a.paths if a.paths is not None else tracked(root)
    hits = scan_files(files)
    if a.history and a.paths is None:
        hits += scan_history(root)
    for h in sorted(set(hits)):
        print(h)
    print(
        f"{len(set(hits))} finding(s) in {len(files)} file(s){' and history' if a.history else ''}"
    )
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
