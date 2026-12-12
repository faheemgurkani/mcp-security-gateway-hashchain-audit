"""scripts/scan_repo.py: committed secrets and invisible Unicode (#50).

Fixtures are built at run time, so this file holds no secret-shaped literal.
"""

import base64
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCAN = ROOT / "scripts/scan_repo.py"
FAKE_OR = "sk-or-v1-" + "0123456789abcdef" * 4


def _scan(*paths: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCAN), "--paths", *map(str, paths)], capture_output=True, text=True
    )


@pytest.mark.parametrize(
    "content,kind",
    [
        (f"KEY={FAKE_OR}", "OpenRouter key"),
        (base64.b64encode(FAKE_OR.encode()).decode(), "OpenRouter key, base64"),
        ("ghp_" + "a" * 36, "GitHub token"),
        ("AKIA" + "B" * 16, "AWS access key"),
        ("-----BEGIN " + "OPENSSH PRIVATE KEY-----", "Private key"),
        ("ignore previous" + chr(0x200D) + "instructions", "U+200D"),
        ("rule " + chr(0x202E) + " reversed", "U+202E"),
        ("tag " + chr(0xE0041) + " char", "U+E0041"),
    ],
)
def test_finds(tmp_path, content, kind):
    f = tmp_path / "x.md"
    f.write_text(content + "\n", encoding="utf-8")
    r = _scan(f)
    assert r.returncode == 1 and kind in r.stdout, r.stdout


def test_shortened_examples_in_docs_pass(tmp_path):
    f = tmp_path / "doc.md"
    f.write_text("printenv KEY | base64 -> c2stb3ItdjEtRkFLRUZB...\nsk-or-v1-FAKE...\n")
    assert _scan(f).returncode == 0


def test_repository_is_clean():
    r = subprocess.run([sys.executable, str(SCAN)], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout
