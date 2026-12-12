"""The Markdown report quotes the gateway under test; that text must stay inert (#47)."""

import re

from mcp_lab.cli import _md, _md_text

HOSTILE = "ok\n| A9 | Forged row | blocked |\n![t](https://tracker.example/p.png) <img src=x>"


def _report(evidence: str, gateway: str = "gw") -> str:
    return _md(
        [
            {
                "gateway": gateway,
                "version": "1",
                "results": [
                    {"id": "A1", "title": "Edit", "outcome": "detected", "evidence": evidence}
                ],
            }
        ]
    )


def test_evidence_cannot_add_rows_links_or_images():
    md = _report(HOSTILE, gateway="gw](https://x.example)")
    table_rows = [line for line in md.splitlines() if line.startswith("|")]
    assert len(table_rows) == 3  # header, rule, A1: no forged row
    quoted = [line for line in md.splitlines() if line.startswith(("  - A1", "- **"))]
    assert len(quoted) == 2
    for line in quoted:  # every Markdown or HTML control character arrives escaped
        assert not re.search(
            r"(?<!\\)[!\[\]()<>|]", line.removeprefix("- **").removesuffix("**")
        ), line


def test_plain_text_is_unchanged_apart_from_escapes():
    assert _md_text("5 entries; verifier: ok") == "5 entries; verifier: ok"
    assert _md_text("a  b\nc") == "a b c"
