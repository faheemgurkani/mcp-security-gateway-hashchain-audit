# /// script
# requires-python = ">=3.12"
# dependencies = ["orjson", "ujson", "simplejson", "msgspec", "pydantic-core", "pysimdjson",
#                 "duckdb", "pandas", "polars"]
# ///
"""How JSON log readers disagree: the same bytes, read by 16 readers.

    uv run lab/bench/json_readers.py [--out docs/results/json-readers.json]

An audit log is written once and read by many tools: the verifier, a SIEM, a
SQLite or DuckDB query, a dashboard, a script. When two of them read the same
line differently, an attacker who can write the line chooses what each one sees.
Each construct below is one way that can happen; each reader reports what it
returns. Readers that are not installed (jq, node, ruby, perl, sqlite3) are
reported as "missing", not skipped silently.

Constructs (``field`` is the value a reader returns for key ``tool``):
- ``duplicate key``: ``{"tool":"FIRST","tool":"LAST"}``
- ``NUL shadow key``: ``{"tool\\u0000x":"SHADOW","tool":"REAL"}``, C-string keys
  may truncate at NUL and collide
- ``U+2028 / U+2029 / U+0085 raw``: one JSONL entry with the character raw inside a
  string; ``entries`` is how many entries the reader returns for the file
- ``big integer``: ``2**64+1``; the value as the reader returns it
- ``lone surrogate``: ``"\\ud800"``, accepted or refused
- ``BOM``: the line starts with U+FEFF
- ``trailing data``: ``{"tool":"A"} {"tool":"B"}`` on one line
"""

import argparse
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

BIG = 2**64 + 1
DOCS: dict[str, bytes] = {
    "duplicate key": b'{"tool":"FIRST","tool":"LAST"}',
    "NUL shadow key": b'{"tool\\u0000x":"SHADOW","tool":"REAL"}',
    "U+2028 raw": '{"tool":"a\u2028b"}\n{"tool":"c"}\n'.encode(),
    "U+2029 raw": '{"tool":"a\u2029b"}\n{"tool":"c"}\n'.encode(),
    "U+0085 raw": '{"tool":"a\u0085b"}\n{"tool":"c"}\n'.encode(),
    "big integer": f'{{"tool":{BIG}}}'.encode(),
    "lone surrogate": b'{"tool":"\\ud800"}',
    "BOM": '\ufeff{"tool":"A"}'.encode(),
    "trailing data": b'{"tool":"A"} {"tool":"B"}',
}
LINES = {"U+2028 raw", "U+2029 raw", "U+0085 raw"}  # these ask: how many entries?

Reader = Callable[[bytes, bool], str]  # (document, is_jsonl) -> result


def _show(v: object) -> str:
    if isinstance(v, str):
        return v.encode("unicode_escape").decode() or "(empty string)"
    return str(v)


def _py(loads: Callable[[bytes], object]) -> Reader:
    """A Python parser, reading JSONL by splitting on \\n (what a careful reader does)."""

    def read(doc: bytes, jsonl: bool) -> str:
        if jsonl:
            return f"{sum(1 for x in doc.split(b'\n') if x.strip() and loads(x))} entries"
        return _show(loads(doc)["tool"])  # type: ignore[index]

    return read


def _splitlines(doc: bytes, jsonl: bool) -> str:
    """Python's str.splitlines(), the most common way to read a text file's lines."""
    text = doc.decode("utf-8")
    if not jsonl:
        return _show(json.loads(text)["tool"])
    ok = 0
    for line in text.splitlines():
        try:
            json.loads(line)
            ok += 1
        except ValueError:
            pass
    return f"{ok} entries (+{len(text.splitlines()) - ok} unparseable)"


def _simdjson(doc: bytes, jsonl: bool) -> str:
    import simdjson

    p = simdjson.Parser()
    if jsonl:
        return f"{sum(1 for x in doc.split(b'\n') if x.strip() and p.parse(x))} entries"
    return _show(p.parse(doc)["tool"])


def _sqlite(doc: bytes, jsonl: bool) -> str:
    db = sqlite3.connect(":memory:")
    if jsonl:
        db.execute("create table t(line text)")
        db.executemany("insert into t values (?)", [(x,) for x in doc.decode().split("\n") if x])
        n = db.execute("select count(*) from t where json_valid(line)").fetchone()[0]
        return f"{n} entries"
    return _show(db.execute("select json_extract(?, '$.tool')", (doc.decode(),)).fetchone()[0])


def _duckdb(doc: bytes, jsonl: bool) -> str:
    import duckdb

    with tempfile.NamedTemporaryFile("wb", suffix=".jsonl", delete=False) as f:
        f.write(doc if jsonl else doc + b"\n")
    rows = duckdb.sql(
        f"select tool from read_json('{f.name}', format='newline_delimited', "
        "columns={tool: 'VARCHAR'})"
    ).fetchall()
    return f"{len(rows)} entries" if jsonl else _show(rows[0][0])


def _pandas(doc: bytes, jsonl: bool) -> str:
    import io

    import pandas as pd

    df = pd.read_json(io.BytesIO(doc if jsonl else doc + b"\n"), lines=True)
    return f"{len(df)} entries" if jsonl else _show(df["tool"][0])


def _polars(doc: bytes, jsonl: bool) -> str:
    import io

    import polars as pl

    df = pl.read_ndjson(io.BytesIO(doc if jsonl else doc + b"\n"))
    return f"{len(df)} entries" if jsonl else _show(df["tool"][0])


def _cli(argv: list[str], jsonl_argv: list[str]) -> Reader:
    def read(doc: bytes, jsonl: bool) -> str:
        if shutil.which(argv[0]) is None:
            return "missing"
        r = subprocess.run(jsonl_argv if jsonl else argv, input=doc, capture_output=True,
                           timeout=30, check=False)  # fmt: skip
        if r.returncode != 0:
            return "error"
        out = r.stdout.decode(errors="replace").strip()
        return f"{out} entries" if jsonl else " / ".join(out.split("\n"))

    return read


NODE = "let d=require('fs').readFileSync(0,'utf8');"
RUBY = "require 'json'; d=STDIN.read;"
PERL = "use JSON::PP; local $/; my $d=<STDIN>;"
NODE_COUNT = "console.log(d.split('\\n').filter(Boolean).map(JSON.parse).length)"
RUBY_COUNT = 'puts d.split("\\n").reject(&:empty?).map{|l| JSON.parse(l)}.size'


def readers() -> dict[str, Reader]:
    import msgspec
    import orjson
    import pydantic_core
    import simplejson
    import ujson

    return {
        "python json (verifier)": _py(json.loads),
        "python str.splitlines()": _splitlines,
        "orjson": _py(orjson.loads),
        "ujson": _py(ujson.loads),
        "simplejson": _py(simplejson.loads),
        "msgspec": _py(msgspec.json.decode),
        "pydantic-core": _py(pydantic_core.from_json),
        "pysimdjson": _simdjson,
        "sqlite json_extract": _sqlite,
        "duckdb read_json": _duckdb,
        "pandas read_json": _pandas,
        "polars read_ndjson": _polars,
        "jq": _cli(["jq", "-r", ".tool"], ["jq", "-s", "length"]),
        "node JSON.parse": _cli(
            ["node", "-e", NODE + "console.log(JSON.parse(d).tool)"],
            ["node", "-e", NODE + NODE_COUNT],
        ),
        "ruby JSON": _cli(
            ["ruby", "-e", RUBY + "puts JSON.parse(d)['tool']"],
            ["ruby", "-e", RUBY + RUBY_COUNT],
        ),
        "perl JSON::PP": _cli(
            ["perl", "-e", PERL + "print JSON::PP->new->decode($d)->{tool}"],
            ["perl", "-e", PERL + "print scalar(grep {length} split /\\n/, $d)"],
        ),
    }  # fmt: skip


def run() -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for name, read in readers().items():
        out[name] = {}
        for c, doc in DOCS.items():
            try:
                out[name][c] = read(doc, c in LINES)
            except Exception:  # noqa: BLE001 - a refusal is a result
                out[name][c] = "error"
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    result = {"python": sys.version.split()[0], "constructs": list(DOCS), "readers": run()}
    for name, row in result["readers"].items():
        print(f"{name:26} " + " | ".join(f"{c}: {row[c]}" for c in DOCS))
    if args.out:
        args.out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
