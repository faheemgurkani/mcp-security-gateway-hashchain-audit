"""Score gateways with the shared harness and write lab/results/external.json.

    uv run python -m lab.adapters.score                 # every gateway that is installed
    uv run python -m lab.adapters.score --only shugo    # one (comma-separated for several)

External gateways must be installed first (lab/adapters/README.md). Gateways under
private disclosure (D-013) are written to the git-ignored lab/results/raw/ instead.
"""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from lab.adapters.gateways import ALL, EMBARGOED
from mcp_lab.harness import score

ROOT = Path(__file__).resolve().parents[2]

PUBLIC = ROOT / "lab/results/external.json"
PRIVATE = ROOT / "lab/results/raw/external-embargoed.json"
# Attacks added in 0.4.0 (M10) found implementation flaws in third-party gateways:
# their per-gateway rows stay private until the maintainers have been told (D-013,
# D-026). Public files carry "withheld"; the rows go to the git-ignored raw/ file.
WITHHELD = {"A13", "A15", "A16"}
WITHHELD_FILE = ROOT / "lab/results/raw/external-m10-withheld.json"


def _withhold(name: str, r: dict, store: dict[str, dict]) -> dict:
    if name == "reference":
        return r
    store[name] = {**r, "results": [x for x in r["results"] if x["id"] in WITHHELD]}
    rows = [
        {**x, "outcome": "withheld", "evidence": "pending private disclosure (D-026)"}
        if x["id"] in WITHHELD
        else x
        for x in r["results"]
    ]
    return {**r, "results": rows}


def _load(p: Path) -> dict[str, dict]:
    return {g["gateway"]: g for g in json.loads(p.read_text())["gateways"]} if p.exists() else {}


def _save(p: Path, by_name: dict[str, dict]) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    order = [n for n in ALL if n in by_name]
    p.write_text(json.dumps({"gateways": [by_name[n] for n in order]}, indent=2) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default=",".join(ALL))
    a = ap.parse_args()
    public, private, withheld = _load(PUBLIC), _load(PRIVATE), _load(WITHHELD_FILE)
    for name in a.only.split(","):
        r = score(ALL[name]())
        r["run_at"] = datetime.now(UTC).isoformat(timespec="seconds")
        if name in EMBARGOED:
            private[name] = r
        else:
            public[name] = _withhold(name, r, withheld)
        public.pop(name, None) if name in EMBARGOED else None
        for x in r["results"]:
            print(f"{name:20} {x['id']:4} {x['outcome']:10} {x['evidence'][:80]}", flush=True)
    _save(PUBLIC, public)
    if private:
        _save(PRIVATE, private)
    if withheld:
        _save(WITHHELD_FILE, withheld)
    print(f"wrote {PUBLIC}" + (f" and {PRIVATE} (embargoed)" if private else ""))


if __name__ == "__main__":
    main()
