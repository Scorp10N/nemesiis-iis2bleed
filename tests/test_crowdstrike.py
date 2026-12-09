#!/usr/bin/env python3
"""Check crowdstrike/ioa-rules.json patterns against their sample hits and misses.

Patterns use only features common to RE2 and PCRE. Matching is done whole-string and
case-insensitively; whether Falcon does the same is unverified (see docs/crowdstrike.md).
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def matches(rule, sample):
    return all(re.fullmatch(p, sample.get(f, ""), re.I | re.S) for f, p in rule["fields"].items())


def main():
    rules = json.loads((ROOT / "crowdstrike" / "ioa-rules.json").read_text())["rules"]
    doc = (ROOT / "docs" / "crowdstrike.md").read_text()
    failures = []
    for r in rules:
        failures += [f"{r['name']}: missed hit {s}" for s in r["hits"] if not matches(r, s)]
        failures += [f"{r['name']}: false hit {s}" for s in r["misses"] if matches(r, s)]
        failures += [f"{r['name']}: pattern for {f} not shown in docs/crowdstrike.md"
                     for f, p in r["fields"].items() if p not in doc]
        for p in r["fields"].values():
            if re.search(r"\(\?[=!<]|\\[1-9]", p):
                failures.append(f"{r['name']}: lookaround or backreference in {p}")
    print("\n".join(failures) if failures else f"OK: {len(rules)} IOA rules")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
