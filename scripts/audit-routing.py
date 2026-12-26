"""Report concrete keyword overlaps without changing the client's policy order."""
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PAIR = re.compile(r"AND,\(\(DOMAIN-KEYWORD,([^()]+)\),\(DOMAIN-KEYWORD,([^()]+)\)\)")


def keywords(lines):
    return {line.split(",", 1)[1] for line in lines if line.startswith("DOMAIN-KEYWORD,")}


def overlaps(reject, routing):
    for line in reject:
        pair = PAIR.fullmatch(line)
        if pair:
            terms = pair.groups()
        elif line.startswith("DOMAIN-KEYWORD,"):
            terms = (line.split(",", 1)[1],)
        else:
            continue
        for key in sorted(routing):
            for i, term in enumerate(terms):
                if key in term or term in key:
                    parts = list(terms)
                    parts[i] = max(key, term, key=len)
                    host = ".".join(parts).rstrip(".") + ".example"
                    yield key, line, host
                    break


def main():
    data = (ROOT / "REJECT-RULE-SET.list").read_bytes()
    manifest = json.loads((ROOT / "metadata/filter.json").read_text())
    budget = manifest["filter"]["result"]["rule_set_policy"]["byte_budget"]
    limit = budget["limit_bytes"]
    print(f"REJECT {len(data):,}/{limit:,} bytes, {limit-len(data):,} free, "
          f"{budget['omitted_suffixes']:,} suffixes omitted at selection")
    if len(data) > limit:
        raise SystemExit("REJECT exceeds its published byte budget")
    reject = data.decode().splitlines()
    for policy in ("DIRECT", "PROXY"):
        lines = (ROOT / f"{policy}-RULE-SET.list").read_text().splitlines()
        for key, rule, host in overlaps(reject, keywords(lines)):
            print(f"{host} matches {policy} ({key}) and REJECT ({rule})")


if __name__ == "__main__":
    main()
