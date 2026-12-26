from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
audit = runpy.run_path(str(ROOT / "scripts/audit-routing.py"))


class RoutingAuditTests(unittest.TestCase):
    def test_overlap_examples(self):
        rules = ["DOMAIN-KEYWORD,ad.qq.com",
                 "AND,((DOMAIN-KEYWORD,misc),(DOMAIN-KEYWORD,fqnovel))",
                 "AND,((IP-ASN,45090,no-resolve),(DEST-PORT,25641),(PROTOCOL,TCP))"]
        matches = list(audit["overlaps"](rules, {"qq.com", "fqnovel.com", "unrelated"}))
        self.assertEqual([host for _, _, host in matches],
                         ["ad.qq.com.example", "misc.fqnovel.com.example"])

    def test_header_notices_exist(self):
        for policy in ("DIRECT", "PROXY"):
            for line in (ROOT / f"{policy}-RULE-SET.list").read_text().splitlines():
                if line.startswith("# Attribution and projection: "):
                    path = line.split(": ", 1)[1].removesuffix(".")
                    self.assertTrue((ROOT / path).is_file(), path)
