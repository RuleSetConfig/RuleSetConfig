#!/usr/bin/env python3
"""Verify committed pairs and manifests, or recompile proxy/direct domain sets."""

import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from iana_direct import verify_direct_snapshot
from iana_proxy import verify_proxy_snapshot
from filter_patterns import (wildcard_regex, covering_domain_entry, covering_suffix,
                             wildcard_covering_suffix, read_pattern_rules, parse_keyword_and, ASN_RULES, SURGE_ONLY_KINDS)
from filter_ips import collapse_ip_rules, read_ip_rules
from filter_domains import read_domain_rules
from filter_optimizer import PatternCoverage, optimize_filter, read_optional_patterns
from filter_exclusions import DEFAULT_DOMAIN_EXCLUSIONS, read_domain_exclusions, check_domain_exclusions
from rule_sorting import check_ruleset_order, domain_sort_key
from scope_compaction import expand_text, compact_text, inventory_digest, records as scope_records
from domain_keywords import (KEYWORD_SOURCE, IMPORT_SOURCE, covering_keyword, covering_domain_or_keyword,
                             read_inline_keywords, read_companion_suffixes, read_companion_domains, read_companion_processes)
from ip_rulesets import read_networks, subtract
from ruleset_format import RULE_SET_VERSION, compile_ruleset

TLD_SETS = ("PROXY-DOMAIN-SET", "DIRECT-DOMAIN-SET")
FILTER_SOURCE_ROLES = {
    "filter_1.txt": "rule-set-and-ips",
    "filter_2.txt": "rule-set-and-ips",
    "filter_5.txt": "domains-patterns-only",
    "filter_34.txt": "selection-support-only",
    "filter_27.txt": "selection-support-only",
    "filter_53.txt": "domains-patterns-only",
    "filter_59.txt": "domains-patterns-only",
}


REPOSITORY_SETS = {
    f"{policy}-{kind}" for policy in ("REJECT", "PROXY", "DIRECT")
    for kind in ("DOMAIN-SET", "RULE-SET", "IP-SET")
}
MANIFEST_CONTRACTS = {
    "filter": {
        "sets": {"REJECT-DOMAIN-SET", "REJECT-RULE-SET", "REJECT-IP-SET"},
        "sources": {"filter_1", "filter_2", "filter_5", "filter_27", "filter_34", "filter_53", "filter_59",
                    "filter_selection", "reject_rule_set_policy",
                    "filter_optimizer", "glob_optimizer", "scope_compactor", "reject_domain_exclusions",
                    "reject_domain_extra", "reject_domain_set_policy", "reject_ip_extra", "reject_ip_exclusions", "reject_ip_notice",
                    "filter_patterns", "rule_sorting", "merge_filter", "filter_imports",
                    "reject_upstream_notice", "traffic_brand_priority",
                    "reject_app_scope", "filter_scope", "write_manifest"},
        "repository": {
            "reject_app_scope": "source/reject-app-scope.json",
            "traffic_brand_priority": "source/traffic-brand-priority.json",
            "filter_scope": "scripts/filter_scope.py",
            "filter_selection": "scripts/filter_selection.py",
            "reject_rule_set_policy": "source/reject-rule-set.list",
            "write_manifest": "scripts/write-manifest.py",
            "filter_patterns": "scripts/filter_patterns.py",
            "rule_sorting": "scripts/rule_sorting.py",
            "merge_filter": "scripts/merge-filter.py",
            "filter_imports": "scripts/filter_imports.py",
            "reject_upstream_notice": "source/reject-upstream-NOTICE.md",
            "filter_optimizer": "scripts/filter_optimizer.py",
            "glob_optimizer": "scripts/glob_optimizer.py",
            "scope_compactor": "scripts/scope_compaction.py",
            "reject_domain_exclusions": "source/reject-domain-exclusions.list",
            "reject_domain_extra": "source/reject-domain-extra.list",
            "reject_domain_set_policy": "source/reject-domain-set.list",
            "reject_ip_extra": "source/reject-ip-extra.list",
            "reject_ip_exclusions": "source/reject-ip-exclusions.list",
            "reject_ip_notice": "source/reject-ip-NOTICE.md",
        },
    },
    "tld": {
        "sets": {"PROXY-DOMAIN-SET", "DIRECT-DOMAIN-SET"},
        "sources": {"iana", "proxy_tld_policy", "iana_selector",
                    "iana_direct_selector", "inline_keywords"},
        "repository": {"proxy_tld_policy": "source/proxy-tld-policy.json",
                       "iana_selector": "scripts/iana_proxy.py",
                       "iana_direct_selector": "scripts/iana_direct.py",
                       "inline_keywords": KEYWORD_SOURCE},
    },
    "keywords": {
        "sets": {"PROXY-RULE-SET", "DIRECT-RULE-SET"},
        "sources": {"domain_keywords", "import_policy", "import_selector", "upstream_licence",
                    "upstream_proxy", "upstream_direct", "upstream_community",
                    "rust_core", "rust_manifest", "rust_lock", "rust_bridge",
                    "companion_refresh", "routing_builder", "domain_policy",
                    "direct_refinement", "scope_compactor", "glob_optimizer",
                    "reject_app_scope", "filter_scope", "traffic_brand_priority",
                    "proxy_domain_set", "direct_domain_set", "reject_domain_set", "reject_rule_set"},
        "repository": {"domain_keywords": KEYWORD_SOURCE, "import_policy": IMPORT_SOURCE,
                       "import_selector": "scripts/import-companion-domains.py",
                       "upstream_licence": "source/companion-upstream-LICENSE.txt",
                       "rust_core": "rust/ruleset-core/src/main.rs",
                       "rust_manifest": "rust/ruleset-core/Cargo.toml",
                       "rust_lock": "rust/ruleset-core/Cargo.lock",
                       "rust_bridge": "scripts/rust_core.py",
                       "companion_refresh": "scripts/refresh-companions.py",
                       "routing_builder": "scripts/build-keyword-sets.py",
                       "domain_policy": "scripts/domain_keywords.py",
                       "direct_refinement": "scripts/direct_refinement.py",
                       "scope_compactor": "scripts/scope_compaction.py",
                       "reject_app_scope": "source/reject-app-scope.json",
                       "traffic_brand_priority": "source/traffic-brand-priority.json",
                       "filter_scope": "scripts/filter_scope.py",
                       "glob_optimizer": "scripts/glob_optimizer.py",
                       "proxy_domain_set": "PROXY-DOMAIN-SET.list",
                       "direct_domain_set": "DIRECT-DOMAIN-SET.list",
                       "reject_domain_set": "REJECT-DOMAIN-SET.list",
                       "reject_rule_set": "REJECT-RULE-SET.list"},
    },
    "direct-ip": {
        "sets": {"DIRECT-IP-SET"}, "sources": {"apnic", "apnic_md5"}, "repository": {},
    },
    "proxy-ip": {
        "sets": {"PROXY-IP-SET"},
        "sources": {"google", "google-cloud", "microsoft365", "meta", "curated", "direct_ip"},
        "repository": {"curated": "source/proxy-ip-extra.list", "direct_ip": "DIRECT-IP-SET.list"},
    },
}


def fail(message):
    print(f"error: {message}", file=sys.stderr)
    sys.exit(1)


def verify_tld_set(path):
    """Validate suffixes and exact hosts in the two Surge DOMAIN-SET files."""
    seen = set()
    entries = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        entry = line.strip()
        if not entry or entry.startswith(("#", "//")):
            continue
        domain = entry[1:] if entry.startswith(".") else entry
        if (not domain or len(domain) > 253
                or (not entry.startswith(".") and "." not in domain)
                or not all(
                    re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in domain.split(".")
                )):
            fail(f"{path}:{number}: expected a DOMAIN-SET suffix (.cn, .example.com) or exact host (example.com)")
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            pass
        else:
            fail(f"{path}:{number}: IP addresses are not DOMAIN-SET entries")
        if entry in seen:
            fail(f"{path}:{number}: duplicate domain entry {entry}")
        seen.add(entry)
        entries.append(entry)
    if not seen:
        fail(f"{path}: empty domain set")
    print(f"{path}: {len(seen)} Surge domain entries verified")
    return entries


def verify_domain_set_parent_pruning(path, entries):
    """Reject manual entries already covered by another suffix in the same set."""
    suffixes = {entry[1:] for entry in entries if entry.startswith(".")}
    redundant = []
    for entry in entries:
        domain = entry[1:] if entry.startswith(".") else entry
        parent = covering_suffix(domain, suffixes, include_self=not entry.startswith("."))
        if parent:
            redundant.append(f"{entry} covered by .{parent}")
    if redundant:
        fail(f"{path}: {len(redundant)} parent-covered domain entries remain: "
             + "; ".join(redundant[:5]))
    print(f"{path}: parent-pruning verified: no covered domain entries")
    return 0


def verify_domain_set_keyword_pruning(path, entries, keywords):
    redundant = [(entry, covering_keyword(entry, keywords)) for entry in entries
                 if covering_keyword(entry, keywords)]
    if redundant:
        fail(f"{path}: {len(redundant)} entries already covered by same-policy inline keywords: "
             + "; ".join(f"{entry} covered by {word}" for entry, word in redundant[:5]))
    print(f"{path}: inline keyword pruning verified")
    return 0


def verify_domain_set_proxy_pruning(proxy_entries, direct_entries, proxy_keywords=()):
    """Reject direct scopes already covered by the earlier proxy companions."""
    suffixes = {entry[1:] for entry in proxy_entries if entry.startswith(".")}
    exact = {entry for entry in proxy_entries if not entry.startswith(".")}
    redundant = [
        (entry, covering)
        for entry in direct_entries
        if (covering := covering_domain_or_keyword(entry, suffixes, exact, proxy_keywords)) is not None
    ]
    if redundant:
        fail(f"DIRECT-DOMAIN-SET.list: {len(redundant)} entries fully covered by earlier PROXY companions: "
             + "; ".join(f"{entry} covered by {covering}" for entry, covering in redundant[:5]))
    print("cross-set pruning verified: no direct scopes fully covered by earlier proxy companions")
    return 0


def ranges(cidrs):
    """CIDRs -> the disjoint ranges they cover, keyed by address family."""
    intervals = {4: [], 6: []}
    for cidr in cidrs:
        net = ipaddress.ip_network(cidr, strict=False)
        intervals[net.version].append((int(net.network_address), int(net.broadcast_address)))
    out = {}
    for version, items in intervals.items():
        items.sort()
        acc = []
        for start, end in items:
            if acc and start <= acc[-1][1] + 1:
                acc[-1] = (acc[-1][0], max(acc[-1][1], end))
            else:
                acc.append((start, end))
        out[version] = acc
    return out


def parse_cidr(value):
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        fail(f"invalid CIDR in the list: {value}")


def parse_list(path):
    """Surge rule lines -> {"kind": {values}}."""
    out = {"domain_suffix": set(), "domain": set(), "domain_keyword": set(), "domain_regex": set(),
           "ip_cidr": set(), "logical_and": [], "protocol": set(), "user_agent": set(), "asn_and": set(), "process_name": set()}
    with open(path, encoding="utf-8", errors="ignore") as f:
        for number, line in enumerate(expand_text(f.read()).splitlines(), 1):
            s = line.strip()
            if not s or s.startswith(("#", "//")):
                continue
            upper = s.upper()
            if s in ASN_RULES:
                if Path(path).name != "REJECT-RULE-SET.list":
                    fail(f"{path}:{number}: unexpected ASN rule")
                out["asn_and"].add(s)
            elif upper.startswith("AND,("):
                try:
                    keys = parse_keyword_and(s)
                except ValueError as error:
                    fail(f"{path}:{number}: {error}")
                if keys not in out["logical_and"]:
                    out["logical_and"].append(keys)
            elif s == "USER-AGENT,ttplayer*":
                out["user_agent"].add("ttplayer*")
            elif upper.startswith("USER-AGENT,"):
                fail(f"{path}:{number}: unreviewed Surge-only User-Agent rule")
            elif upper == "PROTOCOL,STUN":
                out["protocol"].add("stun")
            elif upper.startswith("IP-CIDR6,") or upper.startswith("IP-CIDR,"):
                out["ip_cidr"].add(parse_cidr(s.split(",", 1)[1]))
            elif s.startswith("."):
                # Domain set style: ".example.com" covers example.com and its subdomains.
                out["domain_suffix"].add(s[1:].strip(".").lower())
            elif "," not in s:
                out["domain"].add(s.lower())
            else:
                kind, value = s.split(",", 1)
                kind, value = kind.strip().upper(), value.strip()
                if kind != "PROCESS-NAME":
                    value = value.lower()
                if kind == "DOMAIN":
                    out["domain"].add(value)
                elif kind == "DOMAIN-SUFFIX":
                    out["domain_suffix"].add(value)
                elif kind == "DOMAIN-KEYWORD":
                    out["domain_keyword"].add(value)
                elif kind == "PROCESS-NAME":
                    out["process_name"].add(value)
                elif kind == "DOMAIN-WILDCARD":
                    out["domain_regex"].add(wildcard_regex(value))
                elif kind == "IP-CIDR" or kind == "IP-CIDR6":
                    out["ip_cidr"].add(parse_cidr(value))
                else:
                    fail(f"{path}:{number}: unsupported rule type {kind}")
    return out


def verify_filter_parent_pruning(root):
    """Reject child domains and globs already covered by a filter suffix."""
    domain_path = root / "REJECT-DOMAIN-SET.list"
    rule_path = root / "REJECT-RULE-SET.list"
    if not domain_path.is_file() or not rule_path.is_file():
        fail("filter parent-pruning check requires both reject domain and rule lists")
    domains = parse_list(domain_path)
    rule_domains = parse_list(rule_path)
    for kind in ("domain_suffix", "domain"):
        if domains[kind] & rule_domains[kind]:
            fail("duplicate hostname scopes across REJECT companions")
    suffixes = domains["domain_suffix"] | rule_domains["domain_suffix"]
    redundant = []
    for domain in sorted(suffixes):
        parent = covering_suffix(domain, suffixes, include_self=False)
        if parent:
            redundant.append(f".{domain} covered by .{parent}")
    for domain in sorted(domains["domain"] | rule_domains["domain"]):
        parent = covering_suffix(domain, suffixes)
        if parent:
            redundant.append(f"{domain} covered by .{parent}")
    for number, raw in enumerate(expand_text(rule_path.read_text(encoding="utf-8")).splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", "//")):
            continue
        kind, value = (part.strip() for part in line.split(",", 1))
        value = value.lower()
        if kind.upper() == "DOMAIN-WILDCARD":
            parent = wildcard_covering_suffix(value, suffixes)
        else:
            continue
        if parent:
            redundant.append(f"{rule_path.name}:{number}: {line} covered by .{parent}")
    if redundant:
        fail(f"{len(redundant)} parent-covered filter rules remain: " + "; ".join(redundant[:5]))
    exclusion_path = root / "source/reject-domain-exclusions.list"
    if not exclusion_path.is_file():
        exclusion_path = DEFAULT_DOMAIN_EXCLUSIONS
    pattern_rules = parse_list(rule_path)
    patterns = [(kind, value) for kind in ("domain_keyword", "domain_regex", "logical_and")
                for value in pattern_rules[kind]]
    try:
        check_domain_exclusions(read_domain_exclusions(exclusion_path),
                                suffixes | pattern_rules["domain_suffix"],
                                domains["domain"] | pattern_rules["domain"], patterns)
    except ValueError as error:
        fail(str(error))
    print("manual domain exclusions verified: no remaining block coverage")
    print("filter parent-pruning verified: no covered child domains or wildcard rules")
    return 0


def verify_filter_optimization(root):
    """Reject reintroduced cross-set redundancy and noncanonical glob unions."""
    suffixes, exact = read_domain_rules(root / "REJECT-DOMAIN-SET.list")
    rule_domains = parse_list(root / "REJECT-RULE-SET.list")
    suffixes |= rule_domains["domain_suffix"]
    exact |= rule_domains["domain"]
    patterns = read_optional_patterns(root / "REJECT-RULE-SET.list")
    optimized_s, optimized_e, optimized_p, audit = optimize_filter(suffixes, exact, patterns)
    if (suffixes, exact, patterns) != (optimized_s, optimized_e, optimized_p):
        fail("filter sets are not at the equivalent-optimisation fixed point: "
             + json.dumps(audit["summary"], sort_keys=True))
    for name in ("DIRECT-RULE-SET", "PROXY-RULE-SET", "REJECT-RULE-SET"):
        path = Path(root) / (name + ".list")
        if path.is_file():
            text = path.read_text()
            if expand_text(text) != text:
                # Reconstruction is a complete-inventory proof, not sampled coverage.
                no_domain = not any(line.startswith("DOMAIN,") for line in text.splitlines())
                if compact_text(text, direct=name == "DIRECT-RULE-SET",
                                no_domain=no_domain)[0] != text:
                    fail(f"{name}: scope compaction is not canonical")
    print("filter equivalent-optimisation verified: companion sets are at a fixed point")
    return 0


def verify_supplemental_domains(root):
    """Enforce the maintained domain set, or legacy supplementary coverage."""
    fixed = root / "source/reject-domain-set.list"
    if fixed.is_file():
        try:
            suffix, exact = read_domain_rules(fixed)
        except ValueError as error:
            fail(str(error))
        actual = parse_list(root / "REJECT-DOMAIN-SET.list")
        if (not suffix and not exact) or (actual["domain_suffix"], actual["domain"]) != (suffix, exact):
            fail("REJECT-DOMAIN-SET differs from its maintained source-only policy")
        print(f"source-only rejection domain set verified: {len(suffix) + len(exact)} entries")
        return 0
    source = root / "source/reject-domain-extra.list"
    if not source.is_file():
        return 0
    try:
        suffix, exact = read_domain_rules(source)
    except ValueError as error:
        fail(str(error))
    actual = parse_list(root / "REJECT-DOMAIN-SET.list")
    expected = {"." + domain for domain in suffix} | exact
    coverage = PatternCoverage(read_optional_patterns(root / "REJECT-RULE-SET.list"))
    for entry in sorted(expected):
        if (covering_domain_entry(entry, actual["domain_suffix"], actual["domain"]) is None
                and coverage.domain_proof(entry) is None):
            fail(f"supplementary domain coverage missing: {entry}")
    print(f"supplementary domain rules verified: {len(expected)} entries")
    return 0


def verify_supplemental_patterns(root):
    """Keep supplementary keywords and wildcard coverage in generated outputs."""
    source = root / "source/reject-rule-set.list"
    maintained = source.is_file()
    if not maintained:
        source = root / "source/reject-rule-extra.list"
    if not source.is_file():
        return 0
    try:
        expected = read_pattern_rules(source)
    except ValueError as error:
        fail(str(error))
    from brand_scope import optional
    brand_scope = optional(root)
    if brand_scope and not maintained:
        expected = brand_scope.filter(expected)
    domain_scopes = parse_list(root / "REJECT-DOMAIN-SET.list")
    rule_scopes = parse_list(root / "REJECT-RULE-SET.list")
    suffixes = domain_scopes["domain_suffix"] | rule_scopes["domain_suffix"]
    exact = domain_scopes["domain"] | rule_scopes["domain"]
    coverage = PatternCoverage(read_optional_patterns(root / "REJECT-RULE-SET.list"))
    for kind, value in sorted(expected):
        if kind == "domain":
            covered = (value in exact or covering_suffix(value, suffixes) is not None
                       or coverage.domain_proof(value) is not None)
        elif kind == "domain_suffix":
            covered = covering_suffix(value, suffixes) is not None or coverage.domain_proof("." + value)
        else:
            covered = coverage.covers_pattern(kind, value, suffixes)
        if not covered:
            fail(f"supplementary pattern coverage missing: {kind},{value}")
    print(f"supplementary pattern rules verified: {len(expected)} entries")
    return 0


def verify_keyword_sets(root):
    source = root / KEYWORD_SOURCE
    if not source.is_file():
        return 0
    for policy, words in read_inline_keywords(root).items():
        path = root / (policy.upper() + "-RULE-SET.list")
        if not path.is_file():
            fail(f"missing companion keyword rule set: {path.name}")
        actual = parse_list(path)
        suffixes = set(read_companion_suffixes(root)[policy])
        domains = set(read_companion_domains(root)[policy])
        processes = set(read_companion_processes(root)[policy])
        if (actual["domain_keyword"] != set(words) or actual["domain_suffix"] != suffixes or actual["domain"] != domains
                or actual["process_name"] != processes
                or any(values for kind, values in actual.items()
                       if kind not in {"domain_keyword", "domain_suffix", "domain", "process_name"})):
            fail(f"{path}: companion coverage differs from {KEYWORD_SOURCE}")
        print(f"{path}: {len(words)} keywords, {len(suffixes)} suffixes, {len(domains)} exact hosts and {len(processes)} processes verified")
    return 0


def verify_supplemental_ips(root):
    """Keep supplementary address coverage in the generated IP rule set."""
    source = root / "source/reject-ip-extra.list"
    if not source.is_file():
        return 0
    expected = read_ip_rules(source)
    actual = [ipaddress.ip_network(cidr) for _, cidr in
              collapse_ip_rules(read_ip_rules(root / "REJECT-IP-SET.list"))]
    exclusion_path = root / "source/reject-ip-exclusions.list"
    if exclusion_path.is_file():
        exclusions = read_networks(exclusion_path)
        if any(net.version == excluded.version and net.overlaps(excluded)
               for net in actual for excluded in exclusions):
            fail("reviewed destination IP exclusion is blocked")
        expected = {("ip_cidr", str(net)) for net in subtract(
            [ipaddress.ip_network(cidr) for _, cidr in expected], exclusions)}
    for _, cidr in sorted(expected):
        network = ipaddress.ip_network(cidr)
        if not any(network.version == covered.version and network.subnet_of(covered)
                   for covered in actual):
            fail(f"supplementary IP coverage missing: {cidr}")
    print(f"supplementary IP rules verified: {len(expected)} entries")
    return 0


def verify_canonical_ip_set(root, name):
    path = root / (name + ".list")
    if not path.is_file():
        return 0
    try:
        rules = read_ip_rules(path)
    except ValueError as error:
        fail(str(error))
    rows = [line for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith(("#", "//"))]
    if len(rows) != len(rules) or rules != collapse_ip_rules(rules):
        fail(f"{path}: duplicate, overlapping or adjacent unmerged IP ranges remain")
    if {ipaddress.ip_network(cidr).version for _, cidr in rules} != {4, 6}:
        fail(f"{path}: both IPv4 and IPv6 are required")
    print(f"{path}: {len(rules)} canonical IPv4/IPv6 IP rules verified")
    return 0


def verify_direct_ip_set(root):
    return verify_canonical_ip_set(root, "DIRECT-IP-SET")


def verify_proxy_ip_set(root):
    if not (root / "PROXY-IP-SET.list").is_file():
        return 0
    verify_canonical_ip_set(root, "PROXY-IP-SET")
    try:
        actual = read_networks(root / "PROXY-IP-SET.list")
        expected = read_networks(root / "source/proxy-ip-extra.list")
        if subtract(expected, actual):
            fail("PROXY-IP-SET is missing curated proxy IP coverage")
    except ValueError as error:
        fail(str(error))
    print("proxy IP coverage verified: all curated destination ranges retained")
    return 0


def walk_decompiled(doc, collector):
    for rule in doc.get("rules", []):
        if rule.get("type") == "logical":
            if rule.get("mode") != "and" or set(rule) - {"type", "mode", "rules"}:
                fail("only positive 'and' logical rules are supported")
            keys = []
            for sub in rule.get("rules", []):
                values = sub.get("domain_keyword")
                if values is None or set(sub) != {"domain_keyword"}:
                    fail("only positive DOMAIN-KEYWORD is supported inside AND")
                if isinstance(values, str):
                    values = [values]
                if len(values) != 1:
                    fail("each AND term must contain exactly one keyword")
                keys.extend(v.lower() for v in values)
            collector["logical_and"].append(tuple(keys))
            continue
        for key, values in rule.items():
            if key not in ("domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "process_name"):
                fail(f"unsupported field in the compiled rule set: {key}")
            if isinstance(values, str):
                values = [values]
            if key == "ip_cidr":
                collector["ip_cidr"].update(parse_cidr(v) for v in values)
            elif key in ("domain_regex", "process_name"):
                collector[key].update(values)
            else:
                collector[key].update(v.lower() for v in values)


def verify(list_path, decompiled_path):
    listed = parse_list(list_path)
    with open(decompiled_path, encoding="utf-8") as f:
        doc = json.load(f)
    if doc.get("version") != RULE_SET_VERSION:
        print(f"error: {decompiled_path}: expected rule-set format version {RULE_SET_VERSION}, "
              f"got {doc.get('version')!r}", file=sys.stderr)
        return 1
    compiled = {"domain_suffix": set(), "domain": set(), "domain_keyword": set(), "domain_regex": set(),
                "ip_cidr": set(), "logical_and": [], "protocol": set(), "user_agent": set(), "asn_and": set(), "process_name": set()}
    walk_decompiled(doc, compiled)

    problems = []
    if listed["protocol"]:
        if Path(list_path).name != "REJECT-RULE-SET.list" or listed["protocol"] != {"stun"}:
            problems.append("unreviewed Surge-only protocol rule")
        else:
            print(f"{list_path}: Surge-only PROTOCOL,STUN requires a separate sing-box route rule")
    if listed["user_agent"]:
        if Path(list_path).name != "REJECT-RULE-SET.list" or listed["user_agent"] != {"ttplayer*"}:
            problems.append("unreviewed Surge-only User-Agent rule")
        else:
            print(f"{list_path}: Surge-only USER-AGENT,ttplayer* is not representable in SRS")
    for kind in ("domain_suffix", "domain", "domain_keyword", "domain_regex", "process_name"):
        only_list = sorted(listed[kind] - compiled[kind])
        only_srs = sorted(compiled[kind] - listed[kind])
        if only_list or only_srs:
            problems.append(f"{kind}: only in the list {only_list[:5]}, only in the .srs {only_srs[:5]}")
    # The order of the keywords inside an AND rule does not matter.
    listed_and = {tuple(sorted(keys)) for keys in listed["logical_and"]}
    compiled_and = {tuple(sorted(keys)) for keys in compiled["logical_and"]}
    if listed_and != compiled_and:
        problems.append(f"logical_and: only in the list {sorted(listed_and - compiled_and)}, "
                        f"only in the .srs {sorted(compiled_and - listed_and)}")
    if listed["ip_cidr"] or compiled["ip_cidr"]:
        if ranges(listed["ip_cidr"]) != ranges(compiled["ip_cidr"]):
            problems.append("ip_cidr: the covered address space differs")
    if problems:
        for problem in problems:
            print(f"error: {list_path}: {problem}", file=sys.stderr)
        return 1
    total = sum(len(v) for key, v in listed.items() if key not in SURGE_ONLY_KINDS)
    published = len(scope_records(Path(list_path).read_text()))
    print(f"{list_path}: {published} entries / {total} equivalent conditions match the compiled rule set")
    return 0


def verify_repository_contract(root):
    """Require the complete public release before checking individual fingerprints."""
    root = Path(root)
    for extension in ("list", "srs"):
        actual = {path.stem for path in root.glob("*." + extension)}
        if actual != REPOSITORY_SETS:
            fail(f"repository {extension} contract differs: missing={sorted(REPOSITORY_SETS - actual)}, "
                 f"unexpected={sorted(actual - REPOSITORY_SETS)}")
    actual = {path.stem for path in (root / "metadata").glob("*.json")}
    expected = set(MANIFEST_CONTRACTS)
    if actual != expected:
        fail(f"repository manifest contract differs: missing={sorted(expected - actual)}, "
             f"unexpected={sorted(actual - expected)}")
    for name, contract in MANIFEST_CONTRACTS.items():
        path = root / "metadata" / (name + ".json")
        document = json.loads(path.read_text(encoding="utf-8"))
        if (not isinstance(document, dict) or type(document.get("schema")) is not int
                or document.get("schema") != 1 or document.get("name") != name):
            fail(f"{path.name}: manifest identity differs from its filename")
        outputs = document.get("outputs")
        required = {item + extension for item in contract["sets"] for extension in (".list", ".srs")}
        if not isinstance(outputs, dict) or set(outputs) != required:
            fail(f"{path.name}: output contract differs from the published pairs")
        if name == "filter":
            roles = document.get("filter", {}).get("result", {}).get("source_roles")
            if roles != FILTER_SOURCE_ROLES:
                fail(f"{path.name}: upstream source roles differ from the reviewed policy")
            scope = document.get("filter", {}).get("result", {}).get("application_scope")
            fingerprint = document.get("sources", {}).get("reject_app_scope", {}).get("sha256")
            if (not isinstance(scope, dict) or scope.get("schema") != 1
                    or scope.get("policy_sha256") != fingerprint
                    or scope.get("manual_supplements") != "preserved"
                    or scope.get("frequency_evidence") != "not-measured"):
                fail(f"{path.name}: application scope differs from the reviewed policy")
        sources = document.get("sources")
        if not isinstance(sources, dict) or not contract["sources"] <= set(sources):
            fail(f"{path.name}: required source fingerprints are missing")
        for key, relative in contract["repository"].items():
            fingerprint = sources[key]
            if not isinstance(fingerprint, dict) or fingerprint.get("url") != "repository:" + relative:
                fail(f"{path.name}: repository source identity differs: {key}")
        for key, fingerprint in [*(outputs.items()), *(sources.items())]:
            if (not isinstance(fingerprint, dict)
                    or type(fingerprint.get("bytes")) is not int or fingerprint["bytes"] < 0
                    or not isinstance(fingerprint.get("sha256"), str)
                    or re.fullmatch(r"[0-9a-f]{64}", fingerprint["sha256"]) is None):
                fail(f"{path.name}: incomplete fingerprint: {key}")
        for key, fingerprint in sources.items():
            url = fingerprint.get("url")
            if not isinstance(url, str) or not url.startswith(("https://", "repository:")):
                fail(f"{path.name}: source URL is missing or unsupported: {key}")
        generator = document.get("generator")
        if (not isinstance(generator, dict) or not isinstance(generator.get("sing_box"), str)
                or not generator["sing_box"]):
            fail(f"{path.name}: compiler identity is missing")
    print("repository contract verified: nine pairs and five complete provenance manifests")
    return 0


def verify_manifests(root):
    manifests = sorted((root / "metadata").glob("*.json"))
    for manifest in manifests:
        document = json.loads(manifest.read_text(encoding="utf-8"))
        if document.get("schema") != 1:
            sys.exit(f"error: unsupported manifest schema in {manifest}")
        for name, expected in document.get("sources", {}).items():
            url = expected.get("url", "")
            if not url.startswith("repository:"):
                continue
            relative = url[len("repository:"):]
            path = (root / relative).resolve()
            if not path.is_relative_to(root.resolve()) or not path.is_file():
                sys.exit(f"error: invalid repository source in {manifest}: {relative}")
            data = path.read_bytes()
            if (len(data) != expected.get("bytes")
                    or hashlib.sha256(data).hexdigest() != expected.get("sha256")):
                sys.exit(f"error: repository source does not match {manifest}: {name}")
        for relative, expected in document.get("outputs", {}).items():
            path = root / relative
            if not path.is_file():
                sys.exit(f"error: manifest output does not exist: {relative}")
            data = path.read_bytes()
            actual_hash = hashlib.sha256(data).hexdigest()
            if len(data) != expected.get("bytes") or actual_hash != expected.get("sha256"):
                sys.exit(f"error: output does not match {manifest}: {relative}")
        if document.get("name") == "filter":
            scope_path = root / "source/reject-app-scope.json"
            scope = document.get("filter", {}).get("result", {}).get("application_scope")
            if scope_path.is_file() or scope is not None:
                from filter_scope import AppScope
                try:
                    app_scope = AppScope(scope_path)
                    expected_scope = app_scope.identity()
                except (OSError, ValueError, KeyError, TypeError) as error:
                    fail(f"invalid application scope in {manifest}: {error}")
                if scope != expected_scope:
                    fail(f"application scope does not match {manifest}")
                if (app_scope.functional_exact_hosts and (root / "REJECT-DOMAIN-SET.list").is_file()
                        and (root / "REJECT-RULE-SET.list").is_file()):
                    domains = parse_list(root / "REJECT-DOMAIN-SET.list")
                    rules = parse_list(root / "REJECT-RULE-SET.list")
                    suffixes = domains["domain_suffix"] | rules["domain_suffix"]
                    exact = domains["domain"] | rules["domain"]
                    patterns = PatternCoverage(read_optional_patterns(root / "REJECT-RULE-SET.list"))
                    unsafe = [h for h in sorted(app_scope.functional_exact_hosts)
                              if h in exact or covering_suffix(h, suffixes) or patterns.domain_proof(h)]
                    if unsafe:
                        fail("reviewed functional service hosts are blocked: " + ", ".join(unsafe))
        domain_set_source = root / "source/reject-domain-set.list"
        if document.get("name") == "filter" and domain_set_source.is_file():
            policy = document.get("filter", {}).get("result", {}).get("domain_set_policy", {})
            if (policy.get("mode") != "source-only"
                    or policy.get("source") != domain_set_source.name
                    or policy.get("policy_sha256") != hashlib.sha256(domain_set_source.read_bytes()).hexdigest()
                    or policy.get("omitted_base_migration") != "disabled"):
                fail("source-only domain policy does not match its provenance manifest")
        if document.get("name") == "filter" and (root / "REJECT-RULE-SET.list").is_file():
            listed = parse_list(root / "REJECT-RULE-SET.list")
            selection_path = root / "source/reject-rule-selection.json"
            summary = document.get("filter", {}).get("result", {}).get("rule_selection")
            maintained = root / "source/reject-rule-set.list"
            if maintained.is_file():
                from filter_patterns import pattern_source_lines
                rows = scope_records(expand_text((root / "REJECT-RULE-SET.list").read_text()))
                result = document.get("filter", {}).get("result", {})
                policy = result.get("rule_set_policy", {})
                if (policy.get("source") != maintained.name
                        or policy.get("policy_sha256") != hashlib.sha256(maintained.read_bytes()).hexdigest()
                        or summary is not None):
                    fail("rejection rule policy does not match its maintained source")
                if policy.get("mode") == "maintained-and-upstream":
                    if (root / "REJECT-RULE-SET.list").stat().st_size > 1024 * 1024:
                        fail("REJECT-RULE-SET.list exceeds 1 MiB")
                    feeds = sorted(name for name, role in FILTER_SOURCE_ROLES.items()
                                   if role == "rule-set-and-ips")
                    if (policy.get("upstream_rule_imports") != feeds
                            or policy.get("inventory_sha256") != inventory_digest(rows)
                            or len(rows) != len(set(rows))
                            or len(rows) != result.get("partitions", {}).get("REJECT-RULE-SET")
                            or listed["ip_cidr"] or listed["process_name"]):
                        fail("upstream rejection rule inventory does not match its manifest")
                    print(f"maintained and upstream rejection rules verified: {len(rows)} entries")
                else:
                    expected = pattern_source_lines(maintained)
                    if (set(rows) != expected or len(rows) != len(expected)
                            or policy.get("mode") != "source-only"
                            or policy.get("upstream_rule_imports") != "disabled"):
                        fail("source-only rejection rules do not match their maintained source and manifest")
                    print(f"source-only rejection rules verified: {len(rows)} entries")
            elif selection_path.is_file() or summary is not None:
                from filter_selection import RuleSelection, selection_digest
                policy = RuleSelection(selection_path)
                additions = {(kind, host) for kind in ("domain_suffix", "domain") for host in listed[kind]}
                rows = [line.strip() for line in expand_text((root / "REJECT-RULE-SET.list").read_text()).splitlines()
                        if line.strip() and not line.lstrip().startswith(("#", "//"))]
                count = len(rows)
                if (not isinstance(summary, dict)
                        or any(summary.get(k) != v for k, v in policy.identity().items())
                        or (policy.target is not None and count != policy.target) or listed["ip_cidr"]
                        or sum(len(values) for values in listed.values()) != count
                        or summary.get("selected_rules") != len(additions)
                        or summary.get("preserved_rules") != count - len(additions)
                        or summary.get("selection_sha256") != selection_digest(additions)):
                    fail("bounded reject rule selection does not match its policy or manifest")
                print(f"reviewed reject rule selection verified: {count} entries")
            expected = sorted(list(listed["asn_and"]) + ["PROTOCOL," + value.upper() for value in listed["protocol"]] +
                              ["USER-AGENT," + value for value in listed["user_agent"]])
            audit = document.get("filter", {})
            if audit.get("surge_only", []) != expected or audit.get("result", {}).get("surge_only", []) != expected:
                sys.exit(f"error: Surge-only exceptions do not match {manifest}")
        print(f"verified output hashes in {manifest.relative_to(root)}")


def compile_tld_sets(root, output_dir, sing_box):
    """Compile and round-trip both domain lists before copying any binary output."""
    with tempfile.TemporaryDirectory(prefix="tld-build-") as temp:
        candidate = Path(temp)
        domain_entries = {}
        for name in TLD_SETS:
            list_path = root / f"{name}.list"
            entries = verify_tld_set(list_path)
            verify_domain_set_parent_pruning(list_path, entries)
            entries = sorted(entries, key=domain_sort_key)
            domain_entries[name] = entries
            source = candidate / f"{name}.json"
            rule = {}
            suffixes = [entry[1:] for entry in entries if entry.startswith(".")]
            exact = [entry for entry in entries if not entry.startswith(".")]
            if suffixes:
                rule["domain_suffix"] = suffixes
            if exact:
                rule["domain"] = exact
            source.write_text(json.dumps({"version": RULE_SET_VERSION, "rules": [rule]},
                                         separators=(",", ":")) + "\n", encoding="utf-8")
            binary = candidate / f"{name}.srs"
            decompiled = candidate / f"{name}.compiled.json"
            compile_ruleset(source, binary, sing_box)
            subprocess.run([sing_box, "rule-set", "decompile", "-o", str(decompiled), str(binary)], check=True)
            if verify(list_path, decompiled):
                fail(f"{name}: compiled domain coverage differs from the list")
        verify_domain_set_proxy_pruning(domain_entries["PROXY-DOMAIN-SET"], domain_entries["DIRECT-DOMAIN-SET"])
        output_dir.mkdir(parents=True, exist_ok=True)
        for name in TLD_SETS:
            shutil.copyfile(candidate / f"{name}.srs", output_dir / f"{name}.srs")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sing-box", default="sing-box")
    parser.add_argument("--root", default=".")
    parser.add_argument("--compile-tld", action="store_true", help="compile PROXY-DOMAIN-SET and DIRECT-DOMAIN-SET from their .list files")
    parser.add_argument("--check-filter-pruning", action="store_true", help="check parent coverage and the equivalent-optimisation fixed point without compiling")
    parser.add_argument("--output-dir", help="binary output directory for --compile-tld; defaults to --root")
    parser.add_argument("--list", help="verify one candidate .list against decompiled JSON")
    parser.add_argument("--decompiled", help="JSON for --list; skips repository-wide checks")
    args = parser.parse_args()

    if args.check_filter_pruning:
        if args.compile_tld or args.output_dir or args.list or args.decompiled:
            parser.error("--check-filter-pruning cannot be combined with other modes")
        root = Path(args.root).resolve()
        verify_filter_parent_pruning(root)
        return verify_filter_optimization(root)

    if args.compile_tld:
        if args.list or args.decompiled:
            parser.error("--compile-tld cannot be combined with candidate verification")
        return compile_tld_sets(Path(args.root).resolve(),
                                Path(args.output_dir or args.root).resolve(), args.sing_box)
    if args.output_dir:
        parser.error("--output-dir requires --compile-tld")
    if bool(args.list) != bool(args.decompiled):
        parser.error("--list and --decompiled must be supplied together")
    if args.list:
        return verify(args.list, args.decompiled)

    root = Path(args.root).resolve()
    lists = {path.stem: path for path in root.glob("*.list")}
    binaries = {path.stem: path for path in root.glob("*.srs")}
    if lists.keys() != binaries.keys():
        missing_srs = sorted(lists.keys() - binaries.keys())
        missing_list = sorted(binaries.keys() - lists.keys())
        sys.exit(f"error: unpaired rule sets; missing .srs={missing_srs}, missing .list={missing_list}")
    if not lists:
        sys.exit("error: no rule-set pairs found")
    verify_repository_contract(root)

    try:
        verify_proxy_snapshot(root, verify_tld_set(lists["PROXY-DOMAIN-SET"]))
        verify_direct_snapshot(root, verify_tld_set(lists["DIRECT-DOMAIN-SET"]))
    except (ValueError, KeyError, TypeError) as error:
        fail(str(error))
    domain_entries = {}
    for name in TLD_SETS:
        if name in lists:
            entries = verify_tld_set(lists[name])
            domain_entries[name] = entries
            verify_domain_set_parent_pruning(lists[name], entries)
    if all(name in domain_entries for name in TLD_SETS):
        verify_domain_set_proxy_pruning(domain_entries["PROXY-DOMAIN-SET"], domain_entries["DIRECT-DOMAIN-SET"])
    if {"REJECT-DOMAIN-SET", "REJECT-RULE-SET"} <= lists.keys():
        verify_filter_parent_pruning(root)
        verify_filter_optimization(root)

    with tempfile.TemporaryDirectory(prefix="ruleset-verify-") as temp:
        for name in sorted(lists):
            decompiled = Path(temp) / f"{name}.json"
            subprocess.run(
                [args.sing_box, "rule-set", "decompile", "-o", str(decompiled), str(binaries[name])],
                check=True,
            )
            if verify(lists[name], decompiled):
                return 1
    from brand_scope import optional
    brand_scope = optional(root)
    if brand_scope:
        # Rejection has its own maintained coverage and live-feed manifest checks.
        print("reviewed routing companion boundary verified:",
              brand_scope.verify_lists(root, policies=("DIRECT", "PROXY")))
        for filename in ["metadata/filter.json", "metadata/keywords.json"]:
            manifest = json.loads((root / filename).read_text())
            if not {"brand_scope", "brand_scope_code"} <= set(manifest["sources"]):
                fail("brand boundary provenance missing from " + filename)
    verify_supplemental_domains(root)
    verify_supplemental_patterns(root)
    verify_keyword_sets(root)
    verify_supplemental_ips(root)
    verify_direct_ip_set(root)
    verify_proxy_ip_set(root)
    try:
        ordered = check_ruleset_order(root)
    except ValueError as error:
        fail(str(error))
    print(f"ascending order verified for {ordered} rule lists")
    verify_manifests(root)
    print(f"verified all {len(lists)} committed rule-set pairs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
