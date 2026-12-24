#!/usr/bin/env python3
"""Build three disjoint Surge / sing-box filter partitions.

Usage:
  merge-filter.py build \
    --adblock /tmp/filter_1.txt --domain-only-adblock /tmp/filter_2.txt \
    --output-dir /tmp/filter-build

Named publication feeds supply hostname rules and destination IPs.
The maintained rule companion can import those feeds with exception protection.
Other Adblock inputs retain the legacy audit-only exception policy.
Child domains are pruned under a parent suffix. Wildcards and supported regexes
are preserved through the common Surge glob / sing-box RE2 representation.
"""

import argparse
from rule_sorting import cidr_sort_key, domain_sort_key, sort_list_text
from filter_ips import collapse_ip_rules, ip_source_audit, read_ip_rules
from filter_domains import read_domain_rules
from filter_exclusions import (DEFAULT_DOMAIN_EXCLUSIONS, read_domain_exclusions,
                               remove_domain_exclusions, check_domain_exclusions)
from bisect import bisect_left
from filter_patterns import (split_options, mask_rules, regex_globs, wildcard_regex,
                             ipv4_regex_networks, covering_suffix, wildcard_covering_suffix,
                             read_pattern_rules, pattern_line, pattern_source_lines, parse_keyword_and, ASN_RULES, SURGE_ONLY_KINDS)
from collections import Counter
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from ruleset_format import RULE_SET_VERSION
from filter_optimizer import optimize_filter
from scope_compaction import compact_file, expand_text, inventory_digest, records as scope_records
from filter_imports import select_upstream_rules
from ip_rulesets import subtract
from filter_scope import AppScope
from filter_selection import RuleSelection

# Refuse to publish a list that shrank past these floors: an upstream that
# changes format, serves an error page or returns a truncated file would
# otherwise be committed silently.
#
# MIN_SUFFIX guards the five domain sources selected in build-filter.yml. The floor
# sits below the current merged domain count with roughly 20% of
# headroom while still catching the order-of-magnitude drop that a broken
# upstream produces. MIN_ADBLOCK guards each individual
# source, so a single upstream going empty is caught before the merge.
MIN_ADBLOCK = 500
MIN_SUFFIX = 150000
MIN_EXACT = 20

# Floors for the named inputs used by build-filter.yml. The generic floor above
# still apply to ad-hoc inputs. These tighter limits stop one large healthy list
# from hiding a badly truncated peer.
SOURCE_FLOORS = {
    "filter_1.txt": 150000,
    "filter_2.txt": 5000,
    "filter_5.txt": 40000,
    "filter_27.txt": 150000,
    "filter_53.txt": 700,
    "filter_59.txt": 700,
}

PARTITIONS = ("REJECT-DOMAIN-SET", "REJECT-IP-SET", "REJECT-RULE-SET")
DEFAULT_IP_EXCLUSIONS = Path(__file__).resolve().parents[1] / "source/reject-ip-exclusions.list"
RULE_SET_ROLE = "rule-set-and-ips"


def fail(message):
    print(f"error: {message}", file=sys.stderr)
    sys.exit(1)


def valid_domain(d):
    if not d or len(d) > 253 or d.startswith(".") or d.endswith("."):
        return False
    if "*" in d or " " in d or "/" in d or "#" in d:
        return False
    labels = d.split(".")
    if len(labels) < 2:
        return False
    try:
        ipaddress.ip_address(d)
        return False
    except ValueError:
        pass
    return all(lab and len(lab) <= 63 and not lab.startswith("-")
               and not lab.endswith("-") and re.fullmatch(r"[a-z0-9_\-]+", lab)
               for lab in labels)


def canonical_rule(line):
    """Canonical key for a same-source $badfilter directive."""
    prefix = "@@" if line.startswith("@@") else ""
    pattern, modifiers = split_options(line[len(prefix):])
    pattern = prefix + pattern
    options = sorted(m.strip() for m in modifiers.split(",") if m.strip())
    return pattern.lower(), tuple(options)


def domain_rule(line):
    """Project supported DNS hostname matches without broadening their scope."""
    pattern, modifiers = split_options(line)
    options = {m.strip() for m in modifiers.split(",") if m.strip()}
    if "badfilter" in options:
        return None, "badfilter"
    if options - {"important", "dnsrewrite=ad-block.dns.adguard.com"}:
        return None, "unsupported-modifier"
    if pattern.startswith("/") and pattern.endswith("/"):
        expression = pattern[1:-1]
        if ":" in expression or "/" in expression:
            return None, "non-host-regex"
        # Unknown regex constructs intentionally fail the build for review.
        masks = regex_globs(expression)
        rules = [("domain_wildcard", m) for m in masks]
        rules.extend(("ip_cidr", n) for n in ipv4_regex_networks(expression, masks))
        return rules, "accepted"
    hosts = pattern.split("#", 1)[0].split()
    if len(hosts) >= 2:
        if hosts[0] not in {"0.0.0.0", "127.0.0.1", "::", "::1"}:
            return None, "non-blocking-hosts"
        domains = [d.lower().rstrip(".") for d in hosts[1:]]
        if not all(valid_domain(d) for d in domains):
            return None, "invalid-domain"
        return [("domain", d) for d in domains], "accepted"
    # AdGuard Home also checks IP strings in A/AAAA/HTTPS responses.
    if re.fullmatch(r"(?:(?:\|\||\|)[0-9a-fA-F:.]+(?:\^\|?|\|)|[0-9a-fA-F:.]+)", pattern):
        raw_ip = pattern.lstrip("|").rstrip("^|")
        try:
            address = ipaddress.ip_address(raw_ip)
        except ValueError:
            pass
        else:
            return [("ip_cidr", f"{address}/{address.max_prefixlen}")], "accepted"
    rules, reason = mask_rules(pattern)
    if rules and any(k in {"domain", "domain_suffix"} and not valid_domain(v) for k, v in rules):
        return None, "invalid-or-ip-literal-domain"
    return rules, reason


def scan_adblock(path, *, publish_rules=False):
    suffix, exact = set(), set()
    exc_suffix, exc_exact = set(), set()
    lines = Path(path).read_text(encoding="utf-8", errors="strict").splitlines()
    disabled = set()
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith(("!", "#", "[")):
            continue
        pattern, options = canonical_rule(line)
        if "badfilter" in options:
            disabled.add((pattern, tuple(m for m in options if m != "badfilter")))
    counts = Counter()
    exceptions, skipped = [], []
    patterns = set()
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith(("!", "#", "[")):
            continue
        is_exc = line.startswith("@@")
        if canonical_rule(line) in disabled:
            rules, reason = None, "disabled-by-badfilter"
        else:
            rule = line[2:] if is_exc else line
            rules, reason = domain_rule(rule)
            if publish_rules and is_exc and reason == "unsupported-modifier":
                # Protect the complete hostname scope of a conditional exception.
                rules, reason = domain_rule(split_options(rule)[0])
            if (publish_rules and is_exc and rules is None
                    and reason not in {"badfilter", "disabled-by-badfilter", "non-host-regex", "non-host-pattern"}):
                fail(f"{path}:{number}: cannot project upstream exception {line}")
        if publish_rules and rules:
            if any(kind == "ip_cidr" for kind, _ in rules):
                rules = [(kind, value) for kind, value in rules if kind == "ip_cidr"]
            else:
                rules = [("domain" if kind == "domain_wildcard" and valid_domain(value) else kind, value)
                         for kind, value in rules]
        counts[reason] += 1
        if is_exc:
            counts["exception-lines"] += 1
            exceptions.append({"line": number, "rule": line, "parse": reason,
                               "domains": [{"kind": k, "domain": d} for k, d in rules or []]})
        if rules is None:
            skipped.append({"line": number, "rule": line, "reason": reason})
            continue
        for kind, domain in rules:
            if kind not in {"domain", "domain_suffix"}:
                if not is_exc:
                    patterns.add((kind, domain))
                continue
            if is_exc:
                (exc_suffix if kind == "domain_suffix" else exc_exact).add(domain)
            else:
                (suffix if kind == "domain_suffix" else exact).add(domain)
    minimum = SOURCE_FLOORS.get(Path(path).name, MIN_ADBLOCK)
    if len(suffix) + len(exact) < minimum:
        fail(f"{path} holds only {len(suffix) + len(exact)} rules, below its floor of {minimum}")
    return (suffix, exact, exc_suffix, exc_exact), {
        "counts": dict(sorted(counts.items())), "block_suffix": len(suffix),
        "block_exact": len(exact), "exceptions": exceptions,
        "skipped": skipped,
        "patterns": [list(r) for r in sorted(patterns)],
        "block_patterns": len(patterns),
    }


def parse_adblock(path):
    return scan_adblock(path)[0]


def parent_of(d, pool):
    """Return the parent suffix rule covering d, or None."""
    return covering_suffix(d, pool, include_self=False)


def prune_domains(suffix, exact):
    """Remove suffix children and exact domains already covered by a suffix."""
    suffix = {d for d in suffix if parent_of(d, suffix) is None}
    exact = {d for d in exact if d not in suffix and parent_of(d, suffix) is None}
    return suffix, exact


def prune_patterns(suffix, patterns):
    """Drop only wildcard rules fully covered by a retained domain suffix."""
    return {(kind, value) for kind, value in patterns
            if kind != "domain_wildcard" or not wildcard_covering_suffix(value, suffix)}


def rule_header(upstream, entries):
    if upstream and any(kind == "asn_and" for kind, _ in entries):
        return "# AdGuard + AdAway | source/reject-upstream-NOTICE.md\n"
    text = "# Surge RULE-SET; use RULE-SET,URL,REJECT (not DOMAIN-SET).\n"
    if upstream:
        text += ("# Converted from the AdGuard DNS filter and AdAway Default Blocklist.\n"
                 "# Attribution: https://github.com/RuleSetConfig/RuleSetConfig/blob/main/source/reject-upstream-NOTICE.md\n")
    if any(kind in SURGE_ONLY_KINDS for kind, _ in entries):
        text += "# Surge-only STUN/User-Agent entries are omitted from SRS; see README.\n"
    return text


REJECT_LIST_BYTES = 1024 * 1024
AD_LABEL = re.compile(
    r"(?:^|[.-])(?:ads?|adsense|adserver|adservice|adtech|adnetwork|adexchange|"
    r"analytics|beacon|click|collect|counter|doubleclick|metrics|pixel|rtb|"
    r"stats|telemetry|track(?:er|ing)?)[0-9]*(?:[.-]|$)")


def budget_domains(domains, patterns, maintained, scope, limit=REJECT_LIST_BYTES):
    """Keep exact hosts and patterns. Only drop optional suffixes after pruning."""
    suffixes = {v for k, v in domains if k == "domain_suffix"}
    required = set()
    for kind, value in maintained:
        if kind in {"domain", "domain_suffix", "domain_wildcard"}:
            parent = wildcard_covering_suffix(value, suffixes)
            if parent:
                required.add(parent)
    fixed = {(k, v) for k, v in patterns if k != "ip_cidr"}
    fixed.update((k, v) for k, v in domains if k != "domain_suffix")
    used = len(rule_header(True, fixed).encode())
    used += sum(len(pattern_line(k, v).encode()) + 1 for k, v in fixed)
    optional = []
    for host in suffixes:
        size = len(("DOMAIN-SUFFIX," + host + "\n").encode())
        if host in required or (scope and (scope.base_family(host) or scope.family(host))):
            required.add(host)
            used += size
            continue
        # Prefer ads and telemetry, then local namespaces. Stable ties avoid
        # alphabetical bias and wholesale churn when a feed adds a few rows.
        priority = (not bool(AD_LABEL.search(host)), not host.endswith(".cn"),
                    host.count("."), hashlib.sha256(host.encode()).digest())
        optional.append((priority, host, size))
    if used > limit:
        raise ValueError("protected rejection rules exceed the list byte limit")
    kept = set(required)
    for _, host, size in sorted(optional):
        if used + size <= limit:
            kept.add(host)
            used += size
    audit = {"limit_bytes": limit, "protected_suffixes": len(required),
             "omitted_suffixes": len(suffixes) - len(kept)}
    return {(k, v) for k, v in domains if k != "domain_suffix" or v in kept}, audit


def write_domain_rulesets(suffix, exact, list_path, json_path, patterns=(), *, no_domain=False,
                          upstream=False, ordered_and=None):
    """Write portable scopes plus audited Surge-only STUN and User-Agent rules."""
    entries = {("domain_suffix", d) for d in suffix} | {("domain", d) for d in exact} | set(patterns)
    ordered_and = ordered_and or {}
    lines = [ordered_and[value] if kind == "logical_and" and value in ordered_and
             else pattern_line(kind, value) for kind, value in sorted(entries)]
    text = rule_header(upstream, entries)
    text += "\n".join(lines) + "\n"
    Path(list_path).write_text(sort_list_text(text), encoding="utf-8")
    fields, logical = {}, []
    for kind, value in sorted(entries):
        if kind in SURGE_ONLY_KINDS:
            continue  # Unsupported headless fields are recorded in the conversion audit.
        if kind == "logical_and":
            logical.append({"type": "logical", "mode": "and",
                            "rules": [{"domain_keyword": [key]} for key in value]})
            continue
        if kind == "domain_wildcard":
            kind, value = "domain_regex", wildcard_regex(value)
        fields.setdefault(kind, set()).add(value)
    rules = logical + [{kind: sorted(values, key=cidr_sort_key) if kind == "ip_cidr" else sorted(values)}
                       for kind, values in sorted(fields.items())]
    Path(json_path).write_text(json.dumps({"version": RULE_SET_VERSION, "rules": rules},
                                         ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    return len(lines) if upstream else compact_file(list_path, no_domain=no_domain)["published_rules"]


def write_filter_partitions(suffix, exact, patterns, output_dir, rule_domains=(), *, brand_scope=None,
                            source_only_domains=False, upstream=False, ordered_and=None):
    """Partition the already deduplicated match language without widening it.

    Surge's IP-only partition is a RULE-SET of IP-CIDR/IP-CIDR6 declarations;
    IP-SET is the artefact name, not a Surge rule type. Empty partitions have
    zero JSON rules, never an empty default rule (which would match everything).
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    domain_name, ip_name, rule_name = PARTITIONS
    lines = sorted({"." + d for d in suffix} | set(exact), key=domain_sort_key)
    (output_dir / f"{domain_name}.list").write_text(
        ("" if source_only_domains else
         "# Surge DOMAIN-SET; bare domain = exact, leading dot = suffix.\n") +
        "".join(line + "\n" for line in lines), encoding="utf-8")
    rules = [{kind: sorted(values)} for kind, values in
             (("domain", exact), ("domain_suffix", suffix)) if values]
    (output_dir / f"{domain_name}.json").write_text(
        json.dumps({"version": RULE_SET_VERSION, "rules": rules}, ensure_ascii=False,
                   separators=(",", ":")) + "\n", encoding="utf-8")
    patterns = set(patterns)
    rule_domains = set(rule_domains) | {(kind, value) for kind, value in patterns
                                       if kind in {"domain", "domain_suffix"}}
    patterns -= rule_domains
    if any(k not in {"domain", "domain_suffix"} for k, _ in rule_domains):
        raise ValueError("bounded additions must retain exact or suffix hostname scope")
    if any(k not in {"domain_keyword", "domain_wildcard", "ip_cidr", "logical_and"} | SURGE_ONLY_KINDS for k, _ in patterns):
        raise ValueError("unexpected rule type in filter patterns")
    ip_rules = {(k, v) for k, v in patterns if k == "ip_cidr"}
    other_rules = patterns - ip_rules
    if brand_scope:
        other_rules = brand_scope.filter(other_rules)
        rule_domains = brand_scope.filter(rule_domains)
    return {
        domain_name: len(lines),
        ip_name: write_domain_rulesets(set(), set(), output_dir / f"{ip_name}.list",
                                      output_dir / f"{ip_name}.json", ip_rules),
        rule_name: write_domain_rulesets(
            {v for k, v in rule_domains if k == "domain_suffix"},
            {v for k, v in rule_domains if k == "domain"},
            output_dir / f"{rule_name}.list", output_dir / f"{rule_name}.json", other_rules,
            no_domain=bool(brand_scope), upstream=upstream, ordered_and=ordered_and),
    }


def build(args):
    suffix, exact = set(), set()
    exc_suffix, exc_exact = set(), set()

    sources, block_sources, selection_sources = {}, {}, {}
    patterns = set()
    scope_path = getattr(args, "app_scope", None)
    try:
        scope = AppScope(scope_path) if scope_path else None
    except (ValueError, KeyError, TypeError) as error:
        fail(f"invalid application scope: {error}")
    raw_suffix = set()
    upstream = getattr(args, "rule_set_adblock", [])
    domain_set_source = getattr(args, "domain_set_source", None)
    rule_set_source = getattr(args, "rule_set_source", None)
    if upstream and not (domain_set_source and rule_set_source):
        fail("upstream rule-set imports require the maintained domain and rule sources")
    live_suffix, live_exact, live_patterns, live_exceptions = set(), set(), set(), set()
    inputs = [(path, RULE_SET_ROLE) for path in upstream]
    inputs += [(path, "domains-patterns-and-ips") for path in args.adblock]
    inputs += [(path, "domains-patterns-only") for path in getattr(args, "domain_only_adblock", [])]
    inputs += [(path, "selection-support-only") for path in getattr(args, "selection_only_adblock", [])]
    for path, role in inputs:
        publish_rules = role == RULE_SET_ROLE
        domain_only = role == "domains-patterns-only"
        name = Path(path).name
        if name in sources:
            fail(f"duplicate upstream source identity: {name}")
        (s, e, es, ee), audit = scan_adblock(path, publish_rules=publish_rules)
        selection_sources[name] = (s, e, es, ee)
        if role == "selection-support-only":
            audit["role"] = role
            audit["included"] = {"suffix": 0, "exact": 0, "patterns": 0, "ip_rules": 0}
            sources[name] = audit
            continue
        selected = {(kind, value) for kind, value in audit["patterns"]
                    if not domain_only or kind != "ip_cidr"}
        if publish_rules:
            live_suffix.update(s)
            live_exact.update(e)
            live_patterns.update(selected)
            live_exceptions.update((entry["kind"], entry["domain"])
                                   for exception in audit["exceptions"] for entry in exception["domains"])
        raw_suffix.update(s)
        if scope:
            s, e, selected, audit["application_scope"] = scope.select(s, e, selected)
        audit["role"] = role
        audit["included"] = {"suffix": len(s), "exact": len(e),
                             "patterns": len(selected),
                             "ip_rules": sum(kind == "ip_cidr" for kind, _ in selected)}
        sources[name] = audit
        if not publish_rules:
            # These patterns are only applied after protecting the feeds' exceptions.
            patterns.update(selected)
        block_sources[name] = (s, e)
        suffix |= s
        exact |= e
        exc_suffix |= es
        exc_exact |= ee

    if scope and len(raw_suffix) < MIN_SUFFIX:
        fail("upstream suffix union is below its full-source integrity floor")

    for path in getattr(args, "domain_rules", []):
        try:
            s, e = read_domain_rules(path)
        except ValueError as error:
            fail(str(error))
        sources[Path(path).name] = {
            "block_suffix": len(s), "block_exact": len(e),
            "counts": {"domain_suffix": len(s), "domain": len(e)},
        }
        block_sources[Path(path).name] = (s, e)
        suffix |= s
        exact |= e

    # @@ is an Adblock allow/exception operator, not a DIRECT/PROXY routing
    # signal. Keep the count visible for upstream audits, but never let those
    # lines weaken positive rules from this or another source.
    print(f"upstream domain exceptions: suffix {len(exc_suffix)} / "
          f"exact {len(exc_exact)}")

    for path in getattr(args, "pattern_rules", []):
        try:
            supplemental = read_pattern_rules(path)
        except ValueError as error:
            fail(str(error))
        sources[Path(path).name] = {
            "block_suffix": 0, "block_exact": 0,
            "counts": dict(sorted(Counter(kind for kind, _ in supplemental).items())),
            "patterns": [list(rule) for rule in sorted(supplemental)],
            "block_patterns": len(supplemental),
        }
        patterns.update(supplemental)

    for path in getattr(args, "ip_rules", []):
        supplemental = read_ip_rules(path)
        sources[Path(path).name] = ip_source_audit(supplemental)
        patterns.update(supplemental)
    patterns = collapse_ip_rules(patterns)

    # Deduplicate ad rules: drop child rules when their parent rule exists.
    # '.a.b.c' is fully covered by '.b.c'; the exact rule 'x.b.c' as well.
    suffix_before, exact_before = len(suffix), len(exact)
    exclusion_path = Path(getattr(args, "domain_exclusions", DEFAULT_DOMAIN_EXCLUSIONS))
    try:
        exclusions = read_domain_exclusions(exclusion_path)
        suffix, exact, exclusion_audit = remove_domain_exclusions(suffix, exact, exclusions, patterns)
    except ValueError as error:
        fail(str(error))
    sources[exclusion_path.name] = {"block_suffix": 0, "block_exact": 0,
                                  "counts": {"manual-domain-exclusions": len(exclusions)}}
    # Exclude a reviewed parent before pruning, so explicit child blocks survive.
    suffix, exact = prune_domains(suffix, exact)
    print(f"manual domain exclusions: {len(exclusion_audit['removed_suffix'])} suffix / "
          f"{len(exclusion_audit['removed_exact'])} exact removed")
    print(f"parent-prune: suffix {suffix_before} -> {len(suffix)}, "
          f"exact {exact_before} -> {len(exact)}")

    if scope:
        if not scope.minimum <= len(suffix) + len(exact) <= scope.maximum:
            fail("selected domain count is outside the reviewed application-scope limits")
    elif len(suffix) < MIN_SUFFIX:
        fail(f"the merged list holds only {len(suffix)} suffix rules, looks incomplete")
    if len(exact) < MIN_EXACT:
        fail(f"the merged list holds only {len(exact)} exact rules, looks incomplete")

    omitted_suffix, omitted_exact = set(), set()
    domain_set_policy = None
    if domain_set_source:
        # Keep the removed base inventory as a selection exclusion. It must not
        # return through the rule companion when its DOMAIN-SET is replaced.
        omitted_suffix, omitted_exact = suffix, exact
        try:
            suffix, exact = read_domain_rules(domain_set_source)
            if not suffix and not exact:
                raise ValueError("the maintained domain set must not be empty")
            suffix, exact = prune_domains(suffix, exact)
            check = remove_domain_exclusions(suffix, exact, exclusions, patterns)
            if (suffix, exact) != check[:2]:
                raise ValueError("the maintained domain set overlaps a reviewed exclusion")
        except ValueError as error:
            fail(str(error))
        domain_set_policy = {
            "mode": "source-only",
            "source": Path(domain_set_source).name,
            "policy_sha256": hashlib.sha256(Path(domain_set_source).read_bytes()).hexdigest(),
            "omitted_base_suffix": len(omitted_suffix - suffix),
            "omitted_base_exact": len(omitted_exact - exact),
            "omitted_base_migration": "disabled",
        }

    rule_set_policy = None
    upstream_audit = None
    ordered_and = None
    if rule_set_source:
        try:
            maintained_patterns = read_pattern_rules(rule_set_source)
        except ValueError as error:
            fail(str(error))
        rule_set_policy = {
            "mode": "source-only",
            "source": Path(rule_set_source).name,
            "policy_sha256": hashlib.sha256(Path(rule_set_source).read_bytes()).hexdigest(),
            "upstream_rule_imports": "disabled",
        }
        patterns = {(kind, value) for kind, value in patterns if kind == "ip_cidr"} | maintained_patterns
        try:
            check_domain_exclusions(exclusions,
                                    suffix | {value for kind, value in maintained_patterns
                                              if kind == "domain_suffix"},
                                    exact | {value for kind, value in maintained_patterns
                                             if kind == "domain"}, maintained_patterns)
        except ValueError as error:
            fail(str(error))

    if upstream:
        fixed_domains = suffix, exact
        imported_suffix, imported_exact, imported_patterns, upstream_audit = select_upstream_rules(
            live_suffix, live_exact, live_patterns, live_exceptions, exclusions,
            scope.functional_exact_hosts if scope else set())
        suffix, exact = prune_domains(
            suffix | imported_suffix | {v for k, v in maintained_patterns if k == "domain_suffix"},
            exact | imported_exact | {v for k, v in maintained_patterns if k == "domain"})
        patterns = collapse_ip_rules({(k, v) for k, v in patterns if k not in {"domain", "domain_suffix"}}
                                     | imported_patterns)
        ordered_and = {parse_keyword_and(line): line for line in pattern_source_lines(rule_set_source)
                       if line.startswith("AND,") and line not in ASN_RULES}
        rule_set_policy.update(mode="maintained-and-upstream",
                               upstream_rule_imports=sorted(Path(path).name for path in upstream))

    # Subtract reviewed destination exclusions after all source imports,
    # including covering CIDRs that could otherwise reintroduce an exception.
    ip_exclusion_path = Path(getattr(args, "ip_exclusions", DEFAULT_IP_EXCLUSIONS))
    excluded_ips = read_ip_rules(ip_exclusion_path)
    networks = [ipaddress.ip_network(value) for kind, value in patterns if kind == "ip_cidr"]
    retained = subtract(networks, [ipaddress.ip_network(value) for _, value in excluded_ips])
    patterns = {(kind, value) for kind, value in patterns if kind != "ip_cidr"} | {
        ("ip_cidr", str(net)) for net in retained}
    sources[ip_exclusion_path.name] = {"counts": {"manual-ip-exclusions": len(excluded_ips)}}

    patterns_before = len(patterns)
    patterns = prune_patterns(suffix, patterns)
    parent_pruned_patterns = patterns_before - len(patterns)
    print(f"parent-prune: patterns {patterns_before} -> {len(patterns)}")

    # Audit exceptions against the pre-optimisation domain projection. Later
    # equivalent pruning preserves that union even when a pattern covers it.
    output_dir = Path(args.output_dir)
    # Keep @@ visible without inserting an allow rule into either client.
    reversed_domains = sorted(d[::-1] for d in suffix | exact)
    reversed_sources = {name: sorted(d[::-1] for d in s | e)
                        for name, (s, e) in block_sources.items()}
    conflicts = 0
    for source in sources.values():
        for exception in source.get("exceptions", []):
            for item in exception["domains"]:
                if item["kind"] not in {"domain", "domain_suffix"}:
                    item["overlap_analysis"] = "pattern-not-evaluated"
                    continue
                domain = item["domain"]
                covering = domain if domain in suffix else parent_of(domain, suffix)
                same_exact = domain in exact
                prefix = domain[::-1] + "."
                start = bisect_left(reversed_domains, prefix)
                child = (item["kind"] == "domain_suffix"
                         and start < len(reversed_domains)
                         and reversed_domains[start].startswith(prefix))
                item["covering_suffix"] = covering
                item["exact_block"] = same_exact
                item["blocked_descendant"] = bool(child)
                item["overlaps_block"] = bool(covering or same_exact or child)
                origins = []
                for name, (src_suffix, src_exact) in block_sources.items():
                    descendants = reversed_sources[name]
                    index = bisect_left(descendants, prefix)
                    if (domain in src_suffix or domain in src_exact
                            or parent_of(domain, src_suffix)
                            or (item["kind"] == "domain_suffix"
                                and index < len(descendants)
                                and descendants[index].startswith(prefix))):
                        origins.append(name)
                item["blocking_sources"] = sorted(origins)
                conflicts += item["overlaps_block"]
    suffix, exact, patterns, optimization = optimize_filter(suffix, exact, patterns)
    if scope and not domain_set_source and not scope.minimum <= len(suffix) + len(exact) <= scope.maximum:
        fail("optimised domain count is outside the reviewed application-scope limits")
    selection, selected_domains, selection_records = None, set(), []
    if upstream:
        fixed_suffix, fixed_exact = fixed_domains
        if not (fixed_suffix <= suffix and fixed_exact <= exact):
            fail("upstream rules would displace a maintained DOMAIN-SET entry")
        selected_domains = ({("domain_suffix", v) for v in suffix - fixed_suffix}
                            | {("domain", v) for v in exact - fixed_exact})
        suffix, exact = fixed_domains
    selection_path = getattr(args, "rule_selection", None)
    if selection_path and not rule_set_source:
        try:
            selected_domains, selection, selection_records = RuleSelection(selection_path).select(
                selection_sources, suffix | omitted_suffix, exact | omitted_exact,
                patterns, exclusions, scope)
        except (ValueError, KeyError, TypeError) as error:
            fail(f"invalid bounded rule selection: {error}")
    brand_scope = scope.strict if scope and not rule_set_source else None
    if brand_scope:
        selected_domains = brand_scope.filter(selected_domains)
        # IPs continue to their separate IP partition; domain companions have no generic protocol/process rules.
        patterns_for_report = brand_scope.filter(patterns) | {(k, v) for k, v in patterns if k == "ip_cidr"}
    else:
        patterns_for_report = patterns
    if upstream:
        protected = set(maintained_patterns)
        for path in getattr(args, "domain_rules", []):
            manual_suffix, manual_exact = read_domain_rules(path)
            protected.update(("domain_suffix", h) for h in manual_suffix)
            protected.update(("domain", h) for h in manual_exact)
        selected_domains, budget = budget_domains(selected_domains, patterns, protected, scope)
        rule_set_policy["byte_budget"] = budget
    partitions = write_filter_partitions(suffix, exact, patterns, output_dir, selected_domains,
                                         brand_scope=brand_scope,
                                         source_only_domains=bool(domain_set_source),
                                         upstream=bool(upstream), ordered_and=ordered_and)
    patterns = patterns_for_report
    if selection and brand_scope:
        selection["preserved_rules"] = sum(k != "ip_cidr" for k, _ in patterns)
    rule_path = output_dir / "REJECT-RULE-SET.list"
    if rule_set_source and not upstream:
        rule_path.write_text(sort_list_text(
            "# Surge RULE-SET; use RULE-SET,URL,REJECT (not DOMAIN-SET).\n" +
            "\n".join(pattern_source_lines(rule_set_source)) + "\n"), encoding="utf-8")
    expanded_rows = scope_records(expand_text(rule_path.read_text()))
    if selection and selection["target_rules"] is not None and len(expanded_rows) != selection["target_rules"]:
        fail("expanded rule scope differs from the declared selection target")
    if upstream:
        if rule_path.stat().st_size > REJECT_LIST_BYTES:
            fail("generated REJECT-RULE-SET.list exceeds 1 MiB")
        rule_set_policy["inventory_sha256"] = inventory_digest(expanded_rows)
        scope_compaction = None
    else:
        scope_compaction = compact_file(rule_path, no_domain=bool(brand_scope or rule_set_source))
    count = sum(partitions.values())
    print("equivalent cross-set optimisation: "
          f"{optimization['summary']['domain_records_removed']} domain records / "
          f"{optimization['summary']['wildcard_rules_net_removed']} net wildcard rules removed")
    report = {
        "schema": 1, "exception_policy": ("protect-exceptions-in-published-feeds" if upstream
                                           else "audit-only-block-wins"),
        "optimization": optimization,
        "selected_rule_sources": selection_records,
        "sources": sources,
        "result": {"suffix": len(suffix), "exact": len(exact), "patterns": len(patterns), "total": count,
                   "partitions": partitions,
                   "scope_compaction": scope_compaction,
                   "application_scope": scope.identity() if scope else None,
                   **({"domain_set_policy": domain_set_policy} if domain_set_policy else {}),
                   **({"rule_set_policy": rule_set_policy} if rule_set_policy else {}),
                   "rule_selection": selection,
                   **({"upstream_rule_projection": upstream_audit} if upstream else {}),
                   "parent_pruned_patterns": parent_pruned_patterns,
                   "equivalent_optimization": optimization["summary"],
                   "domain_exclusions": exclusion_audit,
                   "pattern_types": dict(sorted(Counter(k for k, _ in patterns).items())),
                   "surge_only": sorted(pattern_line(k, v) for k, v in patterns if k in SURGE_ONLY_KINDS),
                   "source_roles": {name: source["role"] for name, source in sorted(sources.items())
                                    if "role" in source},
                   "overlapping_exception_domains": conflicts},
    }
    (output_dir / "filter-audit.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"exception audit: {conflicts} exception domains overlap the domain projection")
    if upstream:
        print("upstream rule projection:", json.dumps(upstream_audit, sort_keys=True))
    for name, size in partitions.items():
        print(f"{output_dir / (name + '.list')}: {size} rules")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Merge the upstream DNS blocklists")
    sub = ap.add_subparsers(dest="command", required=True)

    build_cmd = sub.add_parser("build", help="build the block candidate")
    build_cmd.add_argument("--adblock", action="append", default=[],
                           help="Adblock source for hostnames, domain patterns and destination IPs; may be repeated")
    build_cmd.add_argument("--rule-set-adblock", action="append", default=[],
                           help="publish hostnames, patterns and IPs from the named feed with exception protection")
    build_cmd.add_argument("--domain-only-adblock", action="append", default=[],
                           help="Adblock source for hostnames/domain patterns only; never import its destination IPs")
    build_cmd.add_argument("--ip-rules", action="append", default=[],
                           help="supplementary IP-only Surge RULE-SET source, may be repeated")
    build_cmd.add_argument("--domain-rules", action="append", default=[],
                           help="supplementary Surge DOMAIN-SET source, may be repeated")
    build_cmd.add_argument("--pattern-rules", action="append", default=[],
                           help="supplementary patterns and reviewed Surge-only STUN/User-Agent source; may be repeated")
    build_cmd.add_argument("--ip-exclusions", default=str(DEFAULT_IP_EXCLUSIONS),
                           help="reviewed destination IP exclusions; defaults to repository source")
    build_cmd.add_argument("--domain-exclusions", default=str(DEFAULT_DOMAIN_EXCLUSIONS),
                           help="reviewed hostname exclusions; defaults to repository source")
    build_cmd.add_argument("--domain-set-source",
                           help="publish only this maintained DOMAIN-SET source; omit base hostnames without migrating them")
    build_cmd.add_argument("--rule-set-source",
                           help="maintained rule companion, optionally combined with --rule-set-adblock inputs")
    build_cmd.add_argument("--app-scope", help="reviewed upstream application namespace selection; preserves manual supplements")
    build_cmd.add_argument("--selection-only-adblock", action="append", default=[],
                           help="domain support for bounded additions only; no base domains, patterns or IPs")
    build_cmd.add_argument("--rule-selection", help="bounded, source-supported hostname additions for REJECT-RULE-SET")
    build_cmd.add_argument("--output-dir", required=True,
                           help="directory for the three .list and source .json pairs")

    args = ap.parse_args()
    if args.command == "build":
        if not (args.adblock or args.rule_set_adblock):
            build_cmd.error("at least one --adblock or --rule-set-adblock source is required")
        return build(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
