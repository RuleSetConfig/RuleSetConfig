"""Project the requested DNS feeds while protecting upstream and local exceptions."""

from collections import deque
from functools import lru_cache
from ipaddress import ip_network
import re

from filter_patterns import covering_suffix, wildcard_regex
from filter_selection import has_descendant
from glob_optimizer import ALPHABET, Glob
from ip_rulesets import subtract


def pattern_mask(kind, value):
    return "*" + value + "*" if kind == "domain_keyword" else value


def literal_tail(mask):
    return re.split(r"[*?\]]", mask)[-1]


def compatible_tails(left, right):
    return left.endswith(right) or right.endswith(left)


@lru_cache(maxsize=2048)
def glob(mask):
    return Glob(mask)


def may_overlap(left, right):
    """Check glob intersection, treating an exhausted proof budget as overlap."""
    a, b = glob(left), glob(right)
    queue = deque([(a.start, b.start)])
    visited = set(queue)
    while queue:
        x, y = queue.popleft()
        if x & a.accept and y & b.accept:
            return True
        for column in range(len(ALPHABET)):
            pair = a.step(x, column), b.step(y, column)
            if all(pair) and pair not in visited:
                visited.add(pair)
                if len(visited) > 20000:
                    return True
                queue.append(pair)
    return False


def select_upstream_rules(suffixes, exact, patterns, exceptions, local, functional):
    """Omit upstream hostname scopes that would match an allowed host or subtree."""
    allow_suffix = local | {v for k, v in exceptions if k == "domain_suffix"}
    allow_exact = functional | {v for k, v in exceptions if k == "domain"}
    exception_hosts = allow_suffix | allow_exact
    reversed_exceptions = sorted(host[::-1] for host in exception_hosts)
    masks = [pattern_mask(k, v) for k, v in sorted(exceptions)
             if k in {"domain_wildcard", "domain_keyword"}]
    allow_masks = [(mask, literal_tail(mask), re.compile(wildcard_regex(mask))) for mask in masks]

    def host_is_allowed(host):
        return (host in exception_hosts or covering_suffix(host, allow_suffix)
                or any(host.endswith(tail) and regex.fullmatch(host) for _, tail, regex in allow_masks))

    def suffix_touches_allow(host):
        return (host_is_allowed(host) or has_descendant(host, reversed_exceptions)
                or any(compatible_tails("." + host, tail) and may_overlap("*." + host, mask)
                       for mask, tail, _ in allow_masks))

    def pattern_touches_allow(mask):
        tail = literal_tail(mask)
        regex = re.compile(wildcard_regex(mask))
        return (any(regex.fullmatch(host) for host in exception_hosts)
                or any(compatible_tails(tail, "." + host) and may_overlap(mask, "*." + host)
                       for host in allow_suffix)
                or any(compatible_tails(tail, allowed_tail) and may_overlap(mask, allowed)
                       for allowed, allowed_tail, _ in allow_masks))

    kept_suffix = {host for host in suffixes if not suffix_touches_allow(host)}
    kept_exact = {host for host in exact if not host_is_allowed(host)}
    hosts = {(kind, value) for kind, value in patterns if kind != "ip_cidr"}
    kept_patterns = {(kind, value) for kind, value in hosts
                     if not pattern_touches_allow(pattern_mask(kind, value))}
    ips = {ip_network(value) for kind, value in patterns if kind == "ip_cidr"}
    allowed_ips = {ip_network(value) for kind, value in exceptions if kind == "ip_cidr"}
    kept_ips = subtract(ips, allowed_ips)
    audit = {
        "input": {"suffix": len(suffixes), "exact": len(exact), "patterns": len(hosts), "ip_cidrs": len(ips)},
        "excluded": {"suffix": len(suffixes) - len(kept_suffix),
                     "exact": len(exact) - len(kept_exact),
                     "patterns": len(hosts) - len(kept_patterns),
                     "overlapping_ip_cidrs": sum(any(net.version == allow.version and net.overlaps(allow)
                                                     for allow in allowed_ips) for net in ips)},
        "imported_ip_cidrs": len(kept_ips),
    }
    return kept_suffix, kept_exact, kept_patterns | {("ip_cidr", str(net)) for net in kept_ips}, audit
