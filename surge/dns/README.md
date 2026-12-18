# SCRIPT_DNS for Surge

[SCRIPT_DNS.js](SCRIPT_DNS.js) is a standalone JavaScript resolver for DNS over
HTTPS (DoH). It needs no build step or external library.

## Configuration

Replace `https://doh.example.net/dns-query` with your HTTPS endpoint. Add these
entries to the corresponding sections of your Surge profile.

```ini
[Script]
SCRIPT_DNS = type=dns,script-path=https://raw.githubusercontent.com/RuleSetConfig/RuleSetConfig/main/surge/dns/SCRIPT_DNS.js,engine=jsc,timeout=12,argument="type=dual&doh=https://doh.example.net/dns-query&method=post&edns=off&fallback=0&log=0&policy=DIRECT"

[Host]
DOMAIN-SET:https://raw.githubusercontent.com/RuleSetConfig/RuleSetConfig/main/surge/dns/HOST_SYS.list = server:system
RULE-SET:https://raw.githubusercontent.com/RuleSetConfig/RuleSetConfig/main/surge/dns/HOST_DNS.list = script:SCRIPT_DNS
```

Keep [system DNS exceptions](HOST_SYS.list) and any explicit bootstrap mappings
above the [general domain rule](HOST_DNS.list). When `doh` is empty or the
query matches an upstream hostname, the script delegates to Surge to avoid
recursive lookups.

## EDNS Client Subnet

| Argument | Behaviour |
| --- | --- |
| `edns=off` (default) | Skips the cache and sends no OPT record or ECS option. Omitting `edns` or using `0` has the same effect. |
| `edns=auto` | Reads `lastNetworkInfoEvent.CN_IP` once per invocation. If the cache is absent, unreadable or contains an invalid or local address, the query proceeds without ECS. |
| `edns=203.0.113.77` | Sends the IPv4 prefix `203.0.113.0/24`. |
| `edns=2001:db8:abcd:1234::1` | Sends the IPv6 prefix `2001:db8:abcd:1200::/56`. |

Use a single IP literal without a prefix length for a fixed subnet. Both A and
AAAA queries use the same prefix. With ECS enabled, every configured DoH
upstream receives that prefix. An upstream may apply its own ECS policy.

Automatic mode can use the [network change event](https://github.com/xream/scripts/blob/main/surge/modules/network-info/net-lsp-x.sgmodule)
from Network Info 𝕏. The DNS script never looks up the public IP itself. The
event record has no timestamp, so it may still describe the previous network
until the event runs again. Only `CN_IP` is used.

## Resolver options

| Argument | Behaviour |
| --- | --- |
| `doh` | Up to eight comma-separated HTTPS URLs. Percent-encode the whole value if it contains `&`. The first valid address response wins independently for each family. |
| `type` | `dual` (default) queries A and AAAA concurrently and retains either successful family. `v4-only` (`A`) and `v6-only` (`AAAA`) query one family. `prefer-v4` and `prefer-v6` try the other family on missing records or failure. |
| `method` | `post` (default) sends the binary DNS message. `get` uses unpadded base64url. |
| `timeout` | 1–5 seconds per lookup, default 2. Allow time for both rounds in preference modes. The outer Surge script timeout is separate. |
| `ttl` | `auto` (default) honours the shortest relevant CNAME and address TTL, adjusted for HTTP Age. An integer caps the result in seconds. Zero disables caching. |
| `fallback` | `0` (default) returns an empty result on failure. `1` allows standard Surge DNS on failure. NXDOMAIN and completed queries with no matching records remain empty. |
| `policy` | A Surge policy name. Omit it or use `0` to leave routing to Surge. |
| `log` | `1` enables diagnostics without logging the endpoint, domain or subnet. The default is `0`. |

## Sources and licence

Thanks to [xream](https://github.com/xream/scripts) for the original
[DNS script](https://github.com/xream/scripts/blob/49248e431b1ebb3f55b6d384a25582f74cde8207/surge/modules/dns/dns.js)
and to **keywos** and **xream** for [Network Info 𝕏](https://github.com/xream/scripts/tree/main/surge/modules/network-info).
RuleSetConfig implements the DNS wire format in JavaScript and uses the
[Surge DNS script API](https://manual.nssurge.com/scripting/dns.html). The
[upstream bundle](https://raw.githubusercontent.com/xream/scripts/main/surge/modules/dns/build/dns.js)
is a reference. This script runs independently of that bundle.

This component is distributed under [GNU GPL v3.0 only](../../LICENSE).
See the [upstream licence](https://github.com/xream/scripts/blob/main/LICENSE)
and [project notices](https://github.com/xream/scripts#免责声明).
