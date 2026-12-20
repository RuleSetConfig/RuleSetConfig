# Reviewed supplementary rejection IP sources

The supplement retains the original HTTPDNS and maintainer-selected Fanqie
snapshot. The 2026-10-30 review adds four exact public IPv4 hosts present in both
Sukka's current non-IP rejection list and blackmatrix7's dedicated BlockHttpDNS
list:

- 101.91.140.124/32
- 101.91.140.224/32
- 122.9.13.79/32
- 122.9.15.129/32

The complete reviewed HTTPDNS scope is covered after these additions. The
reviewed additions overlap neither the maintained PROXY-IP-SET nor the explicit
proxy service supplements. Mainland allocation overlap is expected: rejection
precedes direct routing. Host scope is retained, with no parent subnet expansion.
Source agreement records maintained list membership, not independent traffic or
blocking-rate evidence. Other advertising, botnet and shared hosting candidates
require a separate scope review. Current DNS answers were also sampled: they
differ from these maintained HTTPDNS snapshots and were not used to infer
exclusive ownership or to pin shared CDN networks.

## Tencent START HTTPDNS

The maintainer added 119.29.29.29/32 on 2026-11-29 after observing Tencent
START query the HTTPDNS endpoint on TCP port 80. The rule was removed on
2026-12-05 to allow that connection. DNSPod Public DNS also uses this address
on port 53.

## Mainland China public recursive DNS addresses

The 2026-11-29 review covers addresses published for public recursive DNS
services from mainland Chinese providers and the current addresses of their
identified encrypted DNS endpoints. Each addition covers an individual host
address across all destination ports.

| Service | IPv4 | IPv6 | References |
| --- | --- | --- | --- |
| AliDNS | `223.5.5.5`, `223.6.6.6` | `2400:3200::1`, `2400:3200:baba::1` | [Alibaba Cloud public DNS](https://help.aliyun.com/zh/dns/free-service-disclaimer) |
| DNSPod Public DNS | `1.12.12.12`, `120.53.53.53`, `1.12.34.56` | `2402:4e00::`, `2402:4e00:1::` | [Tencent Cloud device setup](https://cloud.tencent.com/document/product/302/110786), [DNSPod production encrypted endpoints](https://docs.dnspod.cn/notices/guan-yu-doh-dotdu-li-ce-shi-ipxia-xian-de-gong-gao/) |
| 114DNS | `114.114.114.110`, `114.114.114.114`, `114.114.114.119`, `114.114.115.110`, `114.114.115.115`, `114.114.115.119` | — | [114DNS access addresses](https://www.114dns.com/) |
| Baidu Public DNS | `180.76.76.76` | `2400:da00::6666` | [Baidu public DNS help](https://dudns.baidu.com/support/localdns/Address/index.html) |
| 360 Secure DNS | `101.226.4.6`, `218.30.118.6`, `123.125.81.6`, `140.207.198.6`, `101.198.198.198`, `101.198.199.200`, `101.198.192.33`, `101.198.193.29` | — | [360 DNS device setup](https://sdns.360.net/dnsPublic.html), [360 mobile DNS setup](https://sdns.360.net/mobile/dnsPublic.html) |
| CNNIC SDNS | `1.2.4.8`, `210.2.4.8` | — | [CNNIC recursive resolution](https://www.cnnic.cn/n4/2026/0105/c221-11459.html) |
| Volcengine PublicDNS | `180.184.1.1`, `180.184.2.2` | — | [TrafficRoute public DNS addresses](https://docs.volcengine.com/docs/traffic-route-dns-suite/vpc-designated-exit-ip-resolution-based-on-privatezone-forwarding?lang=zh) |
| OneDNS | `117.50.10.10`, `52.80.52.52`, `117.50.22.22`, `52.80.66.66`, `117.50.60.30`, `52.80.60.30`, `52.80.248.44`, `42.236.73.39`, `54.223.159.81` | `2400:7fc0:849e:200::4`, `2400:7fc0:849e:200::8`, `2404:c2c0:85d8:901::4`, `2404:c2c0:85d8:901::8` | [OneDNS personal service](https://www.onedns.net/personal), [AdGuard OneDNS connection settings](https://adguard-dns.io/kb/general/dns-providers/#onedns) |
| BII IPv6 Public DNS | — | `240c::6644`, `240c::6666` | [Public launch and access addresses](https://www.cww.net.cn/article?id=480956), [Prefix in RIPE RIS](https://stat.ripe.net/240c%3A%3A%2F48) |

Google Public DNS and Cloudflare DNS returned the same A records for
DNSPod's doh.pub, dot.pub and dns64.doh.pub, 360's doh.360.cn and dot.360.cn,
and OneDNS's doh.onedns.net, dot.onedns.net, doh-pure.onedns.net and
dot-pure.onedns.net during the review.

## Maintainer-selected IPv4 range

On 2026-12-20 the maintainer expanded the six 114DNS host rules above to
`114.114.112.0/21`. The rule covers all destination ports from `114.114.112.0`
through `114.114.119.255`, including 2,042 additional addresses. The 114DNS
reference above documents only the six published resolver addresses.

## Maintainer-selected network ranges

On 2026-12-20 the maintainer selected `114.230.172.0/22` for rejection across all ports.
STGame connected to `114.230.172.38` on TCP port 20006. Only this host was
observed in the session.

The maintainer also supplied 25 IPv4 and IPv6 prefixes labelled AS132203
and AS45090. The supplement preserves their exact union, including DNSPod
addresses. These broader rules apply to all services within the ranges.
They do not track future ASN announcements.

## Source attribution and snapshots

SukkaW/Surge, Reject Non-IP:

- Source: https://ruleset.skk.moe/List/non_ip/reject.conf
- SHA-256: a20731d45036217728e6324ac46acc34cf1b0ab077b63424c24fc500aa7a7d12
- Bytes: 13667

blackmatrix7/ios_rule_script, BlockHttpDNS:

- Source: https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/BlockHttpDNS/BlockHttpDNS.list
- SHA-256: 52753614063eff40364dcbdbbcea14f974409e197c0fe71fa716baa6fb518051
- Bytes: 2403

Sukka's source data retains its upstream AGPL-3.0 terms and attribution:
https://github.com/SukkaW/Surge and https://www.gnu.org/licenses/agpl-3.0.html.
blackmatrix7's source attribution and download URL are retained above. The
repository's original code licence remains recorded in the root LICENSE file.

The automated base IP import remains AdGuard Registry filter 1. These reviewed
manual supplements are maintained separately and are preserved by every build.
