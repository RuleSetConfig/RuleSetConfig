# Rejection filter attribution

- AdGuard DNS filter by AdGuard. The [registry download](https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt),
  [source project](https://github.com/AdguardTeam/AdGuardSDNSFilter) and
  [GNU GPL v3 licence](https://github.com/AdguardTeam/AdGuardSDNSFilter/blob/master/LICENSE)
  describe the upstream list and its component filters.
- AdAway Default Blocklist by the AdAway contributors, including Kicelo and
  Dominik Schuermann. The [registry download](https://adguardteam.github.io/HostlistsRegistry/assets/filter_2.txt),
  [original hosts file](https://github.com/AdAway/adaway.github.io/blob/master/hosts.txt)
  and [CC BY 3.0 licence](https://creativecommons.org/licenses/by/3.0/) supply
  the attribution and terms for this feed.

RuleSetConfig converts supported entries to Surge and sing-box syntax, applies
hostname and IP exceptions to the imported rules, and removes equivalent
coverage during generation. The [filter manifest](../metadata/filter.json)
identifies the downloaded snapshots and generated files by SHA-256.
