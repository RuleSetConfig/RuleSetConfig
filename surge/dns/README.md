# SCRIPT_DNS for Surge

Add the following entries to the existing `[Script]` and `[Host]` sections.
Replace `https://doh.example.net/dns-query` with your full HTTPS DNS endpoint.
Percent-encode the entire `doh` value if the endpoint URL contains `&`.

```ini
[Script]
SCRIPT_DNS = type=dns,script-path=https://raw.githubusercontent.com/RuleSetConfig/RuleSetConfig/main/surge/dns/SCRIPT_DNS.js,engine=jsc,timeout=12,argument="type=dual&doh=https://doh.example.net/dns-query&method=post&edns=off&fallback=0&log=0&policy=DIRECT"

[Host]
DOMAIN-SET:https://raw.githubusercontent.com/RuleSetConfig/RuleSetConfig/main/surge/dns/HOST_SYS.list = server:system
RULE-SET:https://raw.githubusercontent.com/RuleSetConfig/RuleSetConfig/main/surge/dns/HOST_DNS.list = script:SCRIPT_DNS
```

| First matching list | Scope | Resolver |
| --- | --- | --- |
| [HOST_SYS.list](HOST_SYS.list) | `dmit.io` and its descendants, plus the exact hosts `api.termius.com` and `stun.sgponte.com` | System DNS |
| [HOST_DNS.list](HOST_DNS.list) | Regular domain names via `HOSTNAME-TYPE,DOMAIN` | Rust DoH |

Keep the system DNS entry above the Rust DoH entry. Place any explicit
upstream bootstrap addresses or other DNS exceptions above the broad DNS rule.

The script queries A and AAAA concurrently over HTTPS POST and keeps valid
answers from either family. The example uses `DIRECT` with ECS disabled. Set
`fallback=1` to allow standard Surge DNS on upstream failure. The script
delegates to standard Surge DNS when `doh` is empty or the query targets an
upstream's own hostname.

Use an engine that exposes WebAssembly. The bundled script was tested in the JavaScriptCore engine of Surge Mac 6.13.0. See the [Surge local DNS mapping](https://manual.nssurge.com/dns/local-dns-mapping.html) and [hostname-type rules](https://manual.nssurge.com/rules/protocol-and-network.html) documentation for the mapping rules.

## Build

Rust handles DNS wire encoding, decoding, response validation and TTL calculation. Surge's JavaScript API handles HTTPS requests. Build the self-contained `SCRIPT_DNS.js` from this directory with Rust and Python 3.

```sh
rustup target add wasm32-unknown-unknown
cargo test --locked
python3 build.py
```

This component is licensed under [GPL-3.0-only](../../LICENSE). It was developed with reference to [xream's Surge DNS script](https://github.com/xream/scripts/blob/main/surge/modules/dns/dns.js).
