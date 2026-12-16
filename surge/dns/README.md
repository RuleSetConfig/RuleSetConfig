# Rust DoH for Surge

Import [RustDoH.sgmodule](https://raw.githubusercontent.com/RuleSetConfig/RuleSetConfig/main/surge/dns/RustDoH.sgmodule) into Surge and set its `doh` argument to your full HTTPS endpoint. The module references the published script and both host lists. Percent-encode the entire DoH argument if its URL contains
`&`. The script delegates to standard Surge DNS when `doh` is empty or the query is for a configured upstream's own hostname.

| First matching list | Scope | Resolver |
| --- | --- | --- |
| [HOST_SYS.list](HOST_SYS.list) | `dmit.io` and its descendants | System DNS |
| [HOST_DNS.list](HOST_DNS.list) | Regular domain names via `HOSTNAME-TYPE,DOMAIN` | Rust DoH |

Keep `HOST_SYS.list` first in the `[Host]` section. If you merge the entries into a profile with explicit bootstrap addresses or other DNS exceptions, place those entries before the broad DNS rule. The module uses binary HTTPS POST, queries A and AAAA concurrently, and keeps answers from either family when the other has none. It uses `DIRECT` and omits ECS by default. Set `fallback=1` to allow Surge's standard resolver on upstream failure.

Use an engine that exposes WebAssembly. The bundled script was tested in the JavaScriptCore engine of Surge Mac 6.13.0. See the [Surge local DNS mapping](https://manual.nssurge.com/dns/local-dns-mapping.html) and [hostname-type rules](https://manual.nssurge.com/rules/protocol-and-network.html) documentation for the mapping rules.

## Build

Rust handles DNS wire encoding, decoding, response validation and TTL calculation. Surge's JavaScript API handles HTTPS requests. Build the self-contained `RustDoH.js` from this directory with Rust and Python 3.

```sh
rustup target add wasm32-unknown-unknown
cargo test --locked
python3 build.py
```

This component is licensed under [GPL-3.0-only](../../LICENSE). It was developed with reference to [xream's Surge DNS script](https://github.com/xream/scripts/blob/main/surge/modules/dns/dns.js).
