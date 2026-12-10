# libmailautodetect

Mail account auto-detection in Rust using [Mozilla autoconfig](https://wiki.mozilla.org/Thunderbird:Autoconfiguration:ConfigFileFormat) (`config-v1.1.xml`) and [Thunderbird's ISPDB](https://github.com/thunderbird/autoconfig). Treats all server-supplied XML and redirect URLs as untrusted input and performs no network, DNS, or filesystem I/O at runtime.

## What it does

- **Bounded XML parser:** rejects DTDs, entities, and external references with strict size, depth, and element limits.
- **Validated `clientConfig` mapping:** accepts only lower-case LDH hostnames (never IP literals) and standard IMAP/SMTP ports (`993`, `143`, `465`, `587`), reporting every dropped entry with a reason code.
- **Fetch URL rules:** enforces HTTPS, forbids explicit ports, userinfo, IP literals, and HTTPS-to-HTTP downgrades, and caps redirects at 3 hops.
- **Compile-time ISPDB table & C ABI:** optional `ispdb` feature compiles a pinned ISPDB snapshot with direct and MX-host lookups; optional `capi` feature exposes `include/mailautodetect.h`.

## Usage

```rust
let cfg = mailautodetect::parse(body, "example.com")?;
let mut url = url::Url::parse("https://autoconfig.example.com/mail/config-v1.1.xml")?;
mailautodetect::check_url(&mut url)?;
let next = mailautodetect::next_hop(&url, location_header, hops_so_far)?;

// With feature "ispdb" (MAILAUTODETECT_ISPDB_DIR set at build time):
let hit = mailautodetect::ispdb::lookup("gmx.com", "gmx.com");
let by_mx = mailautodetect::ispdb::by_mx("mx00.emig.gmx.net", "gmx.net", "example.org");
```

## Testing

```sh
tools/container.sh tools/gate.sh            # fmt, clippy, test, fuzz, audit
```

## Reference

See [`docs/reference.md`](docs/reference.md) for parser bounds, known ISPDB limits, and cargo-fuzz coverage.

## Security and licence

Report security issues privately as described in [`SECURITY.md`](SECURITY.md). This repository is not accepting pull requests or issues at this time.

MIT ([`LICENSE`](LICENSE)). Unmodified ISPDB fuzz seed files under `fuzz/corpus/autoconfig/` are MPL-2.0; see [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
