# ntp-rs

[![docs.rs](https://img.shields.io/docsrs/ntp-rs)](https://docs.rs/ntp-rs)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-blue)](https://tee-git.com/hacer-bark/ntp-rs/blob/main/Cargo.toml)
[![License: 0BSD](https://img.shields.io/badge/license-0BSD-blue)](https://tee-git.com/hacer-bark/ntp-rs/blob/main/LICENSE)

A Rust client and server for [NTP](https://www.rfc-editor.org/rfc/rfc5905) and
[NTS](https://www.rfc-editor.org/rfc/rfc8915) on `tokio`: precise time
from several servers, authenticated with Network Time Security.

It measures the clock. Setting it is left to the caller.

## Features

- **Selection:** concurrent queries, the RFC 5905 intersection
  algorithm, at least three agreeing servers by default.
- **Accuracy:** kernel send and receive timestamps on Linux
  (`SO_TIMESTAMPING`), lowest-delay exchange of each burst.
- **NTS:** TLS 1.3 key exchange, `AEAD_AES_SIV_CMAC_256` and
  `AEAD_AES_128_GCM_SIV`, single-use client cookies. Outside ML-KEM
  hybrids, key exchange rejects elliptic curves under 384 bits, which
  [NIST disallows after 2027](https://csrc.nist.gov/projects/crypto-transitions/timelines).
- **Privacy:** data-minimized requests from a fresh random port.
- **Pools:** NTP Pool zones expand to their addresses and combine
  with fixed servers.
- **Long-running:** `Sources` bans bad servers and replaces them
  with spares or fresh pool members.
- **Chrony options:** `prefer`, `noselect`, `trust`, `minstratum`,
  `maxdelay` per server.
- **Server:** NTP and NTS, for the system clock or for the time the
  client measures. UDP replies never exceed the request size, and
  key exchanges are limited per client.

## Install

```toml
[dependencies]
ntp-rs = "0.2"
tokio = { version = "1", features = ["macros", "rt"] }
```

## Example

```rust
use ntp_rs::{Client, Config};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), ntp_rs::Error> {
    let client = Client::new(Config::default());
    let time = client.measure_well_known().await?;
    println!("Offset {} ± {:?}", time.offset, time.root_distance);
    Ok(())
}
```

`cargo run --example measure` also queries each built-in server.

### Server

Enable `server` alongside the default features. This example assumes
a GPS receiver disciplines the system clock. Supply your certificate
chain and private key in PEM format.

```rust
use ntp_rs::{KeServer, Reference, TimeServer};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server = TimeServer::new(Reference::system(1, *b"GPS\0"));
    let chain = std::fs::read("fullchain.pem")?;
    let key = std::fs::read("privkey.pem")?;
    let ke = KeServer::new(&server, &chain, &key)?;
    tokio::try_join!(
        server.listen("0.0.0.0:123".parse()?),
        ke.listen("0.0.0.0:4460".parse()?),
    )?;
    Ok(())
}
```

From a checkout, `cargo run --features server --example server`
serves the client's measurements on `127.0.0.1:1123` without
setting the system clock.

## Feature flags

| Feature | Default | Effect |
|---|---|---|
| `client` | yes | The client |
| `server` | no | The server |
| `glomar` | yes | NTS with [glomar](https://docs.rs/glomar), both AEADs |
| `aws-lc-rs` | no | NTS with [aws-lc-rs](https://docs.rs/aws-lc-rs), GCM-SIV only |

At least one of `client` and `server` is needed. Without a backend,
only plain NTP is available. For a plain server, use
`default-features = false, features = ["server"]`. For an NTS
server, prefer `glomar`. The `aws-lc-rs` backend takes precedence
when both are enabled and lacks the mandatory SIV-CMAC algorithm.

## Docs

- [How a measurement works](https://docs.rs/ntp-rs/latest/ntp_rs/#how-a-measurement-works)
- [Long-running use](https://docs.rs/ntp-rs/latest/ntp_rs/#long-running-use)
- [Per-server options](https://docs.rs/ntp-rs/latest/ntp_rs/#per-server-options)
- [Built-in servers](https://docs.rs/ntp-rs/latest/ntp_rs/#built-in-servers)
- [Security](https://docs.rs/ntp-rs/latest/ntp_rs/#security)

## License

Licensed under the
[0BSD license](https://tee-git.com/hacer-bark/ntp-rs/blob/main/LICENSE).

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this crate shall be licensed as above,
without any additional terms or conditions.
