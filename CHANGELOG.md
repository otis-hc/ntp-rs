# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Before 1.0, breaking changes land in minor releases (`0.x`). Patch releases stay
compatible.

## [Unreleased]

### Added

- The `server` feature adds `TimeServer` for NTP versions 1 through 4.
  Set its `Reference` to the system clock or a client `Measurement`.
- With an NTS backend, `KeServer` issues cookies for a `TimeServer` and
  supports certificate renewal while serving. See the `server` example.
- `Error::Listen` and `Error::Certificate`, which only servers return.

### Changed

- **Breaking:** the client is behind the new `client` feature, which is on by
  default. With `default-features = false`, add `client`.
- **Breaking:** NTS key exchange refuses elliptic curves under 384 bits, which
  [NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines) deprecates
  and disallows after 2027: P-256 and Ed25519 signatures in certificates, chains
  and handshakes, and P-256 and X25519 key exchange outside the ML-KEM hybrids.
  Servers with such a certificate fail with `Error::Tls`: give yours a P-384 or
  RSA one.
- `servers::nts()` has `time.dfm.dk` in place of `time.cloudflare.com`, whose
  certificate has a P-256 key. `servers::ntp()` keeps Cloudflare.

### Fixed

- An NTS NAK ends a session only if no valid response follows it before the
  timeout (RFC 8915 §5.7). NAKs are unauthenticated, so a forged one could
  discard the cookies and force a new key exchange.
- NTS key exchange tries a server's addresses 250 ms apart (RFC 8305). An
  address that never answered, such as a broken IPv6 route, used up the whole
  timeout.

## [0.1.0] - 2026-12-22

Initial release.

### Added

- A Tokio client for NTPv4 and Network Time Security (NTS). Query a single
  server or combine measurements from multiple servers and pools.
- Clock filtering, majority selection and inverse-distance weighting. Each
  measurement reports the offset, root distance, jitter and leap indicator,
  along with the sources used, rejected or set aside.
- Linux kernel transmit and receive timestamps, with a userspace fallback.
- NTS key exchange over TLS 1.3, cached sessions, single-use cookies and
  retry backoff. The default backend is `glomar`. The `aws-lc-rs` backend
  is optional. Disable default features for plain NTP.
- Per-server `prefer`, `noselect`, `trust`, `min_stratum` and `max_delay` options.
- `Sources` for periodic measurements, with per-source history, temporary
  bans and replacement from spares or fresh pool lookups.

[0.1.0]: https://crates.io/crates/ntp-rs/0.1.0
