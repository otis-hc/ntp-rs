# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Before 1.0, breaking changes land in minor releases (`0.x`). Patch releases stay
compatible.

## [Unreleased]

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
