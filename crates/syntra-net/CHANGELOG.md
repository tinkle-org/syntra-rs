# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0](https://github.com/tinkle-org/syntra-rs/compare/syntra-net-v1.0.0-rc.12...syntra-net-v1.0.0) - 2027-01-01

### Fixed

- *(release)* handle yanked prerelease baseline dependency ([#101](https://github.com/tinkle-org/syntra-rs/pull/101))
- *(deps)* consolidate dependency updates and clear scheduled audit ([#97](https://github.com/tinkle-org/syntra-rs/pull/97))

## [1.0.0-rc.12](https://github.com/tinkle-org/syntra-rs/compare/syntra-net-v1.0.0-rc.11...syntra-net-v1.0.0-rc.12) - 2026-12-08

### Added

- *(ffi)* [**breaking**] add UniFFI host-policy lifecycle, limits, try_notify, and cancel observer ([#81](https://github.com/tinkle-org/syntra-rs/pull/81))

## [1.0.0-rc.11](https://github.com/tinkle-org/syntra-rs/compare/syntra-net-v1.0.0-rc.10...syntra-net-v1.0.0-rc.11) - 2026-12-05

### Added

- *(ffi)* [**breaking**] add UniFFI request timing and terminal receipts ([#79](https://github.com/tinkle-org/syntra-rs/pull/79))

## [1.0.0-rc.9](https://github.com/tinkle-org/syntra-rs/compare/syntra-net-v1.0.0-rc.8...syntra-net-v1.0.0-rc.9) - 2026-12-04

### Added

- *(go)* expand Rust-backed SDK and unify releases ([#69](https://github.com/tinkle-org/syntra-rs/pull/69))

### Other

- release v1.0.0-rc.8 ([#70](https://github.com/tinkle-org/syntra-rs/pull/70))
- *(deps)* bump sha2 from 0.11.1 to 0.11.3 ([#71](https://github.com/tinkle-org/syntra-rs/pull/71))
- *(syntra)* [**breaking**] restore the rc.7 Rust-only baseline ([#72](https://github.com/tinkle-org/syntra-rs/pull/72))

## [1.0.0-rc.8](https://github.com/tinkle-org/syntra-rs/compare/syntra-net-v1.0.0-rc.7...syntra-net-v1.0.0-rc.8) - 2026-12-04

### Added

- *(go)* expand Rust-backed SDK and unify releases ([#69](https://github.com/tinkle-org/syntra-rs/pull/69))

### Other

- *(deps)* bump sha2 from 0.11.1 to 0.11.3 ([#71](https://github.com/tinkle-org/syntra-rs/pull/71))
- *(syntra)* [**breaking**] restore the rc.7 Rust-only baseline ([#72](https://github.com/tinkle-org/syntra-rs/pull/72))

## [1.0.0-rc.7](https://github.com/tinkle-org/syntra-rs/compare/syntra-net-v1.0.0-rc.6...syntra-net-v1.0.0-rc.7) - 2026-11-28

### Added

- *(wire)* [**breaking**] restore Protobuf with fewer allocations ([#55](https://github.com/tinkle-org/syntra-rs/pull/55))
- *(wire)* [**breaking**] adopt Bebop v3 for Syntra ([#54](https://github.com/tinkle-org/syntra-rs/pull/54))

### Other

- *(transport)* add mixed-traffic loopback baseline ([#59](https://github.com/tinkle-org/syntra-rs/pull/59))
- *(deps)* bump rusqlite from 0.42.0 to 0.43.0 ([#49](https://github.com/tinkle-org/syntra-rs/pull/49))
- *(transport)* add security checks and benchmark baselines ([#51](https://github.com/tinkle-org/syntra-rs/pull/51))

## [1.0.0-rc.6](https://github.com/tinkle-org/syntra-rs/compare/syntra-net-v1.0.0-rc.5...syntra-net-v1.0.0-rc.6) - 2026-11-23

### Added

- *(runtime)* support authority-selected terminal outcomes ([#45](https://github.com/tinkle-org/syntra-rs/pull/45))

### Fixed

- *(net)* stabilize scheduled HTTP validation ([#46](https://github.com/tinkle-org/syntra-rs/pull/46))

### Other

- *(deps)* bump rusqlite from 0.41.0 to 0.42.0 ([#44](https://github.com/tinkle-org/syntra-rs/pull/44))
- *(deps)* bump criterion from 0.5.1 to 0.8.2 ([#40](https://github.com/tinkle-org/syntra-rs/pull/40))

## [1.0.0-rc.5](https://github.com/tinkle-org/syntra-rs/compare/syntra-net-v1.0.0-rc.4...syntra-net-v1.0.0-rc.5) - 2026-11-09

### Fixed

- *(net)* make terminal receipt commit-gap tests deterministic ([#36](https://github.com/tinkle-org/syntra-rs/pull/36))
- repair scheduled validation and patch bundled SQLite via Rust 1.89 ([#35](https://github.com/tinkle-org/syntra-rs/pull/35))

## [1.0.0-rc.4](https://github.com/tinkle-org/syntra-rs/compare/syntra-net-v1.0.0-rc.3...syntra-net-v1.0.0-rc.4) - 2026-11-08

### Added

- *(runtime)* add request-wide host budgets ([#31](https://github.com/tinkle-org/syntra-rs/pull/31))

## [1.0.0-rc.3](https://github.com/tinkle-org/syntra-rs/compare/syntra-net-v1.0.0-rc.2...syntra-net-v1.0.0-rc.3) - 2026-11-06

### Added

- add opt-in scoped terminal receipts over native TCP ([#28](https://github.com/tinkle-org/syntra-rs/pull/28))

### Added

- Opt-in native TCP terminal receipts through
  `AuthenticatorFactory::terminal_receipt(&VerifiedIdentity)`. The per-binding
  typed authority replaces ordinary connection authorization; combining a policy
  with an independent generic connection guard is refused. Full-frame barriers,
  fresh authority gates, and retained ciphertext prevent new ordinary egress or
  receipt replay after fencing. Local writing is not a delivery guarantee.
- Native TCP receipt tests and a volatile loopback fixture. Raw/custom record,
  WS/WSS, HTTP/HTTPS, WASM, and FFI compositions have no terminal support and
  refuse before terminal effects. Defaults and wire inputs remain unchanged;
  loss never automatically retries the application mutation. See the
  [SDK API, support, and evidence limits](../../TERMINAL_RECEIPT_DESIGN.md).

## [1.0.0-rc.2](https://github.com/tinkle-org/syntra-rs/releases/tag/syntra-net-v1.0.0-rc.2) - 2026-11-05

### Added

- *(net)* enable crates.io publication ([#26](https://github.com/tinkle-org/syntra-rs/pull/26))
- [**breaking**] consolidate native networking in syntra-net ([#23](https://github.com/tinkle-org/syntra-rs/pull/23))

### Fixed

- harden RC release workflow and validation ([#24](https://github.com/tinkle-org/syntra-rs/pull/24))

### Other

- release v1.0.0-rc.2 ([#14](https://github.com/tinkle-org/syntra-rs/pull/14))
