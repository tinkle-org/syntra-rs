# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0](https://github.com/tinkle-org/syntra-rs/compare/syntra-runtime-v1.0.0-rc.12...syntra-runtime-v1.0.0) - 2027-01-01

### Fixed

- *(release)* handle yanked prerelease baseline dependency ([#101](https://github.com/tinkle-org/syntra-rs/pull/101))

## [1.0.0-rc.12](https://github.com/tinkle-org/syntra-rs/compare/syntra-runtime-v1.0.0-rc.11...syntra-runtime-v1.0.0-rc.12) - 2026-12-08

### Added

- *(ffi)* [**breaking**] add UniFFI host-policy lifecycle, limits, try_notify, and cancel observer ([#81](https://github.com/tinkle-org/syntra-rs/pull/81))

## [1.0.0-rc.11](https://github.com/tinkle-org/syntra-rs/compare/syntra-runtime-v1.0.0-rc.10...syntra-runtime-v1.0.0-rc.11) - 2026-12-05

### Added

- *(ffi)* [**breaking**] add UniFFI request timing and terminal receipts ([#79](https://github.com/tinkle-org/syntra-rs/pull/79))

## [1.0.0-rc.9](https://github.com/tinkle-org/syntra-rs/compare/syntra-runtime-v1.0.0-rc.8...syntra-runtime-v1.0.0-rc.9) - 2026-12-04

### Added

- *(go)* expand Rust-backed SDK and unify releases ([#69](https://github.com/tinkle-org/syntra-rs/pull/69))

### Other

- release v1.0.0-rc.8 ([#70](https://github.com/tinkle-org/syntra-rs/pull/70))
- *(syntra)* [**breaking**] restore the rc.7 Rust-only baseline ([#72](https://github.com/tinkle-org/syntra-rs/pull/72))

## [1.0.0-rc.8](https://github.com/tinkle-org/syntra-rs/compare/syntra-runtime-v1.0.0-rc.7...syntra-runtime-v1.0.0-rc.8) - 2026-12-04

### Added

- *(go)* expand Rust-backed SDK and unify releases ([#69](https://github.com/tinkle-org/syntra-rs/pull/69))

### Other

- *(syntra)* [**breaking**] restore the rc.7 Rust-only baseline ([#72](https://github.com/tinkle-org/syntra-rs/pull/72))

## [1.0.0-rc.7](https://github.com/tinkle-org/syntra-rs/compare/syntra-runtime-v1.0.0-rc.6...syntra-runtime-v1.0.0-rc.7) - 2026-11-28

### Added

- *(wire)* [**breaking**] restore Protobuf with fewer allocations ([#55](https://github.com/tinkle-org/syntra-rs/pull/55))
- *(wire)* [**breaking**] adopt Bebop v3 for Syntra ([#54](https://github.com/tinkle-org/syntra-rs/pull/54))

### Other

- *(transport)* add mixed-traffic loopback baseline ([#59](https://github.com/tinkle-org/syntra-rs/pull/59))

## [1.0.0-rc.6](https://github.com/tinkle-org/syntra-rs/compare/syntra-runtime-v1.0.0-rc.5...syntra-runtime-v1.0.0-rc.6) - 2026-11-23

### Added

- *(runtime)* support authority-selected terminal outcomes ([#45](https://github.com/tinkle-org/syntra-rs/pull/45))

## [1.0.0-rc.4](https://github.com/tinkle-org/syntra-rs/compare/syntra-runtime-v1.0.0-rc.3...syntra-runtime-v1.0.0-rc.4) - 2026-11-08

### Added

- *(runtime)* implement lifecycle unlock checks for transient output readers ([#33](https://github.com/tinkle-org/syntra-rs/pull/33))
- *(runtime)* add request-wide host budgets ([#31](https://github.com/tinkle-org/syntra-rs/pull/31))

### Other

- *(runtime)* centralize request admission checks ([#32](https://github.com/tinkle-org/syntra-rs/pull/32))

## [1.0.0-rc.3](https://github.com/tinkle-org/syntra-rs/compare/syntra-runtime-v1.0.0-rc.2...syntra-runtime-v1.0.0-rc.3) - 2026-11-06

### Added

- add opt-in scoped terminal receipts over native TCP ([#28](https://github.com/tinkle-org/syntra-rs/pull/28))

### Added

- Default-disabled scoped terminal receipts through `Handler::handle_with_context`,
  `RequestContext::retire`, and `terminal::{Policy, Authority, Transition, Observation}`.
  The runtime fences ordinary dispatch/output, closes recovery attachments before
  transition, and requires fresh exact-owned evidence with a strictly newer,
  stable committed revision. Return the resulting `HandlerOutcome` promptly;
  it does not await its own output or prove peer receipt or joined cleanup.
- Retained authority execution and cleanup ownership across waiter loss and
  deadlines. Terminal output requires the coordinated native TCP driver; raw,
  WASM, FFI, and non-TCP paths are unsupported and refuse before terminal effects.
  Ordinary withdrawal and wire messages are unchanged. See the
  [SDK API and support boundaries](../../TERMINAL_RECEIPT_DESIGN.md).

## [1.0.0-rc.2](https://github.com/tinkle-org/syntra-rs/compare/syntra-runtime-v1.0.0-rc.1...syntra-runtime-v1.0.0-rc.2) - 2026-11-05

### Added

- [**breaking**] implement Phase 2 Core/RPC and Phase 3 recovery alignment to accepted SDD v1 ([#16](https://github.com/tinkle-org/syntra-rs/pull/16))
- align SC1 v1 with accepted RFC 0007 profile ([#15](https://github.com/tinkle-org/syntra-rs/pull/15))
- canonical SC1 WSS lifecycle with emission gate ([#11](https://github.com/tinkle-org/syntra-rs/pull/11))
- add SC1 connectivity and benchmarks ([#10](https://github.com/tinkle-org/syntra-rs/pull/10))

### Fixed

- pin committed candidate provenance and repair file-store lock release ([#21](https://github.com/tinkle-org/syntra-rs/pull/21))

### Other

- *(deps)* bump sha2 from 0.10.9 to 0.11.1 ([#19](https://github.com/tinkle-org/syntra-rs/pull/19))
- extract existing Rust implementation from syntra ([#1](https://github.com/tinkle-org/syntra-rs/pull/1))
