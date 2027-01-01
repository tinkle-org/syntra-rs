# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0](https://github.com/tinkle-org/syntra-rs/compare/syntra-core-v1.0.0-rc.12...syntra-core-v1.0.0) - 2027-01-01

### Fixed

- *(release)* handle yanked prerelease baseline dependency ([#101](https://github.com/tinkle-org/syntra-rs/pull/101))

## [1.0.0-rc.9](https://github.com/tinkle-org/syntra-rs/compare/syntra-core-v1.0.0-rc.8...syntra-core-v1.0.0-rc.9) - 2026-12-04

### Added

- *(go)* expand Rust-backed SDK and unify releases ([#69](https://github.com/tinkle-org/syntra-rs/pull/69))

### Other

- release v1.0.0-rc.8 ([#70](https://github.com/tinkle-org/syntra-rs/pull/70))
- *(syntra)* [**breaking**] restore the rc.7 Rust-only baseline ([#72](https://github.com/tinkle-org/syntra-rs/pull/72))

## [1.0.0-rc.8](https://github.com/tinkle-org/syntra-rs/compare/syntra-core-v1.0.0-rc.7...syntra-core-v1.0.0-rc.8) - 2026-12-04

### Added

- *(go)* expand Rust-backed SDK and unify releases ([#69](https://github.com/tinkle-org/syntra-rs/pull/69))

### Other

- *(syntra)* [**breaking**] restore the rc.7 Rust-only baseline ([#72](https://github.com/tinkle-org/syntra-rs/pull/72))

## [1.0.0-rc.7](https://github.com/tinkle-org/syntra-rs/compare/syntra-core-v1.0.0-rc.6...syntra-core-v1.0.0-rc.7) - 2026-11-28

### Added

- *(wire)* [**breaking**] restore Protobuf with fewer allocations ([#55](https://github.com/tinkle-org/syntra-rs/pull/55))
- *(wire)* [**breaking**] adopt Bebop v3 for Syntra ([#54](https://github.com/tinkle-org/syntra-rs/pull/54))

### Fixed

- *(wire)* eliminate redundant Protobuf request decoding ([#56](https://github.com/tinkle-org/syntra-rs/pull/56))

### Other

- *(transport)* add mixed-traffic loopback baseline ([#59](https://github.com/tinkle-org/syntra-rs/pull/59))
- *(wire)* add differential Protobuf decoder checks ([#58](https://github.com/tinkle-org/syntra-rs/pull/58))
- *(transport)* add security checks and benchmark baselines ([#51](https://github.com/tinkle-org/syntra-rs/pull/51))

## [1.0.0-rc.6](https://github.com/tinkle-org/syntra-rs/compare/syntra-core-v1.0.0-rc.5...syntra-core-v1.0.0-rc.6) - 2026-11-23

### Fixed

- repair Windows native validation clock and harden required CI gate ([#42](https://github.com/tinkle-org/syntra-rs/pull/42))

### Other

- *(deps)* bump criterion from 0.5.1 to 0.8.2 ([#40](https://github.com/tinkle-org/syntra-rs/pull/40))

## [1.0.0-rc.4](https://github.com/tinkle-org/syntra-rs/compare/syntra-core-v1.0.0-rc.3...syntra-core-v1.0.0-rc.4) - 2026-11-08

### Added

- *(runtime)* add request-wide host budgets ([#31](https://github.com/tinkle-org/syntra-rs/pull/31))

## [1.0.0-rc.2](https://github.com/tinkle-org/syntra-rs/compare/syntra-core-v1.0.0-rc.1...syntra-core-v1.0.0-rc.2) - 2026-11-05

### Added

- [**breaking**] consolidate native networking in syntra-net ([#23](https://github.com/tinkle-org/syntra-rs/pull/23))
- [**breaking**] implement Phase 2 Core/RPC and Phase 3 recovery alignment to accepted SDD v1 ([#16](https://github.com/tinkle-org/syntra-rs/pull/16))
- add SC1 connectivity and benchmarks ([#10](https://github.com/tinkle-org/syntra-rs/pull/10))

### Other

- extract existing Rust implementation from syntra ([#1](https://github.com/tinkle-org/syntra-rs/pull/1))
