# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.6](https://github.com/ExaDev/herald/compare/herald-v0.1.5...herald-v0.1.6) - 2026-12-28

### Fixed

- *(release)* list every shipped crate in release notes

## [0.1.5](https://github.com/ExaDev/herald/compare/herald-v0.1.4...herald-v0.1.5) - 2026-12-22

### Added

- *(content)* name where a write that was kept as a copy landed

## [0.1.4](https://github.com/ExaDev/herald/compare/herald-v0.1.3...herald-v0.1.4) - 2026-12-22

### Other

- stand the release down when a newer commit is on main

## [0.1.3](https://github.com/ExaDev/herald/compare/herald-v0.1.2...herald-v0.1.3) - 2026-12-22

### Added

- guard only Herald's routes in a product's router
- serve readable content as MCP resources
- show an operation's progress in a terminal
- serve streams, live two-way conversations
- serve content, bytes beside their metadata
- let a product shape a capability's terminal output

### Other

- release without waiting for a macOS runner
- pin release-plz 0.5.0 by its digest

## [0.1.1](https://github.com/ExaDev/herald/compare/herald-v0.1.0...herald-v0.1.1) - 2026-12-21

### Added

- expose capabilities as a versioned JSON API with a generated contract
- expose capabilities as MCP tools with the official SDK
- add the authentication and origin boundary for network adapters
- *(runtime)* bound the records a store keeps per caller
- add the protocol-free service seam that network adapters call
- add runtime shutdown and mark runtime-reported unknown outcomes
- add durable idempotent operations over the dispatcher
- retain detached in-process operations
- add in-process capability dispatch

### Fixed

- *(runtime)* state what a full quota and a retention drop mean to callers
- keep the store claimed while tasks run and authenticate remote identity
- scope runtime reads and own operations in the runtime
- audit interrupted policy and subscription failures
- validate and audit subscription outcomes
- remove redundant subscription borrows

### Other

- test on macOS and Windows, check every target, release from main
- license the workspace under MIT
- use rmcp-macros 3.8.0 to match rmcp
- use rmcp 3.8.0 and uuid 1.29.0, the newest at least seven days old
- *(http)* declare the rmcp client its tests use
- *(wire)* format the unavailable message
- add an opt-in read-only check against a physical device
- run the durable runtime on SQLite
- verify validation and schema versions through the real KVM client
- drive Herald through the real KVM client
- verify KVM control cancellation reports an unknown outcome
- exercise device status through dispatch
- verify interrupted subscription audit
- verify explicit cancellation delivery
- distinguish available runtime capabilities
- enforce product confirmation decisions
- distinguish cancellation from sender closure
- verify capability schema version isolation
- name the framework Herald
- define capability surface architecture
