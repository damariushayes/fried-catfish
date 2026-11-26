# fried-catfish

Deterministic simulation workspace in Rust with Python and WebAssembly bridges.

## Overview

`fried-catfish` is structured as a modular Rust workspace focused on repeatable execution, clean data boundaries, and multi-target interoperability.

### Workspace Crates

- **Core & Execution:** `sim-contract`, `sim-kernel-core`, `sim-storage`, `sim-cli`
- **Language & Runtime Bridges:** `bindings-python`, `bindings-wasm`

## Getting Started

Run workspace checks and tests from the repository root:

```bash
cargo check --workspace
cargo test --workspace
Distribution Scope
This public repository contains the core workspace and interop crates. Proprietary components, internal verification harnesses, and sensitive implementation details are excluded.
