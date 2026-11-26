# fried-catfish

Deterministic simulation engine workspace with Rust crates, Python bindings, and WebAssembly support.

## Overview

`fried-catfish` is organized as a multi-crate Rust workspace designed around repeatable execution, clean data boundaries, and modular extensions:

- Core simulation contract, engine, storage, and CLI crates
- Python and WebAssembly interop layers
- Agent, rule compilation, and sandboxed runtime crates

## Local Development

Run `cargo check --workspace` and `cargo test --workspace` from the repository root.

> Note: Proprietary implementation details, adversarial test harnesses, and internal security/verification mechanics are intentionally omitted from this public distribution.
