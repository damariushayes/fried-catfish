#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod adapters;
pub mod compress;
pub mod snapshot;

use alloc::vec::Vec;
use sim_contract::ContractError;
use sim_kernel_core::SimulationEngine;
use thiserror::Error;

pub use adapters::{SnapshotIndexAdapter, VaultObjectStoreAdapter};
pub use compress::{CompressionKind, MAX_DECOMPRESSED_CHUNK_BYTES};
pub use snapshot::{SnapshotCodec, SnapshotImage};
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StorageError {
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),
    #[error("corrupt snapshot: {0}")]
    CorruptSnapshot(&'static str),
    #[error("corrupt .simvault container: {0}")]
    CorruptVault(&'static str),
    #[error("compression error: {0}")]
    Compression(&'static str),
    #[error("vault header key commitment verification failed")]
    KeyCommitmentMismatch,
    #[error("AEAD authentication failed")]
    AeadFailure,
}

/// High-level helper encoding a live `SimulationEngine` into a serialized snapshot byte vector.
pub fn seal_engine_snapshot(engine: &SimulationEngine) -> Result<Vec<u8>, StorageError> {
    let snap = SnapshotCodec::encode_engine(engine)?;
    Ok(snap)
}
