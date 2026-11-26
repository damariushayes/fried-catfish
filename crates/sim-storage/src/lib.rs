#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod adapters;
pub mod compress;
pub mod snapshot;
pub mod vault;

use alloc::vec::Vec;
use sim_contract::ContractError;
use sim_kernel_core::SimulationEngine;
use thiserror::Error;

pub use adapters::{SnapshotIndexAdapter, VaultObjectStoreAdapter};
pub use compress::{CompressionKind, MAX_DECOMPRESSED_CHUNK_BYTES};
pub use snapshot::{SnapshotCodec, SnapshotImage};
pub use vault::{
    inspect_vault_header, open_vault_to_snapshot, seal_snapshot_to_vault, VaultCipher,
    VaultHeaderInfo, VaultManifest, VaultMasterKey, VaultSealParams, VAULT_HEADER_BYTES,
    VAULT_MAGIC,
};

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

/// High-level helper sealing a live `SimulationEngine` directly into a `.simvault` byte vector.
pub fn seal_engine_snapshot(
    engine: &SimulationEngine,
    master_key: &VaultMasterKey,
    params: &VaultSealParams,
) -> Result<Vec<u8>, StorageError> {
    let snap = SnapshotCodec::encode_engine(engine)?;
    seal_snapshot_to_vault(&snap, engine.merkle_root(), master_key, params)
}
