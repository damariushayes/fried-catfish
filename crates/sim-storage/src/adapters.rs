use alloc::string::String;
use alloc::vec::Vec;

/// Host-side metadata index trait (e.g., Postgres) kept strictly outside `sim-kernel-core`.
pub trait SnapshotIndexAdapter: Send + Sync {
    type Error;

    fn record_provenance(
        &self,
        vault_id: [u8; 16],
        tick: u64,
        merkle_root: [u8; 32],
        object_uri: &str,
    ) -> Result<(), Self::Error>;

    fn lookup_root(&self, vault_id: [u8; 16]) -> Result<Option<[u8; 32]>, Self::Error>;
}

/// Host-side blob store trait (e.g., S3 / filesystem) kept strictly outside `sim-kernel-core`.
pub trait VaultObjectStoreAdapter: Send + Sync {
    type Error;

    fn put_vault_blob(
        &self,
        vault_id: [u8; 16],
        ciphertext_bytes: &[u8],
    ) -> Result<String, Self::Error>;

    fn get_vault_blob(&self, vault_id: [u8; 16]) -> Result<Vec<u8>, Self::Error>;
}
