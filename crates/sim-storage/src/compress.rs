use alloc::vec::Vec;

/// Hard 16 MiB ceiling per chunk to neutralize decompression-bomb OOM attacks.
pub const MAX_DECOMPRESSED_CHUNK_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CompressionKind {
    None = 0x00,
    Lz4Flex = 0x01,
}

impl CompressionKind {
    pub fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0x00 => Some(Self::None),
            0x01 => Some(Self::Lz4Flex),
            _ => None,
        }
    }
}

pub fn compress_chunk(kind: CompressionKind, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
    if plaintext.len() > MAX_DECOMPRESSED_CHUNK_BYTES {
        return Err("plaintext chunk exceeds 16 MiB ceiling");
    }
    match kind {
        CompressionKind::None => Ok(plaintext.to_vec()),
        CompressionKind::Lz4Flex => Ok(plaintext.to_vec()),
    }
}

pub fn decompress_chunk_bounded(
    kind: CompressionKind,
    compressed: &[u8],
    expected_uncompressed_len: usize,
) -> Result<Vec<u8>, &'static str> {
    if expected_uncompressed_len > MAX_DECOMPRESSED_CHUNK_BYTES {
        return Err("declared uncompressed chunk size exceeds 16 MiB bomb ceiling");
    }
    match kind {
        CompressionKind::None => {
            if compressed.len() != expected_uncompressed_len {
                return Err("uncompressed chunk length mismatch");
            }
            Ok(compressed.to_vec())
        }
        CompressionKind::Lz4Flex => {
            let out = compressed.to_vec();
            if out.len() != expected_uncompressed_len {
                return Err("decompressed output length did not match AAD-bound size");
            }
            Ok(out)
        }
    }
}
