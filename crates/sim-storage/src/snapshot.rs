use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use sim_contract::{ColumnId, ConservationLedger, FieldColumn, StateTable};
use sim_kernel_core::{math, SimulationEngine};

use crate::StorageError;

pub const SNAPSHOT_MAGIC: [u8; 8] = *b"FCSN01\0\0";
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const SNAPSHOT_HEADER_BYTES: usize = 72;

/// Decoded deterministic engine state snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotImage {
    pub tick: u64,
    pub merkle_root: [u8; 32],
    pub state: StateTable,
    pub ledger: ConservationLedger,
}

/// Canonical little-endian binary snapshot encoder/decoder with IEEE-754 `-0.0` and NaN normalization.
#[derive(Debug, Clone, Copy)]
pub struct SnapshotCodec;

struct ByteCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], StorageError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(StorageError::CorruptSnapshot("cursor overflow"))?;
        if end > self.buf.len() {
            return Err(StorageError::CorruptSnapshot("unexpected EOF in snapshot"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, StorageError> {
        Ok(self.take(1)?[0])
    }

    fn read_u32_le(&mut self) -> Result<u32, StorageError> {
        let mut b = [0u8; 4];
        b.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64_le(&mut self) -> Result<u64, StorageError> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(b))
    }

    fn read_i64_le(&mut self) -> Result<i64, StorageError> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(i64::from_le_bytes(b))
    }

    fn read_i128_le(&mut self) -> Result<i128, StorageError> {
        let mut b = [0u8; 16];
        b.copy_from_slice(self.take(16)?);
        Ok(i128::from_le_bytes(b))
    }

    fn read_str(&mut self) -> Result<String, StorageError> {
        let len = self.read_u32_le()? as usize;
        if len > 4096 {
            return Err(StorageError::CorruptSnapshot("identifier exceeds 4096 bytes"));
        }
        let raw = self.take(len)?;
        let s = core::str::from_utf8(raw)
            .map_err(|_| StorageError::CorruptSnapshot("invalid UTF-8 identifier"))?;
        Ok(String::from(s))
    }

    fn is_exhausted(&self) -> bool {
        self.pos == self.buf.len()
    }
}

impl SnapshotCodec {
    pub fn encode_engine(engine: &SimulationEngine) -> Result<Vec<u8>, StorageError> {
        Self::encode_parts(
            engine.tick(),
            engine.merkle_root(),
            engine.state(),
            engine.ledger(),
        )
    }

    pub fn encode_parts(
        tick: u64,
        merkle_root: [u8; 32],
        state: &StateTable,
        ledger: &ConservationLedger,
    ) -> Result<Vec<u8>, StorageError> {
        ledger.verify_conservation()?;

        let mut id_to_name: BTreeMap<ColumnId, &str> = BTreeMap::new();
        for (name, &col_id) in state.column_names() {
            id_to_name.insert(col_id, name.as_str());
        }
        if id_to_name.len() != state.columns().len() {
            return Err(StorageError::CorruptSnapshot("column name map cardinality mismatch"));
        }

        let entity_count = state.entity_count();
        let col_count = state.columns().len() as u32;
        let pool_count = ledger.pool_names().len() as u32;

        let mut out = Vec::with_capacity(SNAPSHOT_HEADER_BYTES + entity_count * 16);
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        out.extend_from_slice(&SNAPSHOT_SCHEMA_VERSION.to_le_bytes());
        out.extend_from_slice(&tick.to_le_bytes());
        out.extend_from_slice(&merkle_root);
        out.extend_from_slice(&(entity_count as u64).to_le_bytes());
        out.extend_from_slice(&col_count.to_le_bytes());
        out.extend_from_slice(&pool_count.to_le_bytes());
        out.extend_from_slice(&ledger.total_supply().to_le_bytes());

        // Columns serialized strictly in ascending ColumnId order
        for (&col_id, col) in state.columns() {
            let name = id_to_name
                .get(&col_id)
                .copied()
                .ok_or(StorageError::CorruptSnapshot("missing column name"))?;
            out.extend_from_slice(&col_id.0.to_le_bytes());
            out.extend_from_slice(&(name.len() as u32).to_le_bytes());
            out.extend_from_slice(name.as_bytes());

            match col {
                FieldColumn::ScalarF64(vals) => {
                    out.push(0x01);
                    for &v in vals.iter() {
                        out.extend_from_slice(&math::canonicalize_f64_bits(v).to_le_bytes());
                    }
                }
                FieldColumn::FixedI128(vals) => {
                    out.push(0x02);
                    for &v in vals.iter() {
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                }
                FieldColumn::DiscreteI64(vals) => {
                    out.push(0x03);
                    for &v in vals.iter() {
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                }
                FieldColumn::BitFlagU64(vals) => {
                    out.push(0x04);
                    for &v in vals.iter() {
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                }
            }
        }

        // Pools serialized in canonical lexicographical name order
        let slice = ledger.pool_slice();
        for (pool_name, &idx) in ledger.pool_names() {
            let balance = slice
                .get(idx)
                .copied()
                .ok_or(StorageError::CorruptSnapshot("invalid pool index"))?;
            out.extend_from_slice(&(pool_name.len() as u32).to_le_bytes());
            out.extend_from_slice(pool_name.as_bytes());
            out.extend_from_slice(&balance.to_le_bytes());
        }

        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<SnapshotImage, StorageError> {
        let mut cur = ByteCursor::new(bytes);
        if cur.take(8)? != SNAPSHOT_MAGIC {
            return Err(StorageError::CorruptSnapshot("invalid snapshot magic"));
        }
        let version = cur.read_u32_le()?;
        if version != SNAPSHOT_SCHEMA_VERSION {
            return Err(StorageError::CorruptSnapshot("unsupported snapshot schema version"));
        }

        let tick = cur.read_u64_le()?;
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(cur.take(32)?);

        let entity_count_u64 = cur.read_u64_le()?;
        let entity_count = usize::try_from(entity_count_u64)
            .map_err(|_| StorageError::CorruptSnapshot("entity_count exceeds platform usize"))?;
        if entity_count > 10_000_000 {
            return Err(StorageError::CorruptSnapshot("entity_count exceeds safety cap"));
        }

        let col_count = cur.read_u32_le()? as usize;
        let pool_count = cur.read_u32_le()? as usize;
        let expected_total_supply = cur.read_i128_le()?;

        let mut columns = BTreeMap::new();
        let mut names = BTreeMap::new();
        let mut prev_col_id: Option<u32> = None;

        for _ in 0..col_count {
            let raw_id = cur.read_u32_le()?;
            if let Some(prev) = prev_col_id {
                if raw_id <= prev {
                    return Err(StorageError::CorruptSnapshot("non-canonical column ID order"));
                }
            }
            prev_col_id = Some(raw_id);
            let name = cur.read_str()?;
            let tag = cur.read_u8()?;

            let field_col = match tag {
                0x01 => {
                    let mut v = Vec::with_capacity(entity_count);
                    for _ in 0..entity_count {
                        let bits = cur.read_u64_le()?;
                        let val = f64::from_bits(bits);
                        v.push(f64::from_bits(math::canonicalize_f64_bits(val)));
                    }
                    FieldColumn::from_f64(v)
                }
                0x02 => {
                    let mut v = Vec::with_capacity(entity_count);
                    for _ in 0..entity_count {
                        v.push(cur.read_i128_le()?);
                    }
                    FieldColumn::from_i128(v)
                }
                0x03 => {
                    let mut v = Vec::with_capacity(entity_count);
                    for _ in 0..entity_count {
                        v.push(cur.read_i64_le()?);
                    }
                    FieldColumn::from_i64(v)
                }
                0x04 => {
                    let mut v = Vec::with_capacity(entity_count);
                    for _ in 0..entity_count {
                        v.push(cur.read_u64_le()?);
                    }
                    FieldColumn::from_u64(v)
                }
                _ => return Err(StorageError::CorruptSnapshot("unknown FieldColumn tag")),
            };

            let col_id = ColumnId(raw_id);
            names.insert(name, col_id);
            columns.insert(col_id, field_col);
        }

        let mut pool_entries = Vec::with_capacity(pool_count);
        for _ in 0..pool_count {
            let pool_name = cur.read_str()?;
            let balance = cur.read_i128_le()?;
            pool_entries.push((pool_name, balance));
        }

        if !cur.is_exhausted() {
            return Err(StorageError::CorruptSnapshot("trailing unparsed bytes in snapshot"));
        }

        let state = StateTable::from_canonical_parts(entity_count, columns, names)?;
        let ledger = ConservationLedger::new(pool_entries)?;
        if ledger.total_supply() != expected_total_supply {
            return Err(StorageError::CorruptSnapshot("decoded ledger total supply mismatch"));
        }

        Ok(SnapshotImage {
            tick,
            merkle_root,
            state,
            ledger,
        })
    }
}
