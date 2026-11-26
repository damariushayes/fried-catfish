#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ColumnId(pub u32);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ContractError {
    #[error("column '{name}' length mismatch: expected {expected}, got {actual}")]
    ColumnLengthMismatch {
        name: String,
        expected: usize,
        actual: usize,
    },
    #[error("CSR topology invalid: {0}")]
    InvalidCsr(String),
    #[error("unknown pool '{0}'")]
    UnknownPool(String),
    #[error("conservation invariant violated: expected {expected}, got {actual}")]
    ConservationViolation { expected: i128, actual: i128 },
    #[error("insufficient pool balance: requested {requested}, available {available}")]
    InsufficientBalance { requested: i128, available: i128 },
    #[error("arithmetic overflow in pool transfer")]
    ArithmeticOverflow,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum FieldColumn {
    ScalarF64(Arc<Vec<f64>>),
    FixedI128(Arc<Vec<i128>>),
    DiscreteI64(Arc<Vec<i64>>),
    BitFlagU64(Arc<Vec<u64>>),
}

impl FieldColumn {
    pub fn from_f64(v: Vec<f64>) -> Self {
        Self::ScalarF64(Arc::new(v))
    }

    pub fn from_i128(v: Vec<i128>) -> Self {
        Self::FixedI128(Arc::new(v))
    }

    pub fn from_i64(v: Vec<i64>) -> Self {
        Self::DiscreteI64(Arc::new(v))
    }

    pub fn from_u64(v: Vec<u64>) -> Self {
        Self::BitFlagU64(Arc::new(v))
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::ScalarF64(v) => v.len(),
            Self::FixedI128(v) => v.len(),
            Self::DiscreteI64(v) => v.len(),
            Self::BitFlagU64(v) => v.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn as_f64_mut(&mut self) -> Option<&mut [f64]> {
        match self {
            Self::ScalarF64(arc) => Some(Arc::make_mut(arc).as_mut_slice()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_i128_mut(&mut self) -> Option<&mut [i128]> {
        match self {
            Self::FixedI128(arc) => Some(Arc::make_mut(arc).as_mut_slice()),
            _ => None,
        }
    }

    #[inline]
    pub fn share_f64(&self) -> Option<Arc<Vec<f64>>> {
        match self {
            Self::ScalarF64(arc) => Some(Arc::clone(arc)),
            _ => None,
        }
    }

    #[inline]
    pub fn share_i64(&self) -> Option<Arc<Vec<i64>>> {
        match self {
            Self::DiscreteI64(arc) => Some(Arc::clone(arc)),
            _ => None,
        }
    }

    #[inline]
    pub fn share_u64(&self) -> Option<Arc<Vec<u64>>> {
        match self {
            Self::BitFlagU64(arc) => Some(Arc::clone(arc)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StateTable {
    entity_count: usize,
    columns: BTreeMap<ColumnId, FieldColumn>,
    names: Arc<BTreeMap<String, ColumnId>>,
}

impl StateTable {
    pub fn new(entity_count: usize) -> Self {
        Self {
            entity_count,
            columns: BTreeMap::new(),
            names: Arc::new(BTreeMap::new()),
        }
    }

    #[must_use]
    pub fn cow_fork(&self) -> Self {
        Self {
            entity_count: self.entity_count,
            columns: self.columns.clone(),
            names: Arc::clone(&self.names),
        }
    }

    #[inline]
    pub fn entity_count(&self) -> usize {
        self.entity_count
    }

    #[inline]
    pub fn columns(&self) -> &BTreeMap<ColumnId, FieldColumn> {
        &self.columns
    }

    #[inline]
    pub fn column_names(&self) -> &BTreeMap<String, ColumnId> {
        &self.names
    }

    pub fn from_canonical_parts(
        entity_count: usize,
        columns: BTreeMap<ColumnId, FieldColumn>,
        names: BTreeMap<String, ColumnId>,
    ) -> Result<Self, ContractError> {
        for (name, &col_id) in &names {
            let col = columns.get(&col_id).ok_or_else(|| ContractError::ColumnLengthMismatch {
                name: name.clone(),
                expected: entity_count,
                actual: 0,
            })?;
            if col.len() != entity_count {
                return Err(ContractError::ColumnLengthMismatch {
                    name: name.clone(),
                    expected: entity_count,
                    actual: col.len(),
                });
            }
        }
        Ok(Self {
            entity_count,
            columns,
            names: Arc::new(names),
        })
    }

    pub fn insert_column(
        &mut self,
        name: impl Into<String>,
        column: FieldColumn,
    ) -> Result<ColumnId, ContractError> {
        let name = name.into();
        if column.len() != self.entity_count {
            return Err(ContractError::ColumnLengthMismatch {
                name,
                expected: self.entity_count,
                actual: column.len(),
            });
        }
        let id = if let Some(&existing) = self.names.get(&name) {
            existing
        } else {
            let next_id = ColumnId(self.names.len() as u32);
            Arc::make_mut(&mut self.names).insert(name, next_id);
            next_id
        };
        self.columns.insert(id, column);
        Ok(id)
    }

    #[inline]
    pub fn column_id(&self, name: &str) -> Option<ColumnId> {
        self.names.get(name).copied()
    }

    #[inline]
    pub fn column(&self, id: ColumnId) -> Option<&FieldColumn> {
        self.columns.get(&id)
    }

    #[inline]
    pub fn column_mut(&mut self, id: ColumnId) -> Option<&mut FieldColumn> {
        self.columns.get_mut(&id)
    }

    pub fn get_column_by_name_mut(&mut self, name: &str) -> Option<&mut FieldColumn> {
        let id = self.column_id(name)?;
        self.columns.get_mut(&id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CsrTopology {
    pub num_nodes: usize,
    pub row_ptr: Arc<Vec<usize>>,
    pub col_idx: Arc<Vec<usize>>,
    pub weights_fp6: Arc<Vec<i128>>,
}

impl CsrTopology {
    pub fn from_edges(
        num_nodes: usize,
        mut edges: Vec<(usize, usize, i128)>,
    ) -> Result<Self, ContractError> {
        edges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut row_ptr = vec![0usize; num_nodes + 1];
        let mut col_idx = Vec::with_capacity(edges.len());
        let mut weights_fp6 = Vec::with_capacity(edges.len());

        for (u, v, w) in edges {
            if u >= num_nodes || v >= num_nodes {
                return Err(ContractError::InvalidCsr(format!(
                    "edge ({u} -> {v}) out of bounds for {num_nodes} nodes"
                )));
            }
            row_ptr[u + 1] += 1;
            col_idx.push(v);
            weights_fp6.push(w);
        }

        for i in 0..num_nodes {
            row_ptr[i + 1] += row_ptr[i];
        }

        Ok(Self {
            num_nodes,
            row_ptr: Arc::new(row_ptr),
            col_idx: Arc::new(col_idx),
            weights_fp6: Arc::new(weights_fp6),
        })
    }

    #[inline]
    pub fn neighbors(&self, node: usize) -> (&[usize], &[i128]) {
        let start = self.row_ptr[node];
        let end = self.row_ptr[node + 1];
        (&self.col_idx[start..end], &self.weights_fp6[start..end])
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConservationLedger {
    invariant_total: i128,
    pools: Arc<Vec<i128>>,
    names: Arc<BTreeMap<String, usize>>,
}

impl ConservationLedger {
    pub fn new(
        initial_pools: impl IntoIterator<Item = (impl Into<String>, i128)>,
    ) -> Result<Self, ContractError> {
        let mut ordered = BTreeMap::new();
        for (name, amount) in initial_pools {
            if amount < 0 {
                return Err(ContractError::InsufficientBalance {
                    requested: amount,
                    available: 0,
                });
            }
            ordered.insert(name.into(), amount);
        }
        let mut pools = Vec::with_capacity(ordered.len());
        let mut names = BTreeMap::new();
        let mut total = 0i128;
        for (idx, (name, amount)) in ordered.into_iter().enumerate() {
            total = total
                .checked_add(amount)
                .ok_or(ContractError::ArithmeticOverflow)?;
            names.insert(name, idx);
            pools.push(amount);
        }
        Ok(Self {
            invariant_total: total,
            pools: Arc::new(pools),
            names: Arc::new(names),
        })
    }

    #[must_use]
    pub fn cow_fork(&self) -> Self {
        Self {
            invariant_total: self.invariant_total,
            pools: Arc::clone(&self.pools),
            names: Arc::clone(&self.names),
        }
    }

    #[inline]
    pub fn total_supply(&self) -> i128 {
        self.invariant_total
    }

    #[inline]
    pub fn pool_slice(&self) -> &[i128] {
        &self.pools
    }

    #[inline]
    pub fn pool_names(&self) -> &BTreeMap<String, usize> {
        &self.names
    }

    #[inline]
    pub fn pool_index(&self, name: &str) -> Option<usize> {
        self.names.get(name).copied()
    }

    pub fn transfer_indexed(
        &mut self,
        from: usize,
        to: usize,
        amount: i128,
    ) -> Result<(), ContractError> {
        if amount < 0 {
            return Err(ContractError::InsufficientBalance {
                requested: amount,
                available: 0,
            });
        }
        if from == to || amount == 0 {
            return Ok(());
        }
        let pools = Arc::make_mut(&mut self.pools);
        let src = pools
            .get(from)
            .copied()
            .ok_or_else(|| ContractError::UnknownPool(from.to_string()))?;
        let dst = pools
            .get(to)
            .copied()
            .ok_or_else(|| ContractError::UnknownPool(to.to_string()))?;
        if amount > src {
            return Err(ContractError::InsufficientBalance {
                requested: amount,
                available: src,
            });
        }
        let new_src = src
            .checked_sub(amount)
            .ok_or(ContractError::ArithmeticOverflow)?;
        let new_dst = dst
            .checked_add(amount)
            .ok_or(ContractError::ArithmeticOverflow)?;
        pools[from] = new_src;
        pools[to] = new_dst;
        Ok(())
    }

    pub fn transfer(&mut self, from: &str, to: &str, amount: i128) -> Result<(), ContractError> {
        let src_idx = self
            .pool_index(from)
            .ok_or_else(|| ContractError::UnknownPool(from.to_string()))?;
        let dst_idx = self
            .pool_index(to)
            .ok_or_else(|| ContractError::UnknownPool(to.to_string()))?;
        self.transfer_indexed(src_idx, dst_idx, amount)?;
        self.verify_conservation()
    }

    pub fn verify_conservation(&self) -> Result<(), ContractError> {
        let mut sum = 0i128;
        for &val in self.pools.iter() {
            if val < 0 {
                return Err(ContractError::ConservationViolation {
                    expected: self.invariant_total,
                    actual: val,
                });
            }
            sum = sum
                .checked_add(val)
                .ok_or(ContractError::ArithmeticOverflow)?;
        }
        if sum != self.invariant_total {
            return Err(ContractError::ConservationViolation {
                expected: self.invariant_total,
                actual: sum,
            });
        }
        Ok(())
    }
}
