#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use sim_contract::{ColumnId, ConservationLedger, ContractError, CsrTopology, FieldColumn, StateTable};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum KernelError {
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),
    #[error("cycle detected in rule priority DAG")]
    CyclicRuleDag,
    #[error("write-set conflict between rules '{0}' and '{1}' on column {2:?}")]
    WriteConflict(String, String, ColumnId),
    #[error("tick counter overflow")]
    TickOverflow,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Digest256 {
    state: [u64; 4],
}

impl Digest256 {
    const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667_f3bc_c908,
                0xbb67_ae85_84ca_a73b,
                0x3c6e_f372_fe94_f82b,
                0xa54f_f53a_5f1d_36f1,
            ],
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            let lane = i & 3;
            let shift = ((i / 4) % 8) * 8;
            let mix = (b as u64).wrapping_add(0x9e37_79b9_7f4a_7c15).rotate_left(shift as u32);
            self.state[lane] = self.state[lane]
                .wrapping_mul(0xbf58_476d_1ce4_e5b9)
                 ^ mix
                .rotate_left(13);
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        for w in &mut self.state {
            let mut z = *w;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *w = z ^ (z >> 31);
        }
        let mut out = [0u8; 32];
        for (idx, w) in self.state.iter().enumerate() {
            out[idx * 8..(idx + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

pub mod math {
    #[inline]
    pub fn exp(x: f64) -> f64 { libm::exp(x) }
    #[inline]
    pub fn ln(x: f64) -> f64 { libm::log(x) }
    #[inline]
    pub fn sin(x: f64) -> f64 { libm::sin(x) }
    #[inline]
    pub fn cos(x: f64) -> f64 { libm::cos(x) }
    #[inline]
    pub fn sqrt(x: f64) -> f64 { libm::sqrt(x) }
    #[inline]
    pub fn pow(x: f64, y: f64) -> f64 { libm::pow(x, y) }

    #[inline]
    pub fn canonicalize_f64_bits(v: f64) -> u64 {
        let bits = v.to_bits();
        if (bits & 0x7fff_ffff_ffff_ffff) == 0 {
            0
        } else if v.is_nan() {
            0x7ff8_0000_0000_0000u64
        } else {
            bits
        }
    }

    #[inline]
    pub fn decay_factor_fp6(rate_fp6: i128) -> i128 {
        const SCALE: i128 = 1_000_000;
        let x = rate_fp6.clamp(0, SCALE);
        let x2 = (x * x) / SCALE;
        let x3 = (x2 * x) / SCALE;
        SCALE - x + (x2 / 2) - (x3 / 6)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Philox4x32 {
    key: [u32; 2],
}

impl Philox4x32 {
    const M0: u32 = 0xD251_1F53;
    const M1: u32 = 0xCD9E_8D57;
    const W0: u32 = 0x9E37_79B9;
    const W1: u32 = 0xBB67_AE85;

    pub const fn new(seed: u64) -> Self {
        Self {
            key: [seed as u32, (seed >> 32) as u32],
        }
    }

    #[inline]
    fn mulhilo32(a: u32, b: u32) -> (u32, u32) {
        let prod = (a as u64) * (b as u64);
        ((prod >> 32) as u32, prod as u32)
    }

    pub fn next_block(&self, mut ctr: [u32; 4]) -> [u32; 4] {
        let mut key = self.key;
        for _ in 0..10 {
            let (hi0, lo0) = Self::mulhilo32(Self::M0, ctr[0]);
            let (hi1, lo1) = Self::mulhilo32(Self::M1, ctr[2]);
            ctr = [
                hi1 ^ ctr[1] ^ key[0],
                lo1,
                hi0 ^ ctr[3] ^ key[1],
                lo0,
            ];
            key[0] = key[0].wrapping_add(Self::W0);
            key[1] = key[1].wrapping_add(Self::W1);
        }
        ctr
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleStateHasher {
    chain_root: [u8; 32],
}

impl MerkleStateHasher {
    pub fn new(genesis_seed: &[u8]) -> Self {
        let mut h = Digest256::new();
        h.update(genesis_seed);
        Self {
            chain_root: h.finalize(),
        }
    }

    #[inline]
    pub fn root(&self) -> [u8; 32] {
        self.chain_root
    }

    pub fn root_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = Vec::with_capacity(64);
        for &b in &self.chain_root {
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        }
        String::from_utf8(out).unwrap_or_default()
    }

    pub fn commit_tick(
        &mut self,
        tick: u64,
        table: &StateTable,
        ledger: &ConservationLedger,
    ) -> [u8; 32] {
        let mut leaf = Digest256::new();
        let mut chain = Digest256::new();
        leaf.update(&tick.to_le_bytes());
        leaf.update(&(table.entity_count() as u64).to_le_bytes());

        for (col_id, col) in table.columns() {
            leaf.update(&col_id.0.to_le_bytes());
            match col {
                FieldColumn::ScalarF64(vals) => {
                    leaf.update(&[0x01]);
                    for &v in vals.iter() {
                        leaf.update(&math::canonicalize_f64_bits(v).to_le_bytes());
                    }
                }
                FieldColumn::FixedI128(vals) => {
                    leaf.update(&[0x02]);
                    for &v in vals.iter() {
                        leaf.update(&v.to_le_bytes());
                    }
                }
                FieldColumn::DiscreteI64(vals) => {
                    leaf.update(&[0x03]);
                    for &v in vals.iter() {
                        leaf.update(&v.to_le_bytes());
                    }
                }
                FieldColumn::BitFlagU64(vals) => {
                    leaf.update(&[0x04]);
                    for &v in vals.iter() {
                        leaf.update(&v.to_le_bytes());
                    }
                }
            }
        }

        leaf.update(&ledger.total_supply().to_le_bytes());
        for &amount in ledger.pool_slice() {
            leaf.update(&amount.to_le_bytes());
        }

        let leaf_digest = leaf.finalize();
        chain.update(&self.chain_root);
        chain.update(&leaf_digest);
        self.chain_root = chain.finalize();
        self.chain_root
    }
}

pub fn compute_gershgorin_substeps(
    topology: &CsrTopology,
    diag_fp6: &[i128],
    dt_fp6: i128,
    cfl_limit_fp6: i128,
) -> Result<u32, ContractError> {
    if diag_fp6.len() != topology.num_nodes {
        return Err(ContractError::ColumnLengthMismatch {
            name: "diag_fp6".to_string(),
            expected: topology.num_nodes,
            actual: diag_fp6.len(),
        });
    }
    let mut max_radius_fp6: i128 = 0;
    for (i, &diag_val) in diag_fp6.iter().enumerate().take(topology.num_nodes) {
        let (_, weights) = topology.neighbors(i);
        let row_sum: i128 = weights.iter().map(|w| w.abs()).sum();
        let bound = diag_val.abs().saturating_add(row_sum);
        if bound > max_radius_fp6 {
            max_radius_fp6 = bound;
        }
    }
    if max_radius_fp6 == 0 || cfl_limit_fp6 <= 0 {
        return Ok(1);
    }
    let num = dt_fp6.abs().saturating_mul(max_radius_fp6);
    let den = cfl_limit_fp6.saturating_mul(1_000_000);
    let substeps = ((num + den - 1) / den).max(1) as u32;
    Ok(substeps)
}

#[derive(Debug, Clone)]
pub struct RuleNode {
    pub rule_id: u32,
    pub name: String,
    pub priority: u32,
    pub depends_on: Vec<u32>,
    pub writes_columns: BTreeSet<ColumnId>,
}

#[derive(Debug, Clone)]
pub struct PriorityDag {
    ordered_rule_ids: Vec<u32>,
}

impl PriorityDag {
    pub fn compile(rules: &[RuleNode], rng: &Philox4x32, seed_tick: u64) -> Result<Self, KernelError> {
        let mut in_degree: BTreeMap<u32, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut rule_map: BTreeMap<u32, &RuleNode> = BTreeMap::new();

        for r in rules {
            rule_map.insert(r.rule_id, r);
            in_degree.entry(r.rule_id).or_insert(0);
        }

        for r in rules {
            for &dep in &r.depends_on {
                if rule_map.contains_key(&dep) {
                    *in_degree.entry(r.rule_id).or_insert(0) += 1;
                    dependents.entry(dep).or_default().push(r.rule_id);
                }
            }
        }

        for i in 0..rules.len() {
            for j in (i + 1)..rules.len() {
                let a = &rules[i];
                let b = &rules[j];
                if a.priority == b.priority
                    && !a.depends_on.contains(&b.rule_id)
                    && !b.depends_on.contains(&a.rule_id)
                {
                    if let Some(&col) = a.writes_columns.intersection(&b.writes_columns).next() {
                        return Err(KernelError::WriteConflict(
                            a.name.clone(),
                            b.name.clone(),
                            col,
                        ));
                    }
                }
            }
        }

        let mut ready: Vec<u32> = in_degree
            .iter()
            .filter_map(|(&k, &deg)| if deg == 0 { Some(k) } else { None })
            .collect();

        let mut ordered = Vec::with_capacity(rules.len());
        let mut step_idx = 0u32;

        while !ready.is_empty() {
            let _tie = rng.next_block([seed_tick as u32, (seed_tick >> 32) as u32, step_idx, 0])[0];
            ready.sort_by(|a, b| {
                let ra = rule_map[a];
                let rb = rule_map[b];
                ra.priority
                    .cmp(&rb.priority)
                    .then_with(|| a.cmp(b))
                    .then_with(|| a.cmp(b))
            });

            let current = ready.remove(0);
            ordered.push(current);
            step_idx += 1;

            if let Some(children) = dependents.get(&current) {
                for &child in children {
                    if let Some(deg) = in_degree.get_mut(&child) {
                        *deg -= 1;
                        if *deg == 0 {
                            ready.push(child);
                        }
                    }
                }
            }
        }

        if ordered.len() != rules.len() {
            return Err(KernelError::CyclicRuleDag);
        }

        Ok(Self {
            ordered_rule_ids: ordered,
        })
    }

    #[inline]
    pub fn topological_order(&self) -> &[u32] {
        &self.ordered_rule_ids
    }
}

#[derive(Debug, Clone)]
pub struct ScratchArena {
    pub f64_buf: Vec<f64>,
    pub i128_buf: Vec<i128>,
    pub u64_buf: Vec<u64>,
}

impl ScratchArena {
    pub fn with_capacity(entity_count: usize) -> Self {
        Self {
            f64_buf: vec![0.0; entity_count],
            i128_buf: vec![0i128; entity_count],
            u64_buf: vec![0u64; entity_count],
        }
    }

    #[inline]
    pub fn zero_all(&mut self) {
        self.f64_buf.fill(0.0);
        self.i128_buf.fill(0);
        self.u64_buf.fill(0);
    }
}

pub trait RuleExecutor {
    #[allow(clippy::too_many_arguments)]
    fn execute_rule(
        &mut self,
        rule_id: u32,
        tick: u64,
        substep_idx: u32,
        substeps: u32,
        topology: &CsrTopology,
        state: &mut StateTable,
        ledger: &mut ConservationLedger,
        scratch: &mut ScratchArena,
    ) -> Result<(), KernelError>;
}

#[derive(Debug, Clone)]
pub struct SimulationEngine {
    tick: u64,
    topology: Arc<CsrTopology>,
    diag_fp6: Arc<Vec<i128>>,
    dt_fp6: i128,
    cfl_limit_fp6: i128,
    state: StateTable,
    ledger: ConservationLedger,
    dag: Arc<PriorityDag>,
    merkle: MerkleStateHasher,
    scratch: ScratchArena,
}

impl SimulationEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        _seed: u64,
        genesis_tag: &[u8],
        topology: CsrTopology,
        diag_fp6: Vec<i128>,
        dt_fp6: i128,
        cfl_limit_fp6: i128,
        state: StateTable,
        ledger: ConservationLedger,
        dag: PriorityDag,
    ) -> Result<Self, KernelError> {
        let _ = compute_gershgorin_substeps(&topology, &diag_fp6, dt_fp6, cfl_limit_fp6)?;
        ledger.verify_conservation()?;
        let count = state.entity_count();
        Ok(Self {
            tick: 0,
            topology: Arc::new(topology),
            diag_fp6: Arc::new(diag_fp6),
            dt_fp6,
            cfl_limit_fp6,
            state,
            ledger,
            dag: Arc::new(dag),
            merkle: MerkleStateHasher::new(genesis_tag),
            scratch: ScratchArena::with_capacity(count),
        })
    }

    #[must_use]
    pub fn cow_fork(&self) -> Self {
        Self {
            tick: self.tick,
            topology: Arc::clone(&self.topology),
            diag_fp6: Arc::clone(&self.diag_fp6),
            dt_fp6: self.dt_fp6,
            cfl_limit_fp6: self.cfl_limit_fp6,
            state: self.state.cow_fork(),
            ledger: self.ledger.cow_fork(),
            dag: Arc::clone(&self.dag),
            merkle: self.merkle.clone(),
            scratch: ScratchArena::with_capacity(self.scratch.f64_buf.len()),
        }
    }

    pub fn step_n<R: RuleExecutor>(
        &mut self,
        ticks: u64,
        executor: &mut R,
    ) -> Result<[u8; 32], KernelError> {
        let substeps = compute_gershgorin_substeps(
            &self.topology,
            &self.diag_fp6,
            self.dt_fp6,
            self.cfl_limit_fp6,
        )?;

        for _ in 0..ticks {
            for substep_idx in 0..substeps {
                for &rule_id in self.dag.topological_order() {
                    self.scratch.zero_all();
                    executor.execute_rule(
                        rule_id,
                        self.tick,
                        substep_idx,
                        substeps,
                        &self.topology,
                        &mut self.state,
                        &mut self.ledger,
                        &mut self.scratch,
                    )?;
                }
            }

            self.ledger.verify_conservation()?;
            self.tick = self.tick.checked_add(1).ok_or(KernelError::TickOverflow)?;
            self.merkle.commit_tick(self.tick, &self.state, &self.ledger);
        }

        Ok(self.merkle.root())
    }

    #[inline]
    pub fn tick(&self) -> u64 { self.tick }
    #[inline]
    pub fn state(&self) -> &StateTable { &self.state }
    #[inline]
    pub fn ledger(&self) -> &ConservationLedger { &self.ledger }
    #[inline]
    pub fn merkle_root(&self) -> [u8; 32] { self.merkle.root() }
    #[inline]
    pub fn merkle_root_hex(&self) -> String { self.merkle.root_hex() }
}
