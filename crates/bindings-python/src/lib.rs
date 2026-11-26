#![deny(unsafe_code)]

mod arrow_bridge;
mod buffer_guard;

use std::collections::BTreeSet;
use std::sync::Mutex;

use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3_arrow::{PyArray, PyRecordBatch};
use sim_contract::{ColumnId, ConservationLedger, CsrTopology, FieldColumn, StateTable};
use sim_kernel_core::{
    SimulationEngine,
};
use sim_storage::{inspect_vault_header, seal_engine_snapshot, VaultMasterKey, VaultSealParams};

pub use buffer_guard::FrozenF64Buffer;

#[derive(Debug, Clone)]
struct DefaultBatchExecutor {
    balance_col: ColumnId,
    signal_col: ColumnId,
    transfer_per_tick: i128,
}

impl RuleExecutor for DefaultBatchExecutor {
    fn execute_rule(
        &mut self,
        _rule_id: u32,
        tick: u64,
        _substep_idx: u32,
        _substeps: u32,
        _topology: &CsrTopology,
        state: &mut StateTable,
        ledger: &mut ConservationLedger,
        scratch: &mut ScratchArena,
    ) -> Result<(), KernelError> {
        let available = ledger.pool_slice().first().copied().unwrap_or(0);
        let step_amt = self.transfer_per_tick.min(available);
        if step_amt > 0 {
            ledger.transfer_indexed(0, 1, step_amt)?;
        }

        if let Some(col) = state.column_mut(self.balance_col) {
            if let Some(vals) = col.as_i128_mut() {
                for (i, v) in vals.iter_mut().enumerate() {
                    scratch.i128_buf[i] = math::decay_factor_fp6(500);
                    *v = v.saturating_add(scratch.i128_buf[i]);
                }
            }
        }

        let jitter = (rng.next_block([tick as u32, 0, 0, 0])[0] % 100) as f64 * 1e-6;
        if let Some(col) = state.column_mut(self.signal_col) {
            if let Some(vals) = col.as_f64_mut() {
                for (i, v) in vals.iter_mut().enumerate() {
                    scratch.f64_buf[i] = math::exp(-0.01) * (*v) + jitter;
                    *v = f64::from_bits(math::canonicalize_f64_bits(scratch.f64_buf[i]));
                }
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
struct EngineBundle {
    engine: SimulationEngine,
    executor: DefaultBatchExecutor,
}

/// Thread-safe (`Sync`) Python handle to `fried-catfish`'s deterministic `SimulationEngine`.
#[pyclass(module = "fried_catfish._core")]
#[derive(Debug)]
pub struct PySimulationEngine {
    inner: Mutex<EngineBundle>,
}

#[pymethods]
impl PySimulationEngine {
    #[new]
    #[pyo3(signature = (seed, entity_count, edges, reserve_pool, disbursed_pool=0, transfer_per_tick=2300, genesis_tag="FRIED_CATFISH_PY_V08"))]
    pub fn new(
        seed: u64,
        entity_count: usize,
        edges: Vec<(usize, usize, i128)>,
        reserve_pool: i128,
        disbursed_pool: i128,
        transfer_per_tick: i128,
        genesis_tag: &str,
    ) -> PyResult<Self> {
        if entity_count == 0 {
            return Err(PyValueError::new_err("entity_count must be >= 1"));
        }

        let csr = CsrTopology::from_edges(entity_count, edges)
            .map_err(|e| PyValueError::new_err(format!("CSR error: {e}")))?;

        let mut table = StateTable::new(entity_count);
        let balance_col = table
            .insert_column("balance", FieldColumn::from_i128(vec![0; entity_count]))
            .map_err(|e| PyValueError::new_err(format!("column error: {e}")))?;
        let signal_col = table
            .insert_column(
                "signal",
                FieldColumn::from_f64(vec![math::exp(-0.05); entity_count]),
            )
            .map_err(|e| PyValueError::new_err(format!("column error: {e}")))?;
        let _ = table
            .insert_column("units", FieldColumn::from_i64(vec![40; entity_count]))
            .map_err(|e| PyValueError::new_err(format!("column error: {e}")))?;
        let _ = table
            .insert_column("flags", FieldColumn::from_u64(vec![0b0111; entity_count]))
            .map_err(|e| PyValueError::new_err(format!("column error: {e}")))?;

        let ledger = ConservationLedger::new([
            ("0_reserve", reserve_pool),
            ("1_disbursed", disbursed_pool),
        ])
        .map_err(|e| PyValueError::new_err(format!("ledger error: {e}")))?;

        let dag = PriorityDag::compile(
            &[RuleNode {
                rule_id: 1,
                name: "batch_step".into(),
                priority: 1,
                depends_on: vec![],
                writes_columns: BTreeSet::from([balance_col, signal_col]),
            }],
            &rng,
            0,
        )
        .map_err(|e| PyValueError::new_err(format!("DAG error: {e}")))?;

        let engine = SimulationEngine::new(
            seed,
            genesis_tag.as_bytes(),
            csr,
            vec![200_000; entity_count],
            1_000_000,
            1_000_000,
            table,
            ledger,
            dag,
        )
        .map_err(|e| PyValueError::new_err(format!("engine error: {e}")))?;

        Ok(Self {
            inner: Mutex::new(EngineBundle {
                engine,
                executor: DefaultBatchExecutor {
                    balance_col,
                    signal_col,
                    transfer_per_tick,
                },
            }),
        })
    }

    /// Coarse-grained multi-tick execution detaching the calling Python thread (`PyO3 0.30` API).
    pub fn step_n(&self, py: Python<'_>, ticks: u64) -> PyResult<String> {
        py.detach(|| {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| PyRuntimeError::new_err("engine mutex poisoned"))?;
            let EngineBundle { engine, executor } = &mut *guard;
            engine
                .step_n(ticks, executor)
                .map_err(|e| PyRuntimeError::new_err(format!("step_n error: {e}")))?;
            Ok(engine.merkle_root_hex())
        })
    }

    /// O(1) Copy-on-Write structural fork for parallel speculative rollouts.
    pub fn cow_fork(&self, py: Python<'_>) -> PyResult<Self> {
        py.detach(|| {
            let guard = self
                .inner
                .lock()
                .map_err(|_| PyRuntimeError::new_err("engine mutex poisoned"))?;
            Ok(Self {
                inner: Mutex::new(EngineBundle {
                    engine: guard.engine.cow_fork(),
                    executor: guard.executor.clone(),
                }),
            })
        })
    }

    pub fn tick(&self) -> PyResult<u64> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("engine mutex poisoned"))?;
        Ok(guard.engine.tick())
    }

    pub fn merkle_root_hex(&self) -> PyResult<String> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("engine mutex poisoned"))?;
        Ok(guard.engine.merkle_root_hex())
    }

    pub fn pool_balances(&self) -> PyResult<Vec<i128>> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("engine mutex poisoned"))?;
        Ok(guard.engine.ledger().pool_slice().to_vec())
    }

    /// Zero-copy read-only PEP 3118 buffer (`np.asarray(buf)` yields a read-only `float64` view).
    pub fn column_readonly_buffer(&self, name: &str) -> PyResult<FrozenF64Buffer> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("engine mutex poisoned"))?;
        let col_id = guard
            .engine
            .state()
            .column_id(name)
            .ok_or_else(|| PyKeyError::new_err(format!("unknown column '{name}'")))?;
        let arc = guard
            .engine
            .state()
            .column(col_id)
            .and_then(|c| c.share_f64())
            .ok_or_else(|| PyKeyError::new_err(format!("ScalarF64 column '{name}' not found")))?;
        Ok(FrozenF64Buffer::from_arc(arc))
    }

    /// Zero-copy Arrow PyCapsule column view (`__arrow_c_array__`) via `pyo3-arrow`.
    pub fn column_arrow(&self, name: &str) -> PyResult<PyArray> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("engine mutex poisoned"))?;
        arrow_bridge::export_column_pyarray(guard.engine.state(), name)
    }

    /// Zero-copy multi-column Arrow `RecordBatch` view (`__arrow_c_array__` / `arro3` / `polars` / `pyarrow`).
    pub fn record_batch_arrow(&self, col_names: Vec<String>) -> PyResult<PyRecordBatch> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("engine mutex poisoned"))?;
        arrow_bridge::export_state_record_batch(guard.engine.state(), &col_names)
    }

    /// Seals the current engine state into a key-committing `.simvault` byte payload.
    pub fn export_simvault(&self, py: Python<'_>, master_key_32: &[u8]) -> PyResult<Vec<u8>> {
        let key_arr: [u8; 32] = master_key_32
            .try_into()
            .map_err(|_| PyValueError::new_err("master_key_32 must be exactly 32 bytes"))?;

        py.detach(|| {
            let guard = self
                .inner
                .lock()
                .map_err(|_| PyRuntimeError::new_err("engine mutex poisoned"))?;
            let root = guard.engine.merkle_root();
            let mut vault_id = [0u8; 16];
            vault_id.copy_from_slice(&digest.as_bytes()[0..16]);
            let mut base_nonce = [0u8; 16];
            base_nonce.copy_from_slice(&digest.as_bytes()[16..32]);

            let params = VaultSealParams::deterministic_default(vault_id, base_nonce, kdf_salt);
            seal_engine_snapshot(&guard.engine, &VaultMasterKey(key_arr), &params)
                .map_err(|e| PyRuntimeError::new_err(format!("vault seal error: {e}")))
        })
    }
}

#[pyfunction]
pub fn inspect_simvault_bytes(vault_bytes: &[u8]) -> PyResult<(u64, String)> {
    let info = inspect_vault_header(vault_bytes)
        .map_err(|e| PyValueError::new_err(format!("invalid .simvault: {e}")))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex_root = String::with_capacity(64);
    for &b in &info.sim_merkle_root {
        hex_root.push(HEX[(b >> 4) as usize] as char);
        hex_root.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok((info.total_chunks, hex_root))
}

#[pymodule(gil_used = false)]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PySimulationEngine>()?;
    m.add_class::<FrozenF64Buffer>()?;
    m.add_function(wrap_pyfunction!(inspect_simvault_bytes, m)?)?;
    Ok(())
}
