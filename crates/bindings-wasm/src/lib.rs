#![forbid(unsafe_code)]

pub mod arrow_ipc_stream;

use std::collections::BTreeSet;

use js_sys::Uint8Array;
use sim_contract::{ColumnId, ConservationLedger, CsrTopology, FieldColumn, StateTable};
use sim_kernel_core::{
    SimulationEngine,
};
use sim_storage::{inspect_vault_header, seal_engine_snapshot, VaultMasterKey, VaultSealParams};
use wasm_bindgen::prelude::*;

use arrow_ipc_stream::encode_columns_ipc_stream;

#[derive(Debug, Clone)]
pub struct WasmDefaultExecutor {
    pub balance_col: ColumnId,
    pub signal_col: ColumnId,
    pub transfer_per_tick: i128,
}

impl RuleExecutor for WasmDefaultExecutor {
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

/// Core state container usable directly on both native targets and `wasm32-unknown-unknown`.
#[derive(Debug, Clone)]
pub struct CoreWasmEngine {
    pub engine: SimulationEngine,
    pub executor: WasmDefaultExecutor,
}

impl CoreWasmEngine {
    pub fn new(
        seed: u64,
        entity_count: usize,
        edges: Vec<(usize, usize, i128)>,
        reserve_pool: i128,
        disbursed_pool: i128,
        transfer_per_tick: i128,
        genesis_tag: &str,
    ) -> Result<Self, String> {
        if entity_count == 0 {
            return Err("entity_count must be >= 1".to_string());
        }
        let csr = CsrTopology::from_edges(entity_count, edges)
            .map_err(|e| format!("CSR error: {e}"))?;
        let mut table = StateTable::new(entity_count);
        let balance_col = table
            .insert_column("balance", FieldColumn::from_i128(vec![0; entity_count]))
            .map_err(|e| format!("table error: {e}"))?;
        let signal_col = table
            .insert_column(
                "signal",
                FieldColumn::from_f64(vec![math::exp(-0.05); entity_count]),
            )
            .map_err(|e| format!("table error: {e}"))?;
        let _ = table
            .insert_column("units", FieldColumn::from_i64(vec![40; entity_count]))
            .map_err(|e| format!("table error: {e}"))?;
        let _ = table
            .insert_column("flags", FieldColumn::from_u64(vec![0b0111; entity_count]))
            .map_err(|e| format!("table error: {e}"))?;

        let ledger = ConservationLedger::new([
            ("0_reserve", reserve_pool),
            ("1_disbursed", disbursed_pool),
        ])
        .map_err(|e| format!("ledger error: {e}"))?;

        let dag = PriorityDag::compile(
            &[RuleNode {
                rule_id: 1,
                name: "wasm_step".into(),
                priority: 1,
                depends_on: vec![],
                writes_columns: BTreeSet::from([balance_col, signal_col]),
            }],
            &rng,
            0,
        )
        .map_err(|e| format!("DAG error: {e}"))?;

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
        .map_err(|e| format!("engine error: {e}"))?;

        Ok(Self {
            engine,
            executor: WasmDefaultExecutor {
                balance_col,
                signal_col,
                transfer_per_tick,
            },
        })
    }

    pub fn step_n(&mut self, ticks: u64) -> Result<[u8; 32], String> {
        self.engine
            .step_n(ticks, &mut self.executor)
            .map_err(|e| format!("step_n error: {e}"))
    }

    #[must_use]
    pub fn cow_fork(&self) -> Self {
        Self {
            engine: self.engine.cow_fork(),
            executor: self.executor.clone(),
        }
    }

    pub fn export_ipc_bytes(&self, col_names: &[String]) -> Result<Vec<u8>, String> {
        encode_columns_ipc_stream(self.engine.state(), col_names)
    }

    pub fn export_simvault_bytes(&self, master_key_32: &[u8]) -> Result<Vec<u8>, String> {
        let key_arr: [u8; 32] = master_key_32
            .try_into()
            .map_err(|_| "master_key_32 must be 32 bytes".to_string())?;
        let root = self.engine.merkle_root();
        let mut vault_id = [0u8; 16];
        vault_id.copy_from_slice(&digest.as_bytes()[0..16]);
        let mut base_nonce = [0u8; 16];
        base_nonce.copy_from_slice(&digest.as_bytes()[16..32]);
        let params = VaultSealParams::deterministic_default(vault_id, base_nonce, kdf_salt);
        seal_engine_snapshot(&self.engine, &VaultMasterKey(key_arr), &params)
            .map_err(|e| format!("vault seal error: {e}"))
    }
}

#[wasm_bindgen]
#[derive(Debug)]
pub struct WasmSimWorker {
    inner: CoreWasmEngine,
}

#[wasm_bindgen]
impl WasmSimWorker {
    #[wasm_bindgen(constructor)]
    pub fn new(
        seed: u64,
        entity_count: usize,
        reserve_pool: i128,
        disbursed_pool: i128,
        transfer_per_tick: i128,
        genesis_tag: &str,
    ) -> Result<WasmSimWorker, JsError> {
        let default_edges = vec![(0, 1, 150_000), (1, 2, 150_000), (2, 0, 100_000)];
        let inner = CoreWasmEngine::new(
            seed,
            entity_count,
            default_edges,
            reserve_pool,
            disbursed_pool,
            transfer_per_tick,
            genesis_tag,
        )
        .map_err(|e| JsError::new(&e))?;
        Ok(Self { inner })
    }

    #[wasm_bindgen(js_name = stepN)]
    pub fn step_n(&mut self, ticks: u64) -> Result<Uint8Array, JsError> {
        let root = self.inner.step_n(ticks).map_err(|e| JsError::new(&e))?;
        Ok(Uint8Array::from(root.as_slice()))
    }

    #[wasm_bindgen(js_name = cowFork)]
    pub fn cow_fork(&self) -> WasmSimWorker {
        WasmSimWorker {
            inner: self.inner.cow_fork(),
        }
    }

    #[wasm_bindgen(js_name = tick)]
    pub fn tick(&self) -> u64 {
        self.inner.engine.tick()
    }

    #[wasm_bindgen(js_name = merkleRootHex)]
    pub fn merkle_root_hex(&self) -> String {
        self.inner.engine.merkle_root_hex()
    }

    #[wasm_bindgen(js_name = exportArrowIpcStream)]
    pub fn export_arrow_ipc_stream(&self, col_names: Vec<String>) -> Result<Uint8Array, JsError> {
        let bytes = self
            .inner
            .export_ipc_bytes(&col_names)
            .map_err(|e| JsError::new(&e))?;
        Ok(Uint8Array::from(bytes.as_slice()))
    }

    #[wasm_bindgen(js_name = exportSimvault)]
    pub fn export_simvault(&self, master_key_32: &[u8]) -> Result<Uint8Array, JsError> {
        let bytes = self
            .inner
            .export_simvault_bytes(master_key_32)
            .map_err(|e| JsError::new(&e))?;
        Ok(Uint8Array::from(bytes.as_slice()))
    }
}

#[wasm_bindgen(js_name = inspectSimvaultHeader)]
pub fn inspect_simvault_header_wasm(vault_bytes: &[u8]) -> Result<String, JsError> {
    let info = inspect_vault_header(vault_bytes).map_err(|e| JsError::new(&format!("{e}")))?;
    Ok(format!(
        "chunks={} cipher={:?} compression={:?}",
        info.total_chunks, info.cipher, info.compression
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn test_arrow_ipc_stream_and_simvault_parity() {
        let mut engine = CoreWasmEngine::new(
            20261125,
            32,
            vec![(0, 1, 150_000), (1, 2, 100_000)],
            40_000_000,
            0,
            2_300,
            "FRIED_CATFISH_WASM_PARITY",
        )
        .unwrap();

        let root = engine.step_n(20).unwrap();
        assert_ne!(root, [0u8; 32]);

        let ipc_bytes = engine
            .export_ipc_bytes(&["signal".to_string(), "units".to_string(), "flags".to_string()])
            .unwrap();
        // Arrow IPC stream begins with b"ARROW1" and ends with 8-byte EOS marker [255,255,255,255,0,0,0,0]
        assert!(ipc_bytes.len() >= 16);
        assert_eq!(&ipc_bytes[0..4], &[0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(
            &ipc_bytes[ipc_bytes.len() - 8..],
            &[0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00]
        );

        let vault = engine.export_simvault_bytes(&[0x33; 32]).unwrap();
        assert!(inspect_vault_header(&vault).is_ok());
    }
}
