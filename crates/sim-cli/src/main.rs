#![forbid(unsafe_code)]
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand};
use serde::Deserialize;
use sim_contract::{ColumnId, ConservationLedger, CsrTopology, FieldColumn, StateTable};
use sim_kernel_core::{
    SimulationEngine,
};
use sim_storage::{inspect_vault_header, seal_engine_snapshot, VaultMasterKey, VaultSealParams};

#[derive(Debug, Parser)]
#[command(name = "sim-cli", about = "fried-catfish standalone deterministic simulation runner")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Run {
        #[arg(long)]
        scenario: PathBuf,
        #[arg(long)]
        ticks: u64,
        #[arg(long)]
        print_merkle_only: bool,
        #[arg(long)]
        export_vault: Option<PathBuf>,
    },
    VerifyMerkle {
        #[arg(long)]
        scenario: PathBuf,
        #[arg(long)]
        ticks: u64,
        #[arg(long)]
        expected_hex: String,
    },
    VaultInspect {
        #[arg(long)]
        vault: PathBuf,
    },
    Bench {
        #[arg(long)]
        scenario: PathBuf,
        #[arg(long, default_value_t = 10_000)]
        ticks: u64,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScenarioSpec {
    seed: u64,
    genesis_tag: String,
    entity_count: usize,
    edges: Vec<(usize, usize, i128)>,
    reserve_pool: i128,
    disbursed_pool: i128,
    transfer_per_tick: i128,
}

#[derive(Debug)]
struct CanonicalScenarioExecutor {
    balance_col: ColumnId,
    transfer_per_tick: i128,
}

impl RuleExecutor for CanonicalScenarioExecutor {
    fn execute_rule(
        &mut self,
        _rule_id: u32,
        _tick: u64,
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
        Ok(())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
    String::from_utf8(out).unwrap_or_default()
}

fn build_engine(path: &Path) -> Result<(SimulationEngine, CanonicalScenarioExecutor, u64), String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read scenario: {e}"))?;
    let spec: ScenarioSpec =
        serde_json::from_str(&raw).map_err(|e| format!("invalid scenario JSON: {e}"))?;

    let csr = CsrTopology::from_edges(spec.entity_count, spec.edges)
        .map_err(|e| format!("CSR error: {e}"))?;
    let mut table = StateTable::new(spec.entity_count);
    let balance_col = table
        .insert_column("balance", FieldColumn::from_i128(vec![0; spec.entity_count]))
        .map_err(|e| format!("table error: {e}"))?;
    let _ = table
        .insert_column(
            "activity",
            FieldColumn::from_f64(vec![math::exp(-0.02); spec.entity_count]),
        )
        .map_err(|e| format!("table error: {e}"))?;

    let ledger = ConservationLedger::new([
        ("0_reserve", spec.reserve_pool),
        ("1_disbursed", spec.disbursed_pool),
    ])
    .map_err(|e| format!("ledger error: {e}"))?;

    let dag = PriorityDag::compile(
        &[RuleNode {
            rule_id: 1,
            name: "canonical_step".into(),
            priority: 1,
            depends_on: vec![],
            writes_columns: BTreeSet::from([balance_col]),
        }],
        &rng,
        0,
    )
    .map_err(|e| format!("DAG error: {e}"))?;

    let engine = SimulationEngine::new(
        spec.seed,
        spec.genesis_tag.as_bytes(),
        csr,
        vec![200_000; spec.entity_count],
        1_000_000,
        1_000_000,
        table,
        ledger,
        dag,
    )
    .map_err(|e| format!("engine init error: {e}"))?;

    Ok((
        engine,
        CanonicalScenarioExecutor {
            balance_col,
            transfer_per_tick: spec.transfer_per_tick,
        },
        spec.seed,
    ))
}

fn export_deterministic_vault(
    engine: &SimulationEngine,
    seed: u64,
    out_path: &Path,
) -> Result<(), String> {
    let mut vault_id = [0u8; 16];
    vault_id.copy_from_slice(&nonce_digest.as_bytes()[0..16]);
    let mut base_nonce = [0u8; 16];
    base_nonce.copy_from_slice(&nonce_digest.as_bytes()[16..32]);

    let params = VaultSealParams::deterministic_default(vault_id, base_nonce, kdf_salt);
    let bytes = seal_engine_snapshot(engine, &VaultMasterKey(key_material), &params)
        .map_err(|e| format!("vault seal error: {e}"))?;
    fs::write(out_path, bytes).map_err(|e| format!("failed writing vault: {e}"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Run {
            scenario,
            ticks,
            print_merkle_only,
            export_vault,
        } => match build_engine(&scenario) {
            Ok((mut engine, mut exec, seed)) => match engine.step_n(ticks, &mut exec) {
                Ok(_) => {
                    if let Some(vault_path) = export_vault {
                        if let Err(e) = export_deterministic_vault(&engine, seed, &vault_path) {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    }
                    if print_merkle_only {
                        println!("{}", engine.merkle_root_hex());
                    } else {
                        println!(
                            "ticks={} total_supply={} merkle_root={}",
                            engine.tick(),
                            engine.ledger().total_supply(),
                            engine.merkle_root_hex()
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("simulation error: {e}");
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        Command::VerifyMerkle {
            scenario,
            ticks,
            expected_hex,
        } => match build_engine(&scenario) {
            Ok((mut engine, mut exec, _)) => match engine.step_n(ticks, &mut exec) {
                Ok(_) => {
                    let actual = engine.merkle_root_hex();
                    if actual == expected_hex.to_lowercase() {
                        println!("PASS: Merkle root verified ({actual})");
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("FAIL: expected {expected_hex}, got {actual}");
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("simulation error: {e}");
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        Command::VaultInspect { vault } => match fs::read(&vault) {
            Ok(bytes) => match inspect_vault_header(&bytes) {
                Ok(info) => {
                    println!(
                        "vault_id={} cipher={:?} compression={:?} chunks={} sim_merkle_root={}",
                        hex_encode(&info.vault_id),
                        info.cipher,
                        info.compression,
                        info.total_chunks,
                        hex_encode(&info.sim_merkle_root)
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("vault inspect error: {e}");
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("failed reading vault file: {e}");
                ExitCode::FAILURE
            }
        },
        Command::Bench { scenario, ticks } => match build_engine(&scenario) {
            Ok((mut engine, mut exec, _)) => {
                let start = Instant::now();
                if let Err(e) = engine.step_n(ticks, &mut exec) {
                    eprintln!("benchmark error: {e}");
                    return ExitCode::FAILURE;
                }
                let elapsed = start.elapsed().as_secs_f64().max(1e-9);
                println!(
                    "ticks={} elapsed_ms={:.3} throughput={:.0} ticks/sec merkle_root={}",
                    ticks,
                    elapsed * 1000.0,
                    (ticks as f64) / elapsed,
                    engine.merkle_root_hex()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
    }
}
