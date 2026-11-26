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
    math, KernelError, Philox4x32, PriorityDag, RuleExecutor, RuleNode, ScratchArena,
    SimulationEngine,
};
use sim_storage::{seal_engine_snapshot, SnapshotCodec};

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
                    let decay = math::decay_factor_fp6(500);
                    if i < scratch.i128_buf.len() {
                        scratch.i128_buf[i] = decay;
                    }
                    *v = v.saturating_add(decay);
                }
            }
        }
        Ok(())
    }
}

fn build_engine(
    path: &Path,
) -> Result<(SimulationEngine, CanonicalScenarioExecutor), String> {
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

    let rng = Philox4x32::new(spec.seed);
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
    ))
}

fn export_deterministic_vault(engine: &SimulationEngine, out_path: &Path) -> Result<(), String> {
    let bytes = seal_engine_snapshot(engine).map_err(|e| format!("vault seal error: {e}"))?;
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
        } => {
            let (mut engine, mut executor) = match build_engine(&scenario) {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::FAILURE;
                }
            };
            let hex = match engine.step_n(ticks, &mut executor) {
                Ok(root) => root
                    .iter()
                    .map(|b| format!("{:02x}", b))
                    .collect::<String>(),
                Err(err) => {
                    eprintln!("step_n error: {err}");
                    return ExitCode::FAILURE;
                }
            };

            if let Some(vault_path) = export_vault {
                if let Some(parent) = vault_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        if let Err(err) = fs::create_dir_all(parent) {
                            eprintln!("failed creating vault dir: {err}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
                if let Err(err) = export_deterministic_vault(&engine, &vault_path) {
                    eprintln!("{err}");
                    return ExitCode::FAILURE;
                }
            }

            if print_merkle_only {
                println!("{hex}");
            } else {
                println!("ticks={ticks} merkle_root={hex}");
            }
            ExitCode::SUCCESS
        }
        Command::VerifyMerkle {
            scenario,
            ticks,
            expected_hex,
        } => {
            let (mut engine, mut executor) = match build_engine(&scenario) {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::FAILURE;
                }
            };
            let actual = match engine.step_n(ticks, &mut executor) {
                Ok(root) => root
                    .iter()
                    .map(|b| format!("{:02x}", b))
                    .collect::<String>(),
                Err(err) => {
                    eprintln!("step_n error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let expected = expected_hex.trim().to_ascii_lowercase();
            if actual != expected {
                eprintln!("merkle mismatch: expected={expected} actual={actual}");
                return ExitCode::FAILURE;
            }
            println!("ok merkle_root={actual}");
            ExitCode::SUCCESS
        }
        Command::VaultInspect { vault } => match fs::read(&vault) {
            Ok(data) => {
                let decoded_ok = SnapshotCodec::decode(&data).is_ok();
                println!(
                    "vault={} bytes={} decoded_ok={decoded_ok}",
                    vault.display(),
                    data.len()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("failed reading vault: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Bench { scenario, ticks } => {
            let (mut engine, mut executor) = match build_engine(&scenario) {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::FAILURE;
                }
            };
            let start = Instant::now();
            if let Err(err) = engine.step_n(ticks, &mut executor) {
                eprintln!("step_n error: {err}");
                return ExitCode::FAILURE;
            }
            let elapsed = start.elapsed();
            let secs = elapsed.as_secs_f64().max(1e-12);
            let tps = (ticks as f64) / secs;
            println!("ticks={ticks} elapsed={elapsed:?} ticks_per_sec={tps:.0}");
            ExitCode::SUCCESS
        }
    }
}
