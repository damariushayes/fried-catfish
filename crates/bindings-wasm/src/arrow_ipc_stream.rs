#![forbid(unsafe_code)]

use std::sync::Arc;

use arrow_array::{ArrayRef, Float64Array, Int64Array, RecordBatch, UInt64Array};
use arrow_ipc::writer::StreamWriter;
use arrow_schema::{DataType, Field, Schema};
use sim_contract::{FieldColumn, StateTable};

/// Encodes selected `StateTable` columns into a complete Arrow IPC Streaming Format
/// byte buffer (including schema, record batch, and trailing 8-byte EOS marker)
/// for zero-copy `ArrayBuffer` transfer to a Web Worker / DuckDB-Wasm ingest path.
pub fn encode_columns_ipc_stream(
    state: &StateTable,
    col_names: &[String],
) -> Result<Vec<u8>, String> {
    let mut fields = Vec::with_capacity(col_names.len());
    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(col_names.len());

    for name in col_names {
        let col_id = state
            .column_id(name)
            .ok_or_else(|| format!("unknown column '{name}'"))?;
        let col = state
            .column(col_id)
            .ok_or_else(|| format!("missing column '{name}'"))?;

        match col {
            FieldColumn::ScalarF64(arc) => {
                fields.push(Field::new(name, DataType::Float64, false));
                arrays.push(Arc::new(Float64Array::from(arc.as_slice().to_vec())));
            }
            FieldColumn::DiscreteI64(arc) => {
                fields.push(Field::new(name, DataType::Int64, false));
                arrays.push(Arc::new(Int64Array::from(arc.as_slice().to_vec())));
            }
            FieldColumn::BitFlagU64(arc) => {
                fields.push(Field::new(name, DataType::UInt64, false));
                arrays.push(Arc::new(UInt64Array::from(arc.as_slice().to_vec())));
            }
            FieldColumn::FixedI128(_) => {
                return Err(format!(
                    "column '{name}' is FixedI128; scale to i64/f64 before Arrow IPC streaming"
                ));
            }
        }
    }

    let schema = Arc::new(Schema::new(fields));
    let batch = RecordBatch::try_new(schema.clone(), arrays)
        .map_err(|e| format!("failed creating Arrow RecordBatch: {e}"))?;

    let mut out = Vec::with_capacity(batch.get_array_memory_size() + 1024);
    {
        let mut writer = StreamWriter::try_new(&mut out, &schema)
            .map_err(|e| format!("failed initializing Arrow IPC StreamWriter: {e}"))?;
        writer
            .write(&batch)
            .map_err(|e| format!("failed writing Arrow IPC RecordBatch: {e}"))?;
        writer
            .finish()
            .map_err(|e| format!("failed finalizing Arrow IPC stream: {e}"))?;
    }

    Ok(out)
}
