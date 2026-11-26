use std::panic::RefUnwindSafe;
use std::ptr::NonNull;
use std::sync::Arc;

use arrow_array::{ArrayRef, Float64Array, Int64Array, RecordBatch, UInt64Array};
use arrow_buffer::alloc::Allocation;
use arrow_buffer::{Buffer, ScalarBuffer};
use arrow_schema::{DataType, Field, Schema};
use pyo3::exceptions::{PyKeyError, PyRuntimeError};
use pyo3::prelude::*;
use pyo3_arrow::{PyArray, PyRecordBatch};
use sim_contract::{ColumnId, FieldColumn, StateTable};

#[allow(unsafe_code)]
fn arc_vec_to_arrow_buffer<T: RefUnwindSafe + Send + Sync + 'static>(arc: Arc<Vec<T>>) -> Buffer {
    let byte_len = arc.len().saturating_mul(std::mem::size_of::<T>());
    let ptr = if byte_len == 0 {
        NonNull::<u8>::dangling()
    } else {
        NonNull::new(arc.as_ptr() as *mut u8).unwrap_or_else(NonNull::dangling)
    };
    let owner: Arc<dyn Allocation> = arc;
    // SAFETY: `ptr` points to `byte_len` initialized bytes inside `arc: Arc<Vec<T>>`.
    // Retaining `owner` inside `Buffer` keeps `Arc::strong_count >= 2` until all
    // Arrow PyCapsule consumers release the array, guaranteeing `Arc::make_mut`
    // Copy-on-Write isolation on the Rust simulation side.
    unsafe { Buffer::from_custom_allocation(ptr, byte_len, owner) }
}

pub fn export_column_pyarray(state: &StateTable, name: &str) -> PyResult<PyArray> {
    let col_id: ColumnId = state
        .column_id(name)
        .ok_or_else(|| PyKeyError::new_err(format!("unknown column '{name}'")))?;
    let col = state
        .column(col_id)
        .ok_or_else(|| PyKeyError::new_err(format!("missing column '{name}'")))?;

    let (array, dt): (ArrayRef, DataType) = match col {
        FieldColumn::ScalarF64(arc) => {
            let len = arc.len();
            let buf = arc_vec_to_arrow_buffer(Arc::clone(arc));
            (
                Arc::new(Float64Array::new(ScalarBuffer::<f64>::new(buf, 0, len), None)),
                DataType::Float64,
            )
        }
        FieldColumn::DiscreteI64(arc) => {
            let len = arc.len();
            let buf = arc_vec_to_arrow_buffer(Arc::clone(arc));
            (
                Arc::new(Int64Array::new(ScalarBuffer::<i64>::new(buf, 0, len), None)),
                DataType::Int64,
            )
        }
        FieldColumn::BitFlagU64(arc) => {
            let len = arc.len();
            let buf = arc_vec_to_arrow_buffer(Arc::clone(arc));
            (
                Arc::new(UInt64Array::new(ScalarBuffer::<u64>::new(buf, 0, len), None)),
                DataType::UInt64,
            )
        }
        FieldColumn::FixedI128(_) => {
            return Err(PyKeyError::new_err(
                "FixedI128 column requires explicit scaling before Arrow primitive export",
            ));
        }
    };

    let field = Arc::new(Field::new(name, dt, false));
    Ok(PyArray::new(array, field))
}

pub fn export_state_record_batch(
    state: &StateTable,
    col_names: &[String],
) -> PyResult<PyRecordBatch> {
    let mut fields = Vec::with_capacity(col_names.len());
    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(col_names.len());

    for name in col_names {
        let py_arr = export_column_pyarray(state, name)?;
        let (arr, field) = py_arr.into_inner();
        fields.push(field);
        arrays.push(arr);
    }

    let schema = Arc::new(Schema::new(fields));
    let batch = RecordBatch::try_new(schema, arrays)
        .map_err(|e| PyRuntimeError::new_err(format!("failed building Arrow RecordBatch: {e}")))?;
    Ok(PyRecordBatch::new(batch))
}
