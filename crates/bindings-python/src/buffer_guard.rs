use std::ffi::{c_int, c_void};
use std::sync::Arc;

use pyo3::exceptions::PyBufferError;
use pyo3::ffi;
use pyo3::prelude::*;

/// Immutable PEP 3118 buffer owner backed by `Arc<Vec<f64>>`.
/// Rejects `PyBUF_WRITABLE` at the C-API level so NumPy (`setflags(write=True)`)
/// and `memoryview` cannot escalate read-only views into mutable aliases.
#[pyclass(frozen, module = "fried_catfish._core")]
#[derive(Debug, Clone)]
pub struct FrozenF64Buffer {
    data: Arc<Vec<f64>>,
    shape: [ffi::Py_ssize_t; 1],
    strides: [ffi::Py_ssize_t; 1],
}

impl FrozenF64Buffer {
    pub fn from_arc(data: Arc<Vec<f64>>) -> Self {
        let len = data.len() as ffi::Py_ssize_t;
        Self {
            data,
            shape: [len],
            strides: [std::mem::size_of::<f64>() as ffi::Py_ssize_t],
        }
    }
}

#[pymethods]
impl FrozenF64Buffer {
    pub fn __len__(&self) -> usize {
        self.data.len()
    }

    pub fn ptr_address(&self) -> usize {
        self.data.as_ptr() as usize
    }

    #[allow(unsafe_code)]
    unsafe fn __getbuffer__(
        slf: Bound<'_, Self>,
        view: *mut ffi::Py_buffer,
        flags: c_int,
    ) -> PyResult<()> {
        if view.is_null() {
            return Err(PyBufferError::new_err("null Py_buffer pointer"));
        }
        if (flags & ffi::PyBUF_WRITABLE) != 0 {
            return Err(PyBufferError::new_err(
                "fried-catfish column buffers are strictly read-only to preserve CoW and Rust aliasing invariants",
            ));
        }

        let inner = slf.get();
        let itemsize = std::mem::size_of::<f64>() as ffi::Py_ssize_t;
        let len_bytes = (inner.data.len() as ffi::Py_ssize_t).saturating_mul(itemsize);

        // SAFETY: `slf` is a frozen Python object owning an `Arc<Vec<f64>>`.
        // Incrementing `(*view).obj` pins `slf` (and therefore the `Arc` allocation)
        // until CPython invokes release; while `Arc::strong_count >= 2`, any Rust
        // mutation detaches via `Arc::make_mut` Copy-on-Write without touching this buffer.
        unsafe {
            (*view).buf = inner.data.as_ptr() as *mut c_void;
            (*view).obj = slf.as_ptr();
            ffi::Py_INCREF((*view).obj);
            (*view).len = len_bytes;
            (*view).readonly = 1;
            (*view).itemsize = itemsize;
            (*view).format = if (flags & ffi::PyBUF_FORMAT) != 0 {
                c"d".as_ptr().cast_mut()
            } else {
                std::ptr::null_mut()
            };
            (*view).ndim = 1;
            (*view).shape = if (flags & ffi::PyBUF_ND) != 0 {
                inner.shape.as_ptr() as *mut ffi::Py_ssize_t
            } else {
                std::ptr::null_mut()
            };
            (*view).strides = if (flags & ffi::PyBUF_STRIDES) != 0 {
                inner.strides.as_ptr() as *mut ffi::Py_ssize_t
            } else {
                std::ptr::null_mut()
            };
            (*view).suboffsets = std::ptr::null_mut();
            (*view).internal = std::ptr::null_mut();
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    unsafe fn __releasebuffer__(&self, _view: *mut ffi::Py_buffer) {
        // Memory is owned by `self.data: Arc<Vec<f64>>` and released when CPython decrefs `view.obj`.
    }
}
