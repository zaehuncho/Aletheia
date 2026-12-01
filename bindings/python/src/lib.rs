use aletheia_core::{
    analysis::{AnalysisError, AnalysisSnapshot, MAX_INSTRUCTION_COUNT, MAX_PE_BYTES},
    cancellation::Cancellation,
    cli::report::DEFAULT_INSTRUCTION_COUNT,
    image::{self, Format},
    project::Project as CoreProject,
};
use pyo3::{
    create_exception,
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
    types::{PyBytes, PyModule},
};
use serde::Serialize;
use std::{fs::File, io, path::PathBuf};

create_exception!(aletheia_native, InvalidImageError, PyValueError);
create_exception!(aletheia_native, UnsupportedImageError, PyValueError);
create_exception!(aletheia_native, AddressError, PyValueError);
create_exception!(aletheia_native, ProjectError, PyValueError);

#[pyclass(frozen, module = "aletheia_native")]
struct Snapshot {
    inner: AnalysisSnapshot,
}

#[pymethods]
impl Snapshot {
    #[staticmethod]
    fn open(py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        let inner = py
            .detach(move || AnalysisSnapshot::from_file(File::open(path)?))
            .map_err(snapshot_input_error)?;
        Ok(Self { inner })
    }

    #[staticmethod]
    fn from_bytes(py: Python<'_>, data: &Bound<'_, PyBytes>) -> PyResult<Self> {
        let bytes = data.as_bytes();
        if bytes.len() as u64 > MAX_PE_BYTES {
            return Err(PyValueError::new_err("snapshot input exceeds 128 MiB"));
        }
        let owned = bytes.to_vec();
        Ok(py.detach(move || Self {
            inner: AnalysisSnapshot::from_bytes(owned),
        }))
    }

    #[getter]
    fn byte_len(&self) -> usize {
        self.inner.byte_len()
    }

    #[getter]
    fn sha256(&self, py: Python<'_>) -> PyResult<String> {
        py.detach(|| self.inner.sha256(Cancellation::NEVER).map(str::to_owned))
            .map_err(runtime_error)
    }

    #[getter]
    fn format(&self) -> &'static str {
        match self.inner.format() {
            Format::Pe => "pe",
            Format::Elf => "elf",
            Format::MachO => "mach_o",
            Format::MachOUniversal => "mach_o_universal",
            Format::Unknown => "unknown",
        }
    }

    fn pe_info(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        python_report(py, &self.inner.pe)
    }

    fn pe_metadata(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let report = py
            .detach(|| self.inner.pe_metadata(Cancellation::NEVER))
            .map_err(runtime_error)?;
        python_report(py, &report)
    }

    fn portable_images(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let report = self.inner.portable_images().map_err(|error| match error {
            image::Error::Unsupported(_) => UnsupportedImageError::new_err(error.to_string()),
            image::Error::Limit(_) => PyValueError::new_err(error.to_string()),
            image::Error::Cancelled => runtime_error(error),
            image::Error::Invalid(_) | image::Error::Reader(_) => {
                InvalidImageError::new_err(error.to_string())
            }
        })?;
        python_report(py, &report)
    }

    fn portable_bytes_at<'py>(
        &self,
        py: Python<'py>,
        image_index: usize,
        address: u64,
        length: u64,
    ) -> Option<Bound<'py, PyBytes>> {
        self.inner
            .portable_bytes_at(image_index, address, length)
            .map(|bytes| PyBytes::new(py, bytes))
    }

    #[pyo3(signature = (address=0, count=DEFAULT_INSTRUCTION_COUNT, *, follow_calls=false))]
    fn disassemble(
        &self,
        py: Python<'_>,
        address: u64,
        count: u32,
        follow_calls: bool,
    ) -> PyResult<Py<PyAny>> {
        self.code_report(py, address, count, |snapshot, address, count| {
            snapshot.disassemble_cancellable(address, count, follow_calls, Cancellation::NEVER)
        })
    }

    #[pyo3(signature = (address=0, count=DEFAULT_INSTRUCTION_COUNT))]
    fn decompile(&self, py: Python<'_>, address: u64, count: u32) -> PyResult<Py<PyAny>> {
        self.code_report(py, address, count, AnalysisSnapshot::decompile)
    }

    #[pyo3(signature = (address=0, count=DEFAULT_INSTRUCTION_COUNT))]
    fn analyze_ir(&self, py: Python<'_>, address: u64, count: u32) -> PyResult<Py<PyAny>> {
        self.code_report(py, address, count, AnalysisSnapshot::analyze_ir)
    }
}

impl Snapshot {
    fn code_report<T: Serialize + Send + Sync>(
        &self,
        py: Python<'_>,
        address: u64,
        count: u32,
        analyze: impl FnOnce(&AnalysisSnapshot, u64, u32) -> Result<T, AnalysisError> + Send,
    ) -> PyResult<Py<PyAny>> {
        if !(1..=MAX_INSTRUCTION_COUNT).contains(&count) {
            return Err(PyValueError::new_err(format!(
                "instruction count must be in 1..={MAX_INSTRUCTION_COUNT}"
            )));
        }
        let report = py
            .detach(|| analyze(&self.inner, address, count))
            .map_err(analysis_error)?;
        python_report(py, &report)
    }
}

#[pyclass(frozen, module = "aletheia_native")]
struct Project {
    inner: CoreProject,
}

#[pymethods]
impl Project {
    #[staticmethod]
    fn open(py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        py.detach(move || {
            let file = File::open(path)?;
            let inner = CoreProject::from_file(file).map_err(ProjectError::new_err)?;
            Ok(Self { inner })
        })
    }

    #[getter]
    fn sample_path(&self) -> &str {
        &self.inner.sample_path
    }

    #[getter]
    fn sample_sha256(&self) -> &str {
        &self.inner.sample_sha256
    }

    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        python_report(py, &self.inner)
    }

    fn bind(&self, py: Python<'_>, snapshot: &Snapshot) -> PyResult<()> {
        py.detach(|| self.inner.bind(&snapshot.inner, Cancellation::NEVER))
            .map_err(ProjectError::new_err)
    }
}

fn snapshot_input_error(error: io::Error) -> PyErr {
    match error.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => {
            PyValueError::new_err(error.to_string())
        }
        _ => error.into(),
    }
}

fn analysis_error(error: AnalysisError) -> PyErr {
    match error {
        AnalysisError::Cancelled(_) => runtime_error(error),
        AnalysisError::InvalidPe(_) | AnalysisError::InvalidMapping => {
            InvalidImageError::new_err(error.to_string())
        }
        AnalysisError::UnsupportedMachine(_)
        | AnalysisError::UnsupportedIrMachine(_)
        | AnalysisError::UnsupportedArm64Machine(_) => {
            UnsupportedImageError::new_err(error.to_string())
        }
        AnalysisError::UnalignedArm64Address(_)
        | AnalysisError::UnmappedAddress(_)
        | AnalysisError::NonExecutableAddress(_)
        | AnalysisError::NotFileBacked(_)
        | AnalysisError::AddressOverflow => AddressError::new_err(error.to_string()),
        AnalysisError::SectionTooLarge { .. } => PyValueError::new_err(error.to_string()),
    }
}

fn python_report<T: Serialize + Sync>(py: Python<'_>, report: &T) -> PyResult<Py<PyAny>> {
    let encoded = py
        .detach(|| serde_json::to_vec(report))
        .map_err(runtime_error)?;
    let json = PyModule::import(py, "json")?;
    Ok(json
        .call_method1("loads", (PyBytes::new(py, &encoded),))?
        .unbind())
}

fn runtime_error(error: impl std::fmt::Display) -> PyErr {
    PyRuntimeError::new_err(error.to_string())
}

#[pymodule]
fn aletheia_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Snapshot>()?;
    module.add_class::<Project>()?;
    let py = module.py();
    module.add("InvalidImageError", py.get_type::<InvalidImageError>())?;
    module.add(
        "UnsupportedImageError",
        py.get_type::<UnsupportedImageError>(),
    )?;
    module.add("AddressError", py.get_type::<AddressError>())?;
    module.add("ProjectError", py.get_type::<ProjectError>())
}
