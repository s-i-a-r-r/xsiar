//! Immutable opaque seed handles. Python-owned memory cannot be wiped by this binding.
#![forbid(unsafe_code)]
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use xsiar_core::{self as core, Identity, Options, SignerKey};
fn generic(_: core::Error) -> PyErr {
    PyValueError::new_err("XSIAR operation failed.")
}

#[pyclass(frozen)]
struct Recipient(Identity);
#[pymethods]
impl Recipient {
    #[new]
    fn new(raw: &[u8]) -> PyResult<Self> {
        Ok(Self(Identity::try_from(raw).map_err(generic)?))
    }
    fn public<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyBytes>> {
        let raw = py.detach(|| self.0.public()).map_err(generic)?;
        Ok(PyBytes::new(py, &raw))
    }
}

#[pyclass(frozen)]
struct Signer(SignerKey);
#[pymethods]
impl Signer {
    #[new]
    fn new(raw: &[u8]) -> PyResult<Self> {
        Ok(Self(SignerKey::try_from(raw).map_err(generic)?))
    }
    fn public<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyBytes>> {
        let raw = py.detach(|| self.0.public()).map_err(generic)?;
        Ok(PyBytes::new(py, &raw))
    }
}
#[pyfunction]
fn seal<'p>(
    py: Python<'p>,
    msg: &[u8],
    recipients: Vec<Vec<u8>>,
    signer: Option<&Signer>,
    mode: (u16, bool, bool, bool),
    context: &[u8],
    password: Option<&str>,
) -> PyResult<Bound<'p, PyBytes>> {
    let opt = Options {
        suite: mode.0,
        record: mode.1,
        pad: mode.2,
        unsigned: mode.3,
        context,
        password,
    };
    let result = py
        .detach(|| core::seal(msg, &recipients, signer.map(|s| &s.0), &opt))
        .map_err(generic)?;
    Ok(PyBytes::new(py, &result))
}
#[pyfunction]
fn open<'p>(
    py: Python<'p>,
    packet: &[u8],
    keys: Vec<Py<Recipient>>,
    trusted: Vec<Vec<u8>>,
    context: &[u8],
    mode: (bool, bool),
    password: Option<&str>,
) -> PyResult<Bound<'p, PyBytes>> {
    let refs: Vec<_> = keys.iter().map(|k| &k.get().0).collect();
    let result = py
        .detach(|| core::open(packet, &refs, &trusted, context, mode.0, password, mode.1))
        .map_err(generic)?;
    Ok(PyBytes::new(py, &result))
}
#[pyfunction]
fn verify(
    py: Python<'_>,
    packet: &[u8],
    trusted: Vec<Vec<u8>>,
    context: &[u8],
    unsigned: bool,
) -> PyResult<usize> {
    py.detach(|| core::verify(packet, &trusted, context, unsigned).map(|f| f.count))
        .map_err(generic)
}
#[pyfunction]
fn inspect(packet: &[u8]) -> PyResult<usize> {
    core::parse(packet).map(|f| f.count).map_err(generic)
}
#[pyfunction]
fn bundle(py: Python<'_>, raw: &[u8]) -> PyResult<()> {
    py.detach(|| core::parse_bundle(raw)).map_err(generic)
}
#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(bundle, m)?)?;
    m.add_function(wrap_pyfunction!(contribute, m)?)?;
    m.add_function(wrap_pyfunction!(combine, m)?)?;
    m.add_class::<Chunks>()?;
    m.add_class::<Signer>()?;
    m.add_class::<Recipient>()?;
    m.add_function(wrap_pyfunction!(seal, m)?)?;
    m.add_function(wrap_pyfunction!(open, m)?)?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(inspect, m)?)
}

#[pyclass]
struct Chunks(core::Chunks);
#[pymethods]
impl Chunks {
    #[staticmethod]
    fn begin<'p>(
        py: Python<'p>,
        recipients: Vec<Vec<u8>>,
        signer: &Signer,
        mode: (u16, bool),
        context: &[u8],
        password: Option<&str>,
        length: u64,
    ) -> PyResult<(Bound<'p, PyBytes>, Self)> {
        let opt = Options {
            suite: mode.0,
            record: false,
            pad: mode.1,
            unsigned: false,
            context,
            password,
        };
        let (start, state) = py
            .detach(|| core::Chunks::begin(&recipients, &signer.0, &opt, length))
            .map_err(generic)?;
        Ok((PyBytes::new(py, &start), Self(state)))
    }
    #[staticmethod]
    fn verified(
        py: Python<'_>,
        start: &[u8],
        keys: Vec<Py<Recipient>>,
        trusted: Vec<Vec<u8>>,
        context: &[u8],
        password: Option<&str>,
        proof: (&[u8], &[u8]),
    ) -> PyResult<Self> {
        let refs: Vec<_> = keys.iter().map(|k| &k.get().0).collect();
        py.detach(|| {
            core::Chunks::verified(start, &refs, &trusted, context, password, proof.0, proof.1)
                .map(Self)
        })
        .map_err(generic)
    }
    fn step<'p>(&mut self, py: Python<'p>, data: &[u8]) -> PyResult<Bound<'p, PyBytes>> {
        let out = py.detach(|| self.0.step(data)).map_err(generic)?;
        Ok(PyBytes::new(py, &out))
    }
}

#[pyfunction]
fn contribute<'p>(
    py: Python<'p>,
    packet: &[u8],
    k: &Recipient,
    dest: &[u8],
    trust: Vec<Vec<u8>>,
    context: &[u8],
) -> PyResult<Bound<'p, PyBytes>> {
    let result = py
        .detach(|| core::contribute(packet, &k.0, dest, &trust, context))
        .map_err(generic)?;
    Ok(PyBytes::new(py, &result))
}
#[pyfunction]
fn combine<'p>(
    py: Python<'p>,
    packet: &[u8],
    blobs: Vec<Vec<u8>>,
    k: &Recipient,
    trust: Vec<Vec<u8>>,
    context: &[u8],
    password: Option<&str>,
) -> PyResult<Bound<'p, PyBytes>> {
    let result = py
        .detach(|| core::combine_contributions(packet, &blobs, &k.0, &trust, context, password))
        .map_err(generic)?;
    Ok(PyBytes::new(py, &result))
}
