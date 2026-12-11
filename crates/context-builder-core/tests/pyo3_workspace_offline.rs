//! Stage 2 on a PyO3-shaped multi-crate workspace: attribute macros, `#[pymethods]` impls with generics and
//! `where` clauses, inner attributes after a module doc comment, `use` imports and a `#[pymodule]` function must
//! survive the encode, scaffold and static-audit round trip with full interface parity. No toolchain is needed.

mod common;

use common::*;
use context_builder_core::compile::{CompileOptions, VerifyOptions, compile, verify};
use tempfile::TempDir;

const PY_LIB: &str = r#"//! PyO3 extension exporting a digital twin handle.
//! Crate: bindings/ws-py
// pyo3 0.20's #[pymethods] emits a non-local impl; harmless, allowed here.
#![allow(non_local_definitions)]

use pyo3::prelude::*;
use ws_leaf::double_checked;

/// Aggregated handle stepped in lockstep.
#[pyclass]
pub struct PyTwin {
    state: i64,
    history: Vec<i64>,
}

#[pymethods]
impl PyTwin {
    #[new]
    pub fn new() -> Self {
        let mut history = Vec::new();
        history.push(0);
        history.push(1);
        history.push(2);
        let state = history.len() as i64;
        PyTwin { state, history }
    }

    #[getter]
    pub fn phase(&self) -> u8 {
        let mut p: u8 = 0;
        if self.state > 10 {
            p += 1;
        }
        if self.state > 100 {
            p += 1;
        }
        p
    }

    pub fn run<T>(&mut self, steps: usize, hook: T) -> PyResult<f64>
    where
        T: Fn(i64) -> i64, // trailing note
    {
        let mut total = 0.0_f64;
        for i in 0..steps {
            let v = hook(i as i64);
            total += v as f64;
            self.history.push(v);
        }
        self.state += steps as i64;
        Ok(total)
    }
}

#[pymodule]
fn ws_py(_py: Python<'_>, m: &PyModule) -> PyResult<()> {
    let _ = double_checked(1);
    m.add_class::<PyTwin>()?;
    m.add("ANSWER", 42)?;
    Ok(())
}
"#;

#[tokio::test]
async fn pyo3_shaped_workspace_scaffolds_and_passes_the_static_audit() {
    let repo = TempDir::new().unwrap();
    write_workspace(repo.path());
    let root = std::fs::read_to_string(repo.path().join("Cargo.toml")).unwrap();
    std::fs::write(
        repo.path().join("Cargo.toml"),
        root.replace(
            "members = [\"crates/leaf\", \"crates/audit\"]",
            "members = [\"crates/leaf\", \"crates/audit\", \"bindings/ws-py\"]\n\n[workspace.dependencies]\npyo3 = { version = \"0.20\", features = [\"extension-module\", \"abi3-py310\"] }",
        ),
    )
    .unwrap();
    std::fs::create_dir_all(repo.path().join("bindings/ws-py/src")).unwrap();
    std::fs::write(
        repo.path().join("bindings/ws-py/Cargo.toml"),
        "[package]\nname = \"ws-py\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nname = \"ws_py\"\ncrate-type = [\"cdylib\", \"rlib\"]\n\n[dependencies]\nws-leaf = { path = \"../../crates/leaf\" }\npyo3 = { workspace = true }\n",
    )
    .unwrap();
    std::fs::write(repo.path().join("bindings/ws-py/src/lib.rs"), PY_LIB).unwrap();

    let work = TempDir::new().unwrap();
    let p = pack(repo.path(), &work.path().join("ir")).await;
    let ir = context_builder_core::compile::load_ir(&p.ir).unwrap();
    // the encoder excludes the extension-module crate from the test command and keeps it in the build
    assert!(
        ir.oracle
            .test_commands
            .iter()
            .any(|c| c.contains("--exclude ws-py")),
        "{:?}",
        ir.oracle.test_commands
    );
    assert!(
        ir.oracle
            .build_commands
            .iter()
            .all(|c| !c.contains("--exclude"))
    );

    let out = work.path().join("scaffold");
    let r = compile(CompileOptions {
        ir: p.ir.clone(),
        out: out.clone(),
        oracle: Some(p.oracle.clone()),
        scaffold_only: true,
        force: true,
        ..Default::default()
    })
    .await
    .expect("scaffold");
    let cert = r.certificate.unwrap();
    assert_eq!(cert.rtce.interface_parity, 1.0);
    assert_eq!(cert.gate_verdicts.gate1_uast_parity.status, "pass");
    assert_eq!(cert.gate_verdicts.gate2_boundary_parity.status, "pass");

    let text = std::fs::read_to_string(out.join("bindings/ws-py/src/lib.rs")).unwrap();
    // inner attribute stays after the module doc and before the first item; macros stay attached to their items
    let doc = text.find("//! PyO3 extension").unwrap();
    let inner = text.find("#![allow(non_local_definitions)]").unwrap();
    let first_use = text.find("use pyo3::prelude::*;").unwrap();
    let class = text.find("#[pyclass]").unwrap();
    assert!(
        doc < inner && inner < first_use && first_use < class,
        "{text}"
    );
    assert!(text.contains("#[pymethods]\nimpl PyTwin {"), "{text}");
    assert!(
        text.contains("#[new]\n    pub fn new() -> Self {"),
        "{text}"
    );
    assert!(
        text.contains("#[getter]\n    pub fn phase(&self) -> u8 {"),
        "{text}"
    );
    assert!(
        text.contains("where\n        T: Fn(i64) -> i64, // trailing note\n    {"),
        "{text}"
    );
    assert!(text.contains("#[pymodule]\nfn ws_py("), "{text}");
    assert_eq!(
        text.matches("use pyo3::prelude::*;").count(),
        1,
        "imports are never duplicated"
    );

    let (vcert, rep) = verify(&VerifyOptions {
        ir: p.ir.clone(),
        target: out,
        oracle: Some(p.oracle.clone()),
        static_only: true,
        ..Default::default()
    })
    .expect("static audit of the scaffold");
    assert_eq!(vcert.gate_verdicts.gate1_uast_parity.status, "pass");
    assert!(rep.gate1.passed() && rep.gate2.passed());
}
