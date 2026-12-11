#![allow(dead_code)]
use context_ir::*;

pub fn sample_bundle() -> CbirBundle {
    let mut b = CbirBundle::default();
    b.header.repo_name = "demo".into();
    b.header.base_git_commit = "a4f91c2e8b77401d3c9f2210b8a4e7d21f0c8911".into();
    b.header.glossary.insert(
        "SHBT".into(),
        "Spectral Holographic Boundary Transform".into(),
    );
    b.header.global_invariants = vec![
        "INV-01: no secrets".into(),
        "INV-02: \"quoted\" # hash".into(),
    ];
    b.manifests.push(CbirManifest {
        rel_path: "Cargo.toml".into(),
        kind: "cargo".into(),
        raw_text: "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".into(),
        content_blake3: String::new(),
    });
    b.schemas.push(CbirSchemaFile {
        rel_path: "db/schema.sql".into(),
        kind: "sql".into(),
        raw_text: "CREATE TABLE t (id INTEGER PRIMARY KEY);\n".into(),
        content_blake3: String::new(),
    });
    b.contracts.ffi.push(FfiContract {
        id: "ffi::demo::compute".into(),
        producer_uid: "u_0000000001".into(),
        producer_module: "src/lib.rs".into(),
        consumer_modules: vec!["py/runner.py".into()],
        abi: "pyo3".into(),
        py_signature: "compute(x: float) -> float".into(),
        external: false,
    });
    b.contracts.http_sse_ws.push(HttpContract {
        id: "http::GET::/items".into(),
        protocol: "http".into(),
        method: "GET".into(),
        path: "/items".into(),
        producer_uid: String::new(),
        producer_module: "src/server.py".into(),
        consumer_modules: vec![],
        external: true,
    });
    b.oracle.build_commands = vec!["cargo build --offline".into()];
    b.oracle.test_commands = vec!["cargo test --offline".into()];
    let t1 = "#[test]\nfn it_works() {\n    assert_eq!(2 + 2, 4);\n}\n".to_owned();
    b.oracle.test_files.push(OracleTestFileRef {
        rel_path: "tests/basic.rs".into(),
        blake3: String::new(),
        bytes: 0,
        kind: "file".into(),
        append_to: String::new(),
        content: t1,
    });
    b.oracle.golden_vectors.push(GoldenVector {
        test_id: "t1".into(),
        input: "2".into(),
        expected: "4".into(),
    });
    b.assets.push(AssetEntry {
        rel_path: "Cargo.lock".into(),
        kind: "lockfile".into(),
        blake3: "ab".repeat(32),
        bytes: 10,
        source_ref: "cbir-base".into(),
    });
    let mut m = CbirModule {
        rel_path: "src/lib.rs".into(),
        language: "RUST".into(),
        kahn_layer: 0,
        scc_id: "none".into(),
        imports: vec!["use std::fmt;".into()],
        types_verbatim: "// INVARIANT: dt must stay positive.\n#[derive(Debug)]\npub struct State {\n    pub dt: f64,\n}\n".into(),
        tail_verbatim: String::new(),
        containers: vec![ContainerShell {
            id: "c0".into(),
            shell: "impl State {\n    @@cbir-members@@\n}".into(),
        }],
        units: vec![],
        module_merkle_blake3: String::new(),
    };
    m.units.push(CbirUnitItem::Verbatim(VerbatimBlock {
        uid: UnitUid("u_1a90cc4e11".into()),
        symbol: "src/lib.rs::kahan_sum".into(),
        reason: VerbatimReason::NumericalKernel,
        raw_code: "// SAFETY: exact ordering.\npub fn kahan_sum(xs: &[f64]) -> f64 {\n    let mut s = 0.0;\n    for x in xs { s += x; }\n    s\n}".into(),
        container: String::new(),
        visibility: "pub".into(),
        kind: "function".into(),
        attrs: vec![],
        signature: "pub fn kahan_sum(xs: &[f64]) -> f64".into(),
        iface_hash: String::new(),
        body_blake3: String::new(),
    }));
    m.units.push(CbirUnitItem::Blu(BehavioralLogicUnit {
        uid: UnitUid("u_0000000001".into()),
        symbol: "src/lib.rs::State::step".into(),
        visibility: "pub".into(),
        kind: "method".into(),
        container: "c0".into(),
        attrs: vec!["#[inline]".into()],
        signature: "pub fn step(&mut self, n: u32) -> Result<f64, String>".into(),
        preconditions: vec!["n > 0".into()],
        postconditions: vec!["result.is_finite()".into()],
        errors_panics: vec!["Err(\"bad\") if n == 0 || dt <= 0".into()],
        state_mutations: vec![],
        constants_used: vec!["SCALE = 0.5".into()],
        calls: vec![UnitUid("u_1a90cc4e11".into())],
        invariants: vec!["INVARIANT: never NaN".into()],
        logic: "1. Validate n.\n2. Return Ok(kahan_sum(..) * 0.5).\nSample \"\"\" and ``` and ~~~~ markers.".into(),
        iface_hash: String::new(),
        body_spec_hash: String::new(),
    }));
    b.modules.push(m);
    seal_bundle(&mut b);
    b
}
