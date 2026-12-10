use std::collections::BTreeSet;

use context_ir::*;

fn sample_bundle() -> CbirBundle {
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

#[test]
fn m0_t1_parse_emit_reparse_round_trip_invariance() {
    let b = sample_bundle();
    let text1 = emit_single(&b);
    let parsed = parse_bundle(&text1, "demo.cbir.md").unwrap_or_else(|d| panic!("diags: {d:#?}"));
    assert_eq!(
        parsed, b,
        "parsed bundle must equal the sealed source bundle"
    );
    let text2 = emit_single(&parsed);
    assert_eq!(text1, text2, "emit(parse(emit(b))) must be a fixed point");
    let reparsed = parse_bundle(&text2, "demo.cbir.md").unwrap();
    assert_eq!(reparsed, parsed);
    // validator is clean on a freshly sealed bundle
    let rep = validate_bundle(&parsed);
    assert!(rep.is_ok(), "{rep:?}");
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);

    // BOM + CRLF input is accepted identically
    let crlf = format!("\u{feff}{}", text1.replace('\n', "\r\n"));
    assert_eq!(parse_bundle(&crlf, "x").unwrap(), b);

    // sharded layout shares the identical AST
    let sh = emit_sharded(&b);
    assert!(sh.index_toml.contains("schema_version"));
    assert!(sh.shards.len() >= 2);
    let back = parse_shard_set(&sh.index_toml, &sh.shards, "index.cbir.toml").unwrap();
    let mut expect = b.clone();
    expect.header.layout = IrLayout::Sharded;
    assert_eq!(back, expect);
}

#[test]
fn m0_t2_anti_collision_fences_round_trip_bit_identically() {
    let mut b = sample_bundle();
    let nasty = [
        "fn demo() {\n    let s = \"```rust\\n```\";\n    let t = r#\"\"\"triple\"\"\"#;\n}",
        "def f():\n    \"\"\"doc ``` with ~~~ inline\"\"\"\n    return '''x'''",
        "~~~~\nnot a closer because the real fence is longer\n~~~~",
        "~~~~~~~~ eight tildes\n~~~~ four tildes\n```\n@@end verbatim\n@@end module",
    ];
    for (i, raw) in nasty.iter().enumerate() {
        let uid = format!("u_ee0000000{}", i + 1);
        b.modules[0]
            .units
            .push(CbirUnitItem::Verbatim(VerbatimBlock {
                uid: UnitUid(uid),
                symbol: format!("src/lib.rs::nasty{i}"),
                reason: VerbatimReason::PragmaPinned,
                raw_code: (*raw).to_owned(),
                container: String::new(),
                visibility: String::new(),
                kind: "function".into(),
                attrs: vec![],
                signature: String::new(),
                iface_hash: String::new(),
                body_blake3: String::new(),
            }));
    }
    seal_bundle(&mut b);
    let text = emit_single(&b);
    // the 4-tilde-containing payload forces a >=5 tilde fence; the 8-tilde payload forces 9
    assert!(
        text.contains("\n~~~~~rust\n")
            || text.contains("\n~~~~~RUST\n")
            || text
                .lines()
                .any(|l| l.starts_with("~~~~~") && !l.starts_with("~~~~~~"))
    );
    assert!(
        text.lines().any(|l| l == "~~~~~~~~~"),
        "8-tilde run must lengthen the fence to 9"
    );
    assert!(
        text.contains("bytes=\""),
        "pathological payloads carry bytes= framing"
    );
    let parsed = parse_bundle(&text, "n.cbir.md").unwrap_or_else(|d| panic!("{d:#?}"));
    for (i, raw) in nasty.iter().enumerate() {
        let got = parsed.modules[0]
            .units
            .iter()
            .find_map(|u| match u {
                CbirUnitItem::Verbatim(v) if v.symbol == format!("src/lib.rs::nasty{i}") => {
                    Some(&v.raw_code)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(got, raw, "payload {i} must round-trip bit-identically");
    }
    assert_eq!(parsed, b);
    assert_eq!(emit_single(&parsed), text);
}

fn line_of(text: &str, needle: &str) -> u32 {
    text.lines().position(|l| l.contains(needle)).unwrap() as u32 + 1
}

#[test]
fn m0_t3_five_simultaneous_defects_yield_exact_line_diagnostics_without_panic() {
    let doc = r#"@@cbir v1
~~~~toml
schema_version = "cbir.v9"
repo_name = "x"
layout = "single"
~~~~
@@end cbir

@@manifest path="Cargo.toml" kind="cargo"
~~~~~toml
[package]
name = "x"
@@end manifest

@@module path="a.rs" lang="rust" layer="0" scc="none"
@@unit uid="u_0000000001" symbol="a.rs::f" vis="pub" kind="function"
~~~~toml
signature = "fn f()"
bogus_key = 1
~~~~
@@end unit
@@unit uid="u_0000000001" symbol="a.rs::g" vis="pub" kind="function"
~~~~toml
signature = "fn g()"
~~~~
@@end unit

@@module path="b.rs" lang="rust" layer="0" scc="none"
@@end module
"#;
    let out = parse_bundle_lossy(doc, "five.cbir.md");
    let d = &out.diagnostics;
    let by_code = |c: &str| {
        d.iter()
            .find(|x| x.code.contains(c))
            .unwrap_or_else(|| panic!("missing {c}: {d:#?}"))
    };
    assert_eq!(
        by_code("E005_UNSUPPORTED_SCHEMA").line,
        line_of(doc, "schema_version")
    );
    assert_eq!(by_code("E001_UNCLOSED_FENCE").line, 10);
    assert_eq!(by_code("E003_TOML_INVALID").line, line_of(doc, "bogus_key"));
    let dup = by_code("E004_DUP_UID");
    assert_eq!(dup.line, line_of(doc, "a.rs::g"));
    assert_eq!(
        by_code("E006_MISSING_END").line,
        line_of(doc, "path=\"a.rs\"")
    );
    let codes: BTreeSet<&str> = d.iter().map(|x| x.code.as_str()).collect();
    assert!(codes.len() >= 5, "five distinct codes expected: {codes:?}");
    assert!(
        d.iter()
            .all(|x| x.line >= 1 && x.column >= 1 && !x.hint.is_empty())
    );

    // strict parse refuses; garbage never panics
    assert!(parse_bundle(doc, "x").is_err());
    for junk in [
        "",
        "@@",
        "@@cbir",
        "@@module path=\"",
        "~~~~\n",
        "@@unit uid=\n~~~~toml\n",
        "\u{feff}@@end x\n",
    ] {
        let _ = parse_bundle_lossy(junk, "junk");
    }
    // diagnostics are capped at 32
    let many = "@@bogus\n".repeat(200);
    assert!(parse_bundle_lossy(&many, "many").diagnostics.len() <= MAX_PARSE_DIAGNOSTICS);
}

#[test]
fn m0_t4_domain_separation_and_rfc8785_utf16_vectors() {
    let payload = r#"{"b":2,"a":[1,2,3],"c":"x"}"#;
    let mut digests = BTreeSet::new();
    for tag in 0x01u8..=0x0D {
        digests.insert(commit_jcs_json(tag, payload).unwrap());
    }
    assert_eq!(
        digests.len(),
        13,
        "tags 0x01..=0x0D must yield 13 distinct digests"
    );
    // key order independent, tag dependent
    assert_eq!(
        commit_jcs_json(0x07, r#"{"a":1,"b":2}"#).unwrap(),
        commit_jcs_json(0x07, r#"{ "b" : 2, "a" : 1 }"#).unwrap()
    );
    assert_ne!(
        commit_jcs_json(0x07, r#"{"a":1}"#).unwrap(),
        commit_jcs_json(0x08, r#"{"a":1}"#).unwrap()
    );
    // RFC 8785 section 3.2.3: supplementary-plane keys sort by UTF-16 code units
    let input = "{\"\\uE000\":2,\"\u{1F600}\":1,\"\\r\":3,\"1\":4,\"\\u0080\":5,\"\\u20AC\":6}";
    let canon = jcs_canonicalize_str(input).unwrap();
    assert_eq!(
        canon,
        "{\"\\r\":3,\"1\":4,\"\u{0080}\":5,\"\u{20AC}\":6,\"\u{1F600}\":1,\"\u{E000}\":2}"
    );
    // registry constants are frozen and distinct
    assert_eq!(DOMAIN_UAST_BODY, 0x01);
    assert_eq!(DOMAIN_ARTIFACT_MANIFEST, 0x06);
    assert_eq!(DOMAIN_CBIR_UNIT_IFACE, 0x07);
    assert_eq!(DOMAIN_CBIR_DIAG_FINGERPRINT, 0x0D);
}

#[test]
fn m0_extra_uid_reconciliation_certificate_and_signature_normalization() {
    let old = sample_bundle();
    let mut new = old.clone();
    // rename + move: same uid, new path
    new.modules[0].rel_path = "src/solver.rs".into();
    // a brand new unit lacking a prior uid but sharing (path, qualname) with an old unit
    let mut renamed = new.clone();
    renamed.modules[0].rel_path = "src/lib.rs".into();
    if let CbirUnitItem::Blu(b) = &mut renamed.modules[0].units[1] {
        b.uid = UnitUid("u_ffffffffff".into());
    }
    let rec = reconcile_uids(&old, &renamed);
    assert_eq!(rec.matched_by_path_qualname.len(), 1);
    assert!(rec.added.is_empty() && rec.removed.is_empty());
    let rec2 = reconcile_uids(&old, &new);
    assert_eq!(rec2.matched_by_uid.len(), 2);

    assert_eq!(
        normalize_signature("pub fn f(\n    a : i32,\n    b: &str,\n) -> u8"),
        normalize_signature("pub fn f(a: i32, b: &str) -> u8")
    );
    assert_eq!(unit_uid_for("src/flux.rs", "compute_flux").0.len(), 12);

    let cert = BuildCertificate::new(
        "mode1_clean",
        old.header.bundle_root_blake3.clone(),
        "00".repeat(32),
        true,
        GateVerdicts::default(),
        RtceMetrics::default(),
        BuildTelemetry::default(),
    );
    assert!(cert.verify_commitment());
    let mut tampered = cert.clone();
    tampered.mode = "mode2_diff".into();
    assert!(!tampered.verify_commitment());
    assert!(cert.to_markdown().is_ascii());
}
