use std::io::Write;
use std::process::{Command, Stdio};

use context_ir::schema::*;
use context_ir::{IrLayout, IrPackage, seal_bundle};
use serde_json::{Value, json};

fn sample_bundle() -> CbirBundle {
    let mut b = CbirBundle {
        header: CbirHeader {
            schema_version: CBIR_SCHEMA_V1.to_owned(),
            repo_name: "mcp-zip-test".to_owned(),
            ..Default::default()
        },
        manifests: vec![CbirManifest {
            rel_path: "Cargo.toml".to_owned(),
            kind: "cargo".to_owned(),
            content_blake3: String::new(),
            raw_text: "[package]\nname = \"mcp-zip-test\"\nversion = \"0.1.0\"\n".to_owned(),
        }],
        modules: vec![CbirModule {
            rel_path: "src/lib.rs".to_owned(),
            language: "rust".to_owned(),
            kahn_layer: 0,
            units: vec![CbirUnitItem::Blu(BehavioralLogicUnit {
                uid: UnitUid("u_1111111111".to_owned()),
                symbol: "src/lib.rs::greet".to_owned(),
                kind: "function".to_owned(),
                visibility: "pub".to_owned(),
                signature: "pub fn greet() -> i32".to_owned(),
                logic: "return 1".to_owned(),
                ..Default::default()
            })],
            ..Default::default()
        }],
        ..Default::default()
    };
    seal_bundle(&mut b);
    b
}

fn builder_bin() -> &'static str {
    env!("CARGO_BIN_EXE_context-builder")
}

fn run_mcp_session(ir: &std::path::Path, requests: &[Value]) -> Vec<Value> {
    let mut child = Command::new(builder_bin())
        .args(["mcp", &ir.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn context-builder mcp");

    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in requests {
            writeln!(stdin, "{req}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn mcp_read_and_patch_on_sharded_dir_and_zip() {
    let dir = tempfile::tempdir().unwrap();
    let b = sample_bundle();
    let orig_merkle = b.modules[0].module_merkle_blake3.clone();
    let orig_root = b.header.bundle_root_blake3.clone();

    let sharded = dir.path().join("sharded.cbir");
    IrPackage::write_sharded_dir(&b, &sharded, None, None, None).unwrap();

    let zipped = dir.path().join("archive.cbir.zip");
    IrPackage::write_zip(&b, &zipped, IrLayout::Sharded, None, Some(b"base-bytes")).unwrap();

    for target in [&sharded, &zipped] {
        let reqs = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_ir_module", "arguments": {"rel_path": "src/lib.rs"}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "patch_ir_module", "arguments": {
                "rel_path": "src/lib.rs",
                "expected_merkle": orig_merkle,
                "patches": [{"uid": "u_1111111111", "logic": "return 42"}]
            }}}),
        ];
        let resps = run_mcp_session(target, &reqs);
        assert_eq!(resps.len(), 2);
        assert_eq!(resps[0]["result"]["isError"], json!(false));
        assert_eq!(resps[1]["result"]["isError"], json!(false));

        // Verify the patched container still passes strict IrPackage::load (re-sealed 0x0C)
        let reloaded = IrPackage::load(target).unwrap();
        assert_ne!(reloaded.bundle.header.bundle_root_blake3, orig_root);
        let CbirUnitItem::Blu(blu) = &reloaded.bundle.modules[0].units[0] else {
            panic!("expected BLU");
        };
        assert_eq!(blu.logic, "return 42");
    }

    // Verify embedded base was preserved in the repacked zip
    let reloaded_zip = IrPackage::load(&zipped).unwrap();
    assert_eq!(
        reloaded_zip.embedded_base.as_deref(),
        Some(b"base-bytes".as_slice())
    );
}

#[test]
fn cli_pack_and_unpack_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let b = sample_bundle();
    let sharded = dir.path().join("in.cbir");
    IrPackage::write_sharded_dir(&b, &sharded, None, None, None).unwrap();

    let zip_out = dir.path().join("out.cbir.zip");
    let st = Command::new(builder_bin())
        .args([
            "pack",
            &sharded.to_string_lossy(),
            "--out",
            &zip_out.to_string_lossy(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    let unpacked = dir.path().join("unpacked");
    let st = Command::new(builder_bin())
        .args([
            "unpack",
            &zip_out.to_string_lossy(),
            "--out",
            &unpacked.to_string_lossy(),
        ])
        .status()
        .unwrap();
    assert!(st.success());
    assert!(unpacked.join("index.cbir.toml").exists());
    assert!(unpacked.join("cbir-package.toml").exists());
    assert_eq!(
        IrPackage::load(&unpacked)
            .unwrap()
            .bundle
            .header
            .bundle_root_blake3,
        b.header.bundle_root_blake3
    );
}
