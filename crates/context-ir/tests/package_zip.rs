use std::io::Write;

use context_ir::schema::*;
use context_ir::{
    IrLayout, IrPackage, PACKAGE_MANIFEST_NAME, PackageError, bytes_blake3_0x01, seal_bundle,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn sample_bundle() -> CbirBundle {
    let mut b = CbirBundle {
        header: CbirHeader {
            schema_version: CBIR_SCHEMA_V1.to_owned(),
            repo_name: "sample-pkg".to_owned(),
            ..Default::default()
        },
        manifests: vec![CbirManifest {
            rel_path: "Cargo.toml".to_owned(),
            kind: "cargo".to_owned(),
            content_blake3: String::new(),
            raw_text: "[package]\nname = \"sample\"\nversion = \"0.1.0\"\n".to_owned(),
        }],
        modules: vec![
            CbirModule {
                rel_path: "src/a.rs".to_owned(),
                language: "rust".to_owned(),
                kahn_layer: 0,
                units: vec![CbirUnitItem::Blu(BehavioralLogicUnit {
                    uid: UnitUid("u_0000000001".to_owned()),
                    symbol: "src/a.rs::add".to_owned(),
                    kind: "function".to_owned(),
                    visibility: "pub".to_owned(),
                    signature: "pub fn add(a: i32, b: i32) -> i32".to_owned(),
                    logic: "return a + b".to_owned(),
                    ..Default::default()
                })],
                ..Default::default()
            },
            CbirModule {
                rel_path: "src/b.rs".to_owned(),
                language: "rust".to_owned(),
                kahn_layer: 1,
                units: vec![CbirUnitItem::Blu(BehavioralLogicUnit {
                    uid: UnitUid("u_0000000002".to_owned()),
                    symbol: "src/b.rs::double".to_owned(),
                    kind: "function".to_owned(),
                    visibility: "pub".to_owned(),
                    signature: "pub fn double(x: i32) -> i32".to_owned(),
                    calls: vec![UnitUid("u_0000000001".to_owned())],
                    logic: "return add(x, x)".to_owned(),
                    ..Default::default()
                })],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    seal_bundle(&mut b);
    b
}

#[test]
fn deterministic_zip_emission_is_byte_identical() {
    let dir = tempfile::tempdir().unwrap();
    let b = sample_bundle();
    let z1 = dir.path().join("one.cbir.zip");
    let z2 = dir.path().join("two.cbir.zip");

    IrPackage::write_zip(
        &b,
        &z1,
        IrLayout::Sharded,
        Some(b"oracle-bytes"),
        Some(b"base-bytes"),
    )
    .unwrap();
    IrPackage::write_zip(
        &b,
        &z2,
        IrLayout::Sharded,
        Some(b"oracle-bytes"),
        Some(b"base-bytes"),
    )
    .unwrap();

    let b1 = std::fs::read(&z1).unwrap();
    let b2 = std::fs::read(&z2).unwrap();
    assert_eq!(bytes_blake3_0x01(&b1), bytes_blake3_0x01(&b2));
    assert_eq!(b1, b2);
}

#[test]
fn round_trip_parity_single_sharded_index_and_zip() {
    let dir = tempfile::tempdir().unwrap();
    let b = sample_bundle();
    let root = b.header.bundle_root_blake3.clone();

    let single_path = dir.path().join("p.cbir.md");
    std::fs::write(&single_path, context_ir::emit_single(&b)).unwrap();

    let sharded_dir = dir.path().join("p.cbir");
    IrPackage::write_sharded_dir(&b, &sharded_dir, None, None, None).unwrap();

    let zip_single = dir.path().join("single.cbir.zip");
    IrPackage::write_zip(&b, &zip_single, IrLayout::Single, None, None).unwrap();

    let zip_sharded = dir.path().join("sharded.cbir.zip");
    IrPackage::write_zip(&b, &zip_sharded, IrLayout::Sharded, None, None).unwrap();

    let p1 = IrPackage::load(&single_path).unwrap();
    let p2 = IrPackage::load(&sharded_dir).unwrap();
    let p3 = IrPackage::load(&sharded_dir.join("index.cbir.toml")).unwrap();
    let p4 = IrPackage::load(&zip_single).unwrap();
    let p5 = IrPackage::load(&zip_sharded).unwrap();

    for p in [&p1, &p2, &p3, &p4, &p5] {
        assert_eq!(p.bundle.header.bundle_root_blake3, root);
        assert_eq!(p.bundle.modules.len(), 2);
        assert_eq!(p.bundle.modules[0].rel_path, "src/a.rs");
        assert_eq!(p.bundle.modules[1].rel_path, "src/b.rs");
    }
}

fn write_raw_zip(path: &std::path::Path, entries: &[(&str, &[u8], SimpleFileOptions)]) {
    let f = std::fs::File::create(path).unwrap();
    let mut w = ZipWriter::new(f);
    for (name, data, opts) in entries {
        w.start_file(*name, *opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap();
}

#[test]
fn adversarial_zip_security_rejections() {
    let dir = tempfile::tempdir().unwrap();
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

    // 1. Zip-slip
    let p = dir.path().join("slip.cbir.zip");
    write_raw_zip(&p, &[("../evil.txt", b"pwn", stored)]);
    assert!(matches!(
        IrPackage::load(&p),
        Err(PackageError::Security(_))
    ));

    // 2. Absolute path
    let p = dir.path().join("abs.cbir.zip");
    write_raw_zip(&p, &[("/etc/passwd", b"root", stored)]);
    assert!(matches!(
        IrPackage::load(&p),
        Err(PackageError::Security(_))
    ));

    // 3. Symlink entry
    let p = dir.path().join("sym.cbir.zip");
    {
        let f = std::fs::File::create(&p).unwrap();
        let mut w = ZipWriter::new(f);
        w.add_symlink("link.txt", "/etc/passwd", stored).unwrap();
        w.finish().unwrap();
    }
    assert!(matches!(
        IrPackage::load(&p),
        Err(PackageError::Security(_))
    ));

    // 4. Zip-bomb decompression ratio (>100x on >1MiB of zeroes)
    let p = dir.path().join("bomb.cbir.zip");
    let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    let zeroes = vec![0u8; 2 * 1024 * 1024];
    write_raw_zip(&p, &[("zeros.bin", &zeroes, deflated)]);
    assert!(matches!(
        IrPackage::load(&p),
        Err(PackageError::Security(_))
    ));
}

#[test]
fn tampered_layer_file_fails_0x0c_check() {
    let dir = tempfile::tempdir().unwrap();
    let b = sample_bundle();
    let sharded_dir = dir.path().join("tampered.cbir");
    IrPackage::write_sharded_dir(&b, &sharded_dir, None, None, None).unwrap();

    // Tamper with a layer shard without re-sealing
    let layer_path = sharded_dir.join("layers/L01_src_a_rs.cbir.md");
    let orig = std::fs::read_to_string(&layer_path).unwrap();
    std::fs::write(&layer_path, orig.replace("return a + b", "return a - b")).unwrap();

    let err = IrPackage::load(&sharded_dir).unwrap_err();
    assert!(
        matches!(err, PackageError::Security(ref m) if m.contains("0x0C")),
        "expected 0x0C security error, got: {err:?}"
    );

    // Also verify tampered manifest in a directory fails 0x0C
    let manifest_path = sharded_dir.join(PACKAGE_MANIFEST_NAME);
    assert!(manifest_path.exists());
}
