mod common;

use std::fs;

use context_ir::v2::*;
use context_ir::*;

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("cbir-v2-pkg-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn doc(mode: BundleMode) -> DevIrDocument {
    let b = common::sample_bundle();
    from_bundle(
        &b,
        &FromBundleOptions {
            mode,
            ..Default::default()
        },
    )
}

#[test]
fn single_file_dev_loads_through_irpackage() {
    let dir = tmp("single");
    let p = dir.join("x.cbir.md");
    IrPackage::write_dev_file(&doc(BundleMode::Dev), None, &p).unwrap();
    let pkg = IrPackage::load(&p).unwrap();
    assert!(pkg.dev.is_some());
    assert_eq!(pkg.bundle.modules.len(), 1);
    assert_eq!(pkg.layout, IrLayout::Single);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn sealed_single_file_requires_and_verifies_state() {
    let dir = tmp("sealed");
    let p = dir.join("x.cbir.md");
    let d = doc(BundleMode::Sealed);
    let st = dev_state_for(&d, None);
    IrPackage::write_dev_file(&d, Some(&st), &p).unwrap();
    IrPackage::load(&p).expect("intact sealed doc loads");

    // missing state -> fail closed
    let sp = state_path_for_file(&p);
    let saved = fs::read_to_string(&sp).unwrap();
    fs::remove_file(&sp).unwrap();
    assert!(matches!(
        IrPackage::load(&p),
        Err(PackageError::Security(_))
    ));
    fs::write(&sp, &saved).unwrap();

    // tampered body -> fail closed
    let text = fs::read_to_string(&p).unwrap();
    let tampered = text.replace("Return Ok(kahan_sum(..) * 0.5)", "Return Ok(0.0)");
    assert_ne!(text, tampered, "fixture must contain the edited line");
    fs::write(&p, tampered).unwrap();
    match IrPackage::load(&p) {
        Err(PackageError::Security(m)) => assert!(m.contains("modified after sealing"), "{m}"),
        other => panic!("expected Security, got {other:?}"),
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn zip_and_sharded_dir_round_trip_v2() {
    let dir = tmp("zip");
    let d = doc(BundleMode::Sealed);
    let st = dev_state_for(&d, None);
    for layout in [IrLayout::Single, IrLayout::Sharded] {
        let z = dir.join(format!("{layout:?}.cbir.zip"));
        let m = IrPackage::write_dev_zip(&d, Some(&st), &z, layout, None, Some(b"base")).unwrap();
        assert_eq!(m.schema.as_deref(), Some("cbir.v2"));
        let pkg = IrPackage::load(&z).unwrap();
        assert_eq!(pkg.layout, layout);
        assert!(pkg.dev.is_some());
        assert_eq!(pkg.embedded_base.as_deref(), Some(&b"base"[..]));
        let out = dir.join(format!("un_{layout:?}"));
        IrPackage::unpack_zip(&z, &out).unwrap();
        let again = IrPackage::load(&out).unwrap();
        assert_eq!(again.bundle.modules.len(), pkg.bundle.modules.len());
    }
    let sd = dir.join("sharded");
    IrPackage::write_dev_dir(&d, Some(&st), &sd, IrLayout::Sharded, None, None, None).unwrap();
    let pkg = IrPackage::load(&sd).unwrap();
    assert_eq!(pkg.layout, IrLayout::Sharded);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn v1_documents_still_load_unchanged() {
    let dir = tmp("v1");
    let b = common::sample_bundle();
    let p = dir.join("v1.cbir.md");
    fs::write(&p, emit_single(&b)).unwrap();
    let pkg = IrPackage::load(&p).unwrap();
    assert!(pkg.dev.is_none());
    assert_eq!(pkg.bundle, b);
    let _ = fs::remove_dir_all(dir);
}
