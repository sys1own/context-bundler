mod common;

use context_builder_core::apply::{ApplyOptions, apply, diff_report};
use context_builder_core::compile::{CompileOptions, VerifyOptions, compile, verify};
use context_builder_core::error::EXIT_REFUSAL;
use context_builder_core::workspace::read_tree;
use context_bundler_core::llm::providers::ProviderKind;
use context_bundler_core::pack_ir::PackIrOptions;
use context_bundler_core::pack_ir::distill::EncoderConfig;
use context_bundler_core::pack_ir::driver::{LayoutChoice, PackIrRun, run_pack_ir};
use context_bundler_core::pack_ir::sidecar::OracleSidecar;
use context_ir::{IrLayout, IrPackage, bytes_blake3_0x01};

fn make_rust_fixture() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    common::write_tiny(d.path());
    d
}

fn make_run(
    repo: &std::path::Path,
    out: std::path::PathBuf,
    layout: LayoutChoice,
    embed_base: bool,
    embed_oracle: bool,
    shard_threshold_tokens: Option<usize>,
) -> PackIrRun {
    PackIrRun {
        opts: PackIrOptions {
            target_path: repo.to_path_buf(),
            cache_dir: Some(out.with_extension("cache")),
            ..Default::default()
        },
        out,
        layout,
        with_base: None,
        oracle_out: None,
        embed_base,
        embed_oracle,
        shard_threshold_tokens,
        no_llm: true,
        dry_run: false,
        provider: None,
        model_id: "none".into(),
        encoder: EncoderConfig::for_provider(ProviderKind::Custom, 1.0, 2),
        dev: None,
        blu_cache_path: None,
    }
}

#[tokio::test]
async fn container_parity_and_direct_scaffold_compile_from_dir_index_and_zip() {
    let repo = make_rust_fixture();
    let work = tempfile::tempdir().unwrap();

    let single = work.path().join("f.cbir.md");
    let sharded = work.path().join("f.cbir");
    let zipped = work.path().join("f.cbir.zip");

    let r_single = run_pack_ir(make_run(
        repo.path(),
        single.clone(),
        LayoutChoice::Single,
        false,
        false,
        None,
    ))
    .await
    .unwrap();
    let r_sharded = run_pack_ir(make_run(
        repo.path(),
        sharded.clone(),
        LayoutChoice::Sharded,
        true,
        true,
        None,
    ))
    .await
    .unwrap();
    let r_zip = run_pack_ir(make_run(
        repo.path(),
        zipped.clone(),
        LayoutChoice::Zip,
        true,
        true,
        Some(1), // force sharded internal layout inside the zip
    ))
    .await
    .unwrap();

    assert!(!r_single.sharded && !r_single.zip);
    assert!(r_sharded.sharded && !r_sharded.zip);
    assert!(r_zip.sharded && r_zip.zip);

    let p_single = IrPackage::load(&single).unwrap();
    let p_sharded = IrPackage::load(&sharded).unwrap();
    let p_index = IrPackage::load(&sharded.join("index.cbir.toml")).unwrap();
    let p_zip = IrPackage::load(&zipped).unwrap();

    let root = &p_single.bundle.header.bundle_root_blake3;
    assert_eq!(&p_sharded.bundle.header.bundle_root_blake3, root);
    assert_eq!(&p_index.bundle.header.bundle_root_blake3, root);
    assert_eq!(&p_zip.bundle.header.bundle_root_blake3, root);
    assert_eq!(p_zip.layout, IrLayout::Sharded);

    // The oracle files travel once: inline in the single-file IR, in the sidecar when it is embedded.
    assert!(
        std::fs::read_to_string(&single)
            .unwrap()
            .contains("@@end testfile"),
        "the single-file IR carries the oracle inline"
    );
    let mut stack = vec![sharded.clone()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let path = e.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(t) = std::fs::read_to_string(&path) {
                assert!(
                    !t.contains("@@end testfile"),
                    "{} duplicates the sidecar oracle",
                    path.display()
                );
            }
        }
    }

    // Direct compile --scaffold-only + verify --static-only from sharded dir, index.cbir.toml, and .cbir.zip
    let out_dir = work.path().join("out_dir");
    let out_idx = work.path().join("out_idx");
    let out_zip = work.path().join("out_zip");

    for (ir, out) in [
        (&sharded, &out_dir),
        (&sharded.join("index.cbir.toml"), &out_idx),
        (&zipped, &out_zip),
    ] {
        compile(CompileOptions {
            ir: ir.clone(),
            out: out.clone(),
            scaffold_only: true,
            force: true,
            ..Default::default()
        })
        .await
        .unwrap();

        let (cert, rep) = verify(&VerifyOptions {
            ir: ir.clone(),
            target: out.clone(),
            static_only: true,
            ..Default::default()
        })
        .unwrap();
        assert!(rep.gate1.passed(), "gate1 failed for {}", ir.display());
        assert!(rep.gate2.passed(), "gate2 failed for {}", ir.display());
        assert_eq!(cert.input_bundle_root_0c, *root);
    }

    assert_eq!(read_tree(&out_dir), read_tree(&out_idx));
    assert_eq!(read_tree(&out_dir), read_tree(&out_zip));
}

#[tokio::test]
async fn embed_base_with_single_layout_refused_exit_3() {
    let repo = make_rust_fixture();
    let work = tempfile::tempdir().unwrap();
    let err = run_pack_ir(make_run(
        repo.path(),
        work.path().join("bad.cbir.md"),
        LayoutChoice::Single,
        true,
        false,
        None,
    ))
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), EXIT_REFUSAL);
}

#[tokio::test]
async fn tampered_embedded_oracle_refused_exit_3() {
    let repo = make_rust_fixture();
    let work = tempfile::tempdir().unwrap();
    let zipped = work.path().join("orig.cbir.zip");

    run_pack_ir(make_run(
        repo.path(),
        zipped.clone(),
        LayoutChoice::Zip,
        false,
        true,
        Some(1),
    ))
    .await
    .unwrap();

    // Load package, tamper with the embedded oracle content, and re-write zip with tampered oracle bytes
    let pkg = IrPackage::load(&zipped).unwrap();
    let mut sc = OracleSidecar::from_bytes(pkg.embedded_oracle.as_ref().unwrap()).unwrap();
    sc.files[0].content.push_str("\n// tampered\n");
    let bad_oracle = sc.to_bytes().unwrap();

    let bad_zip = work.path().join("bad_oracle.cbir.zip");
    IrPackage::write_zip(&pkg.bundle, &bad_zip, pkg.layout, Some(&bad_oracle), None).unwrap();

    let err = compile(CompileOptions {
        ir: bad_zip,
        out: work.path().join("out"),
        scaffold_only: true,
        force: true,
        ..Default::default()
    })
    .await
    .err()
    .expect("tampered oracle must fail closed");
    assert_eq!(err.exit_code(), EXIT_REFUSAL);
}

#[tokio::test]
async fn pack_unpack_edit_diff_apply_without_manual_base_and_repack() {
    let repo = make_rust_fixture();
    let work = tempfile::tempdir().unwrap();
    let zip_a = work.path().join("a.cbir.zip");

    // 1. pack-ir --out a.cbir.zip --embed-base --embed-oracle (sharded inside zip)
    run_pack_ir(make_run(
        repo.path(),
        zip_a.clone(),
        LayoutChoice::Zip,
        true,
        true,
        Some(1),
    ))
    .await
    .unwrap();

    // 2. unpack a.cbir.zip -> editable directory
    let unpacked = work.path().join("unpacked");
    IrPackage::unpack_zip(&zip_a, &unpacked).unwrap();
    assert!(unpacked.join("index.cbir.toml").exists());
    assert!(unpacked.join("base.cbir-base").exists());
    assert!(unpacked.join("oracle.cbir.oracle").exists());

    // 3. Zero-edit apply directly from zip_a with NO --base flag (auto-discovers embedded base.cbir-base)
    let out_noop = work.path().join("noop_from_zip");
    let res = apply(ApplyOptions {
        ir: zip_a.clone(),
        base: None,
        out: out_noop.clone(),
        sandbox: common::sandbox(),
        allow_host_exec: true,
        force: true,
        skip_gates: vec!["3".into(), "4".into(), "5".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(res.dirty_units, 0);
    assert_eq!(res.untouched_byte_identity, 1.0);

    // 4. Edit one BLU in a layer shard inside unpacked/
    let layers_dir = unpacked.join("layers");
    let mut edited = false;
    for entry in std::fs::read_dir(&layers_dir).unwrap().flatten() {
        let p = entry.path();
        if p.file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("L01_"))
        {
            let text = std::fs::read_to_string(&p).unwrap();
            if text.contains("logic = ") {
                let updated = text.replacen("logic = \"", "logic = \"[edited] ", 1);
                std::fs::write(&p, updated).unwrap();
                edited = true;
                break;
            }
        }
    }
    assert!(edited, "expected to edit a BLU in L01 shard");

    // 5. diff (zip vs edited unpacked dir)
    let diff = diff_report(&zip_a, &unpacked).unwrap();
    assert_eq!(diff.dirty_units.len(), 1);

    // 6. pack unpacked dir back to b.cbir.zip and verify determinism + load
    let zip_b = work.path().join("b.cbir.zip");
    let pkg_edited = IrPackage::load_for_edit(&unpacked).unwrap();
    let ob = std::fs::read(pkg_edited.oracle_path.as_ref().unwrap()).unwrap();
    let bb = std::fs::read(pkg_edited.base_path.as_ref().unwrap()).unwrap();
    IrPackage::write_zip(
        &pkg_edited.bundle,
        &zip_b,
        pkg_edited.layout,
        Some(&ob),
        Some(&bb),
    )
    .unwrap();

    let loaded_b = IrPackage::load(&zip_b).unwrap();
    assert_ne!(
        loaded_b.bundle.header.bundle_root_blake3,
        IrPackage::load(&zip_a)
            .unwrap()
            .bundle
            .header
            .bundle_root_blake3
    );
    assert_eq!(
        bytes_blake3_0x01(loaded_b.embedded_base.as_ref().unwrap()),
        bytes_blake3_0x01(&bb)
    );
}
