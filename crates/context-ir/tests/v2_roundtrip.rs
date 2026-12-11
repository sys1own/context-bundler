mod common;

use context_ir::v2::*;
use context_ir::*;

fn doc_text(b: &CbirBundle) -> (DevIrDocument, String) {
    let doc = v1_to_v2(b);
    let text = emit_dev(&doc);
    (doc, text)
}

/// Signatures compare modulo whitespace (multiline native signatures are compacted on purpose).
fn canon_ws(u: &CbirUnitItem) -> CbirUnitItem {
    let mut u = u.clone();
    match &mut u {
        CbirUnitItem::Blu(x) => x.signature = normalize_signature(&x.signature),
        CbirUnitItem::Verbatim(x) => x.signature = normalize_signature(&x.signature),
    }
    u
}

/// Compare two bundles on everything the compiler consumes, ignoring recomputed hashes.
fn assert_same_semantics(a: &CbirBundle, b: &CbirBundle) {
    let mut a = a.clone();
    let mut b = b.clone();
    seal_bundle(&mut a);
    seal_bundle(&mut b);
    assert_eq!(a.header.repo_name, b.header.repo_name);
    assert_eq!(a.modules.len(), b.modules.len());
    for (ma, mb) in a.modules.iter().zip(&b.modules) {
        assert_eq!(ma.rel_path, mb.rel_path);
        assert_eq!(ma.language, mb.language, "{}", ma.rel_path);
        assert_eq!(ma.imports, mb.imports, "{}", ma.rel_path);
        assert_eq!(ma.types_verbatim, mb.types_verbatim, "{}", ma.rel_path);
        assert_eq!(ma.containers, mb.containers, "{}", ma.rel_path);
        assert_eq!(ma.units.len(), mb.units.len(), "{}", ma.rel_path);
        for (ua, ub) in ma.units.iter().zip(&mb.units) {
            assert_eq!(
                canon_ws(ua),
                canon_ws(ub),
                "unit mismatch in {}",
                ma.rel_path
            );
        }
    }
    assert_eq!(a.oracle, b.oracle);
    assert_eq!(a.manifests, b.manifests);
    assert_eq!(a.contracts, b.contracts);
}

#[test]
fn v2_text_round_trips_to_identical_bundle() {
    let b = common::sample_bundle();
    let (_doc, text) = doc_text(&b);
    assert!(text.starts_with("#!cbir v2 mode=dev"), "{text}");
    let parsed = parse_dev(&text);
    assert!(!parsed.report.fail_closed, "{:#?}", parsed.report);
    assert_eq!(
        parsed.report.healed_nodes, 0,
        "strict emitter output needs no healing: {:#?}",
        parsed.report
    );
    let out = to_bundle(&parsed.doc, &ToBundleOptions::default());
    assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
    assert_same_semantics(&b, &out.bundle);
    // fixed point
    assert_eq!(emit_dev(&parsed.doc), text);
}

#[test]
fn v2_is_much_smaller_than_v1() {
    let b = common::sample_bundle();
    let v1 = emit_single(&b);
    let (_d, v2) = doc_text(&b);
    assert!(v2.len() < v1.len(), "v2 {} v1 {}", v2.len(), v1.len());
}

#[test]
#[ignore = "needs CBIR_SELF_V1 pointing at a v1 self-host bundle"]
fn self_host_round_trip_and_compression() {
    let path = std::env::var("CBIR_SELF_V1").expect("CBIR_SELF_V1");
    let text = std::fs::read_to_string(path).unwrap();
    let b = parse_bundle(&text, "self.cbir.md").unwrap_or_else(|d| panic!("{d:#?}"));
    let (doc, v2) = doc_text(&b);
    if let Ok(p) = std::env::var("CBIR_V2_OUT") {
        let lean = from_bundle(
            &b,
            &FromBundleOptions {
                inline_oracle: false,
                ..Default::default()
            },
        );
        std::fs::write(p, emit_dev(&lean)).unwrap();
    }
    let parsed = parse_dev(&v2);
    assert!(!parsed.report.fail_closed, "{:#?}", parsed.report);
    let out = to_bundle(&parsed.doc, &ToBundleOptions::default());
    assert!(
        out.diagnostics
            .iter()
            .all(|d| d.class != ErrorClass::FailClosed),
        "{:#?}",
        out.diagnostics
    );
    assert_same_semantics(&b, &out.bundle);
    assert_eq!(doc.modules.len(), parsed.doc.modules.len());
    eprintln!(
        "v1 bytes={} v2 bytes={} ratio={:.2}x",
        text.len(),
        v2.len(),
        text.len() as f64 / v2.len() as f64
    );
}
