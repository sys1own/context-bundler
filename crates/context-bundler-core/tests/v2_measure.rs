//! Manual measurement harness (ignored): `CBIR_MEASURE_V1=<v1 bundle> CBIR_MEASURE_V2=<v2 doc> cargo test -p context-bundler-core --test v2_measure -- --ignored --nocapture`.

use context_bundler_core::packer::count_tokens;

fn v1_units(text: &str) -> String {
    let mut out = String::new();
    let mut on = false;
    for l in text.lines() {
        if l.starts_with("@@unit ") {
            on = true;
        }
        if on {
            out.push_str(l);
            out.push('\n');
        }
        if l.starts_with("@@end unit") {
            on = false;
        }
    }
    out
}

fn v2_units(text: &str) -> String {
    let mut out = String::new();
    let mut on = false;
    for l in text.lines() {
        let indent = l.len() - l.trim_start().len();
        if l.trim_start().starts_with("@fn ") {
            on = true;
        } else if indent <= 2 && !l.trim().is_empty() {
            on = false;
        }
        if on {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

#[test]
#[ignore]
fn measure() {
    let (Ok(p1), Ok(p2)) = (
        std::env::var("CBIR_MEASURE_V1"),
        std::env::var("CBIR_MEASURE_V2"),
    ) else {
        return;
    };
    let v1 = std::fs::read_to_string(p1).unwrap();
    let v2 = std::fs::read_to_string(p2).unwrap();
    let (u1, u2) = (v1_units(&v1), v2_units(&v2));
    let row = |name: &str, a: &str, b: &str| {
        let (ta, tb) = (count_tokens(a), count_tokens(b));
        println!(
            "{name:<16} v1 {:>8} B {:>7} tok | v2 {:>8} B {:>7} tok | bytes {:.2}x tokens {:.2}x",
            a.len(),
            ta,
            b.len(),
            tb,
            a.len() as f64 / b.len().max(1) as f64,
            ta as f64 / tb.max(1) as f64
        );
    };
    row("whole document", &v1, &v2);
    row("semantic units", &u1, &u2);
}
