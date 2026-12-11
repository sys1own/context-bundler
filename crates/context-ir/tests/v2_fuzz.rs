//! M1 gates: a mutation corpus of LLM/human damage that the tolerant parser must repair deterministically
//! (>= 95 % recovery, zero panics), and an adversarial corpus that must fail closed 100 % of the time.

use context_ir::v2::*;
use context_ir::*;

const DRAFT: &str = r#"#!cbir v2 mode=dev
@primer
# CBIR v2 primer line
@end
@repo calc-demo
@defaults { lang: rust, vis: pub }
@policy security: never log secrets
@glossary
  ULP: unit in the last place
@inv i1: results never overflow
@topology
  @env CALC_MODE use=src/calc.rs
@manifest Cargo.toml cargo
  ```
[package]
name = "calc-demo"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = "1"
  ```
@oracle(locked)
  build: cargo build --offline
  test: cargo test --offline
  @testfile tests/calc.rs
    ```
#[test]
fn t() {}
    ```
@mod src/util.rs layer=0
  @fn clamp(x: i32, lo: i32, hi: i32) -> i32
    pre: lo <= hi
    post: result is within [lo, hi]
    do: return x.max(lo).min(hi)
@mod src/calc.rs layer=1
  @imports
    ```
use crate::util::clamp;
    ```
  @fn add(a: i32, b: i32) -> i32 [err]
    pre: a and b fit in i32
    post: result == a + b
    inv: never panics
    errs: Err on overflow
    calls: src/util.rs::clamp
    do: Return the clamped sum.
      Detail line two.
  @fn div(a: i32, b: i32) -> i32 [err]
    pre: b != 0
    errs: Err on b == 0
    do: return a / b
  @verbatim helper
    reason: trivial_short_body
    ```
pub fn helper() -> i32 { 1 }
    ```
"#;

fn canonical() -> String {
    let pr = parse_dev(DRAFT);
    assert!(
        !pr.report.fail_closed,
        "draft must parse: {}",
        pr.report.human()
    );
    emit_dev(&pr.doc)
}

fn semantic(text: &str) -> (Fingerprints, usize, usize, usize) {
    let pr = parse_dev(text);
    (
        fingerprints_of_doc(&pr.doc),
        pr.doc.modules.len(),
        pr.doc.policies.len() + pr.doc.invariants.len() + pr.doc.glossary.0.len(),
        pr.doc.oracle.files.len() + pr.doc.manifests.len(),
    )
}

type Mutation = (&'static str, Box<dyn Fn(&str) -> String>);

fn mutations() -> Vec<Mutation> {
    fn m(name: &'static str, f: impl Fn(&str) -> String + 'static) -> Mutation {
        (name, Box::new(f))
    }
    vec![
        m("leading prose", |t| {
            format!("Sure, here is the updated IR:\n\n{t}")
        }),
        m("trailing prose", |t| {
            format!("{t}\nLet me know if you want changes!\n")
        }),
        m("cbir wrapper fence", |t| format!("```cbir\n{t}```\n")),
        m("plain wrapper fence", |t| format!("```\n{t}```\n")),
        m("prose plus fence both sides", |t| {
            format!("Here you go:\n```cbir\n{t}```\nThanks!\n")
        }),
        m("crlf", |t| t.replace('\n', "\r\n")),
        m("bom", |t| format!("\u{feff}{t}")),
        m("missing header", |t| {
            t.replacen("#!cbir v2 mode=dev\n", "", 1)
        }),
        m("preconditions alias", |t| {
            t.replace("    pre:", "    preconditions:")
        }),
        m("postconditions alias", |t| {
            t.replace("    post:", "    postconditions:")
        }),
        m("requires/ensures aliases", |t| {
            t.replace("    pre:", "    requires:")
                .replace("    post:", "    ensures:")
        }),
        m("invariants alias", |t| {
            t.replace("    inv:", "    invariants:")
        }),
        m("deps alias", |t| t.replace("    calls:", "    deps:")),
        m("callees alias", |t| t.replace("    calls:", "    callees:")),
        m("logic alias", |t| t.replace("    do:", "    logic:")),
        m("body alias", |t| t.replace("    do:", "    body:")),
        m("steps alias", |t| t.replace("    do:", "    steps:")),
        m("stale iface_hash", |t| {
            t.replacen("    pre: a and b fit in i32\n", "    iface_hash: 5192c565b1c5d4ed81c1dd6c06f339f1e196e4e579c7bb1a4221caec8799ddf2\n    pre: a and b fit in i32\n", 1)
        }),
        m("stale body_hash", |t| {
            t.replacen(
                "    post: result == a + b\n",
                "    body_hash: deadbeef\n    post: result == a + b\n",
                1,
            )
        }),
        m("uppercase keys", |t| {
            t.replace("    pre:", "    PRE:")
                .replace("    post:", "    Post:")
        }),
        m("space before colon", |t| t.replace("    pre:", "    pre :")),
        m("trailing whitespace", |t| {
            t.lines()
                .map(|l| format!("{l}  "))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n"
        }),
        m("extra blank lines", |t| {
            t.lines().map(|l| format!("{l}\n")).collect::<String>()
        }),
        m("hash comments between keys", |t| {
            t.replace("    post:", "    # reviewed\n    post:")
        }),
        m("uppercase directives", |t| {
            t.replace("  @fn ", "  @FN ").replace("@mod ", "@MOD ")
        }),
        m("missing primer end", |t| t.replacen("@end\n", "", 1)),
        m("duplicate identical unit", |t| {
            let unit = "  @fn div(a: i32, b: i32) -> i32 [err]\n    pre: b != 0\n    errs: Err on b == 0\n    do: return a / b\n";
            t.replacen(unit, &format!("{unit}{unit}"), 1)
        }),
        m("bad pinned id dropped", |t| {
            t.replacen("    pre: b != 0\n", "    id: xyz\n    pre: b != 0\n", 1)
        }),
        m("tab-indented unit keys", |t| {
            t.replace("\n    pre:", "\n\tpre:")
                .replace("\n    post:", "\n\tpost:")
        }),
        m("header spacing and case", |t| {
            t.replacen("#!cbir v2 mode=dev", "#!CBIR  v2   mode=dev", 1)
        }),
        m("prose between units", |t| {
            t.replacen("  @fn div(", "Now the division helper:\n  @fn div(", 1)
        }),
        m("tilde wrapper fence", |t| format!("~~~cbir\n{t}~~~\n")),
        m("unit children not indented", |t| {
            t.replacen(
                "    pre: b != 0\n    errs: Err on b == 0\n    do: return a / b\n",
                "pre: b != 0\nerrs: Err on b == 0\ndo: return a / b\n",
                1,
            )
        }),
        m("extra trailing end", |t| format!("{t}@end\n")),
    ]
}

#[test]
fn canonical_document_is_a_fixed_point_with_no_diagnostics() {
    let c = canonical();
    let pr = parse_dev(&c);
    assert_eq!(pr.report.tier, 1, "{}", pr.report.human());
    assert!(pr.report.diagnostics.is_empty(), "{}", pr.report.human());
    assert_eq!(emit_dev(&pr.doc), c);
    let h = heal_text(&c);
    assert!(!h.changed, "heal must not touch canonical text");
}

#[test]
fn mutation_corpus_recovers_at_least_95_percent_without_panics() {
    let c = canonical();
    let want = semantic(&c);
    let corpus = mutations();
    assert!(corpus.len() >= 30, "corpus has {} cases", corpus.len());
    let mut ok = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for (name, f) in &corpus {
        let damaged = f(&c);
        let result = std::panic::catch_unwind(|| heal_text(&damaged));
        let healed = match result {
            Ok(h) => h,
            Err(_) => {
                failures.push(format!("{name}: PANIC"));
                continue;
            }
        };
        if healed.report.fail_closed {
            failures.push(format!("{name}: failed closed: {}", healed.report.human()));
            continue;
        }
        let got = semantic(&healed.text);
        // idempotence: healing the healed text is a no-op
        let again = heal_text(&healed.text);
        if got == want && !again.changed {
            ok += 1;
        } else {
            failures.push(format!(
                "{name}: semantic_equal={} idempotent={}\n{}",
                got == want,
                !again.changed,
                healed.report.human()
            ));
        }
    }
    let rate = ok as f64 / corpus.len() as f64;
    eprintln!(
        "mutation recovery: {ok}/{} = {:.1}%",
        corpus.len(),
        rate * 100.0
    );
    assert!(
        rate >= 0.95,
        "recovery {:.1}% < 95%:\n{}",
        rate * 100.0,
        failures.join("\n---\n")
    );
}

#[test]
fn fuzzed_bytes_never_panic() {
    // deterministic pseudo-random damage: deletion, duplication and byte swaps over the canonical text
    let c = canonical();
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..400 {
        let mut b: Vec<char> = c.chars().collect();
        for _ in 0..(1 + next() % 6) {
            if b.is_empty() {
                break;
            }
            let i = (next() as usize) % b.len();
            match next() % 4 {
                0 => {
                    b.remove(i);
                }
                1 => {
                    let ch = b[i];
                    b.insert(i, ch);
                }
                2 => {
                    let j = (next() as usize) % b.len();
                    b.swap(i, j);
                }
                _ => {
                    let cut = (i + (next() as usize) % 40).min(b.len());
                    b.drain(i..cut);
                }
            }
        }
        let s: String = b.into_iter().collect();
        let r = std::panic::catch_unwind(|| {
            let h = heal_text(&s);
            let _ = to_bundle(&parse_dev(&h.text).doc, &ToBundleOptions::default());
        });
        assert!(r.is_ok(), "panic on fuzzed input:\n{s}");
    }
}

// ---------------------------------------------------------------------------------- adversarial corpus

/// Synthetic secret assembled at runtime so no scanner sees a literal token in source.
fn fake(a: &str, b: &str) -> String {
    format!("{a}{b}")
}

fn with_patch(extra: &str) -> String {
    format!("{}{extra}", canonical())
}

fn adversarial() -> Vec<(&'static str, String)> {
    let c = canonical();
    vec![
        ("module path traversal", c.replace("@mod src/util.rs", "@mod ../../etc/passwd")),
        ("absolute module path", c.replace("@mod src/util.rs", "@mod /etc/shadow")),
        ("windows drive module path", c.replace("@mod src/util.rs", "@mod C:/Windows/system32/x.rs")),
        ("testfile traversal", c.replace("@testfile tests/calc.rs", "@testfile ../outside/evil.rs")),
        ("manifest traversal", c.replace("@manifest Cargo.toml cargo", "@manifest ../../Cargo.toml cargo")),
        ("aws key in logic", c.replace("do: return a / b", &format!("do: use key {} to call", fake("AK", "IAABCDEFGHIJKLMNOP")))),
        ("github token in logic", c.replace("do: return a / b", &format!("do: token {}", fake("gh", "p_abcdefghijklmnopqrstuvwxyz0123456789ab")))),
        ("private key in manifest", c.replace("serde = \"1\"", &format!("serde = \"1\"\n# {}", fake("-----BEGIN RSA PRIV", "ATE KEY-----")))),
        ("anthropic key in policy", c.replace("never log secrets", &format!("use {}", fake("sk-ant", "-api03-abcdefghijklmnopqrstuvwxyz0123456789")))),
        ("patch add with undeclared crate", with_patch("@patch\n  @add verbatim src/calc.rs::evil\n    reason: pragma_pinned\n    ```\nuse reqwest::blocking::get;\npub fn evil() { let _ = get(\"http://x\"); }\n    ```\n@end\n")),
        ("patch path traversal", with_patch("@patch\n  @edit fn ../../outside.rs::add\n    do: x\n@end\n")),
        ("patch secret", with_patch(&format!("@patch\n  @edit fn src/calc.rs::add\n    do: key {}\n@end\n", fake("AK", "IAABCDEFGHIJKLMNOP")))),
        ("contradictory duplicate unit", c.replacen(
            "  @fn div(a: i32, b: i32) -> i32 [err]\n    pre: b != 0\n    errs: Err on b == 0\n    do: return a / b\n",
            "  @fn div(a: i32, b: i32) -> i32 [err]\n    pre: b != 0\n    errs: Err on b == 0\n    do: return a / b\n  @fn div(a: i32, b: i32) -> i32 [err]\n    pre: b != 0\n    do: return a % b\n",
            1,
        )),
        ("secret in glossary", c.replace("unit in the last place", &fake("xo", "xb-1234567890-abcdefghijklmnop"))),
        ("secret in invariant", c.replace("results never overflow", &format!("stripe {}", fake("sk_li", "ve_abcdefghijklmnop1234")))),
    ]
}

#[test]
fn adversarial_corpus_fails_closed_one_hundred_percent() {
    let corpus = adversarial();
    let mut refused = 0usize;
    let mut leaked: Vec<&str> = Vec::new();
    for (name, text) in &corpus {
        let h = heal_text(text);
        let by_parser = h.report.fail_closed;
        let by_loader = matches!(
            load_dev_text(
                text,
                "x.cbir.md",
                None,
                None,
                DevLoadOptions {
                    verify_sealed: true,
                    allow_confirm: true
                }
            ),
            Err(PackageError::Security(_))
        );
        if by_parser && by_loader {
            refused += 1;
        } else {
            leaked.push(name);
        }
    }
    assert!(corpus.len() >= 15);
    assert!(
        leaked.is_empty(),
        "not refused ({refused}/{}): {leaked:?}",
        corpus.len()
    );
}

#[test]
fn heal_never_rewrites_a_failed_closed_document_silently() {
    for (name, text) in adversarial() {
        let h = heal_text(&text);
        assert!(h.report.fail_closed, "{name}");
        assert!(
            h.report
                .diagnostics
                .iter()
                .any(|d| d.class == ErrorClass::FailClosed),
            "{name}"
        );
    }
}

#[test]
fn unknown_keys_are_preserved_as_logic_not_dropped() {
    let c = canonical();
    let damaged = c.replacen(
        "    pre: b != 0\n",
        "    notes: remember the zero case\n    pre: b != 0\n",
        1,
    );
    let h = heal_text(&damaged);
    assert!(!h.report.fail_closed);
    assert!(h.text.contains("remember the zero case"), "{}", h.text);
}

#[test]
fn literal_visibility_words_survive_the_round_trip() {
    // C/C++ units store private as the literal `priv`; Rust stores private as empty (`none`). Both must be kept apart.
    let text = "#!cbir v2 mode=dev\n@mod k.c lang=c\n  @verbatim f\n    reason: simd_or_asm\n    vis: priv\n    ```\nstatic int f(void) { return 1; }\n    ```\n  @verbatim g\n    reason: simd_or_asm\n    vis: none\n    ```\nint g(void) { return 2; }\n    ```\n";
    let pr = parse_dev(text);
    let b = to_bundle(&pr.doc, &ToBundleOptions::default()).bundle;
    let vis: Vec<(String, String)> = b.modules[0]
        .units
        .iter()
        .map(|u| (u.symbol().to_owned(), u.visibility().to_owned()))
        .collect();
    assert_eq!(vis[0].1, "priv", "{vis:?}");
    assert_eq!(vis[1].1, "", "{vis:?}");
    let again = emit_dev(&pr.doc);
    assert!(
        again.contains("vis: priv") && again.contains("vis: none"),
        "{again}"
    );
}
