//! Universal FFI / Native Bindings Boundary Linker.
//! Connects Rust PyO3 (`#[pyfunction]`, `#[pyclass]`, `#[pymodule]`), NAPI-RS (`#[napi]`),
//! WebAssembly (`#[wasm_bindgen]`), and C/C++ `extern "C"` exports to dynamic-language callers.

use std::collections::HashMap;

use crate::hin::linkers::BoundaryLinker;
use crate::hin::resolver::HinBuildContext;
use crate::hin::{HinEdgeKind, HinNodeKind};
use crate::uast::{FileUast, LanguageId};

pub struct FfiLinker;

impl BoundaryLinker for FfiLinker {
    fn name(&self) -> &'static str {
        "ffi"
    }

    fn link(&self, files: &[FileUast], ctx: &mut HinBuildContext) {
        // Discover native module names from pyproject.toml [tool.maturin] or Cargo.toml [lib]
        let mut native_mod_name = String::from("_native");
        for f in files {
            for s in &f.symbols {
                if s.decorators_or_attrs.iter().any(|d| d == "maturin:module") {
                    if let Some(m) = s.name.strip_prefix("maturin:") {
                        native_mod_name = m.to_owned();
                    }
                }
            }
        }

        // 1. Collect exported FFI symbols -> virtual `ffi::<mod>::<sym>` endpoints.
        // Deduplicate by symbol name, preferring the defining submodule over `lib.rs` re-exports (Fix 5a).
        let mut ffi_exports: HashMap<String, (String, String, bool)> = HashMap::new();
        for f in files {
            let is_lib_rs = f.rel_path.ends_with("/lib.rs") || f.rel_path == "lib.rs";
            for s in &f.symbols {
                let is_ffi = s.decorators_or_attrs.iter().any(|d| {
                    d.contains("pyfunction")
                        || d.contains("pyclass")
                        || d.contains("pymodule")
                        || d.contains("napi")
                        || d.contains("wasm_bindgen")
                        || d.contains("no_mangle")
                        || d.contains("extern \"C\"")
                });
                if is_ffi {
                    let ep = format!("ffi::{native_mod_name}::{}", s.name);
                    let should_replace = match ffi_exports.get(&s.name) {
                        None => true,
                        Some((_, _, prev_is_lib)) => *prev_is_lib && !is_lib_rs,
                    };
                    if should_replace {
                        ffi_exports.insert(s.name.clone(), (ep, s.symbol_id.clone(), is_lib_rs));
                    }
                }
            }
        }

        for (ep, sym_id, _) in ffi_exports.values() {
            ctx.add_node(
                ep.clone(),
                HinNodeKind::BoundaryEndpoint,
                String::new(),
                ep.clone(),
            );
            ctx.add_edge(ep.clone(), sym_id.clone(), HinEdgeKind::FfiBridge, 1.0);
        }

        if ffi_exports.is_empty() {
            return;
        }

        // 2. Match Python / JS / TS callers invoking FFI symbols (strictly directed caller -> ffi -> native)
        for f in files {
            if !matches!(
                f.language,
                LanguageId::Python
                    | LanguageId::TypeScript
                    | LanguageId::Tsx
                    | LanguageId::JavaScript
            ) {
                continue;
            }
            for r in &f.references {
                let leaf = r.target_expr.rsplit('.').next().unwrap_or(&r.target_expr);
                if let Some((ep, rust_sym, _)) = ffi_exports.get(leaf) {
                    let caller = if r.from_symbol_id.ends_with("::<module>") {
                        format!("file::{}", f.rel_path)
                    } else {
                        r.from_symbol_id.clone()
                    };
                    ctx.add_edge(caller.clone(), ep.clone(), HinEdgeKind::FfiBridge, 1.0);
                    ctx.add_edge(caller, rust_sym.clone(), HinEdgeKind::FfiBridge, 0.9);
                }
            }
        }
    }
}
