//! Universal Test-to-Source Coverage Linker & Executable CI/Test Command Extractor.

use crate::hin::linkers::BoundaryLinker;
use crate::hin::resolver::HinBuildContext;
use crate::hin::HinEdgeKind;
use crate::uast::{FileUast, SymbolKind};

pub struct TestsAndCiLinker;

pub fn is_test_file(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.contains("/__tests__/")
        || fname.starts_with("test_")
        || fname.ends_with("_test.py")
        || fname.ends_with("_test.go")
        || fname.ends_with("_test.rs")
        || fname.contains(".test.")
        || fname.contains(".spec.")
}

impl BoundaryLinker for TestsAndCiLinker {
    fn name(&self) -> &'static str {
        "tests_and_ci"
    }

    fn link(&self, files: &[FileUast], ctx: &mut HinBuildContext) {
        // Collect production files for name-convention matching
        let prod_files: Vec<&FileUast> = files
            .iter()
            .filter(|f| !is_test_file(&f.rel_path))
            .collect();

        for f in files {
            // 1. Extract executable CI / build / test commands from manifest symbols
            for s in &f.symbols {
                if s.kind == SymbolKind::CliCommand
                    && s.decorators_or_attrs.iter().any(|d| {
                        d == "ci:run"
                            || d == "npm:script"
                            || d == "make:target"
                            || d == "just:recipe"
                            || d == "pyproject:script"
                    })
                {
                    ctx.ci_commands.push(s.signature.clone());
                }
            }

            // 2. Link test files to production modules via name convention (`test_foo.py` -> `foo.py`)
            if !is_test_file(&f.rel_path) {
                continue;
            }
            let test_node = format!("file::{}", f.rel_path);
            let stem = f
                .rel_path
                .rsplit('/')
                .next()
                .unwrap_or("")
                .split('.')
                .next()
                .unwrap_or("")
                .trim_start_matches("test_")
                .trim_end_matches("_test");
            if stem.len() >= 3 {
                for prod in &prod_files {
                    let prod_stem = prod
                        .rel_path
                        .rsplit('/')
                        .next()
                        .unwrap_or("")
                        .split('.')
                        .next()
                        .unwrap_or("");
                    if prod_stem.eq_ignore_ascii_case(stem) {
                        ctx.add_edge(
                            test_node.clone(),
                            format!("file::{}", prod.rel_path),
                            HinEdgeKind::TestCovers,
                            0.5,
                        );
                    }
                }
            }
        }
    }
}
