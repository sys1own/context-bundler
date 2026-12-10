//! Universal Config, Environment Variable, Docker/Compose, and CLI Entrypoint Linker.

use std::collections::HashMap;

use crate::hin::linkers::BoundaryLinker;
use crate::hin::resolver::HinBuildContext;
use crate::hin::{HinEdgeKind, HinNodeKind};
use crate::uast::{FileUast, RefKind, SymbolKind};

pub struct ConfigCliLinker;

impl BoundaryLinker for ConfigCliLinker {
    fn name(&self) -> &'static str {
        "config_cli"
    }

    fn link(&self, files: &[FileUast], ctx: &mut HinBuildContext) {
        let mut sym_by_name: HashMap<String, String> = HashMap::new();
        for f in files {
            for s in &f.symbols {
                sym_by_name
                    .entry(s.name.clone())
                    .or_insert_with(|| s.symbol_id.clone());
            }
        }

        for f in files {
            // 1. Environment variable couplings -> `env::<VAR>`
            for r in &f.references {
                if r.kind == RefKind::EnvVarRead && !r.literal_arg0.is_empty() {
                    let var = r.literal_arg0.trim();
                    if var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        let ep = format!("env::{var}");
                        let src = if r.from_symbol_id.ends_with("::<module>") {
                            format!("file::{}", f.rel_path)
                        } else {
                            r.from_symbol_id.clone()
                        };
                        ctx.add_node(
                            ep.clone(),
                            HinNodeKind::BoundaryEndpoint,
                            String::new(),
                            ep.clone(),
                        );
                        ctx.add_edge(src, ep, HinEdgeKind::ReadsWritesState, 1.0);
                    }
                }
            }

            // 2. CLI entrypoints & subcommands -> `cli::<cmd>`
            for s in &f.symbols {
                if s.kind == SymbolKind::CliCommand {
                    let cmd_name = s
                        .name
                        .split_once(':')
                        .map_or(s.name.as_str(), |(_, rest)| rest);
                    let ep = format!("cli::{cmd_name}");
                    ctx.add_node(
                        ep.clone(),
                        HinNodeKind::BoundaryEndpoint,
                        String::new(),
                        ep.clone(),
                    );
                    ctx.add_edge(
                        ep.clone(),
                        s.symbol_id.clone(),
                        HinEdgeKind::CliDispatch,
                        1.0,
                    );
                } else if s.decorators_or_attrs.iter().any(|d| {
                    d.contains("Subcommand")
                        || d.contains("Parser")
                        || d.contains(".command(")
                        || d.contains("click.command")
                }) {
                    let ep = format!("cli::{}", s.name);
                    ctx.add_node(
                        ep.clone(),
                        HinNodeKind::BoundaryEndpoint,
                        String::new(),
                        ep.clone(),
                    );
                    ctx.add_edge(ep, s.symbol_id.clone(), HinEdgeKind::CliDispatch, 1.0);
                }
            }
        }
    }
}
