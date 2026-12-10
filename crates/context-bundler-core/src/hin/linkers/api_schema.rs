//! Universal API Schema / RPC / SQL DDL Boundary Linker.
//! Links OpenAPI routes, Protobuf services/messages, GraphQL types, and SQL tables/FKs
//! to code symbols and `table::<name>` / `http::...` virtual endpoints.

use std::collections::HashMap;

use crate::hin::linkers::BoundaryLinker;
use crate::hin::resolver::HinBuildContext;
use crate::hin::{HinEdgeKind, HinNodeKind};
use crate::uast::{FileUast, SymbolKind};

pub struct ApiSchemaLinker;

impl BoundaryLinker for ApiSchemaLinker {
    fn name(&self) -> &'static str {
        "api_schema"
    }

    fn link(&self, files: &[FileUast], ctx: &mut HinBuildContext) {
        let mut table_endpoints: HashMap<String, String> = HashMap::new();

        // 1. Register SQL tables / Protobuf messages / GraphQL types as virtual `table::<name>` endpoints
        for f in files {
            for s in &f.symbols {
                if s.kind == SymbolKind::SchemaTable {
                    let norm_name = s.name.to_ascii_lowercase();
                    let ep = format!("table::{norm_name}");
                    ctx.add_node(
                        ep.clone(),
                        HinNodeKind::BoundaryEndpoint,
                        String::new(),
                        format!("schema:{norm_name}"),
                    );
                    ctx.add_edge(
                        s.symbol_id.clone(),
                        ep.clone(),
                        HinEdgeKind::UsesTypeSchema,
                        1.0,
                    );
                    table_endpoints.insert(norm_name, ep);
                }
            }
        }

        if table_endpoints.is_empty() {
            return;
        }

        // 2. Wire SQL REFERENCES foreign keys and ORM/code structs matching schema names
        for f in files {
            for r in &f.references {
                if r.receiver_expr == "sql:fk" {
                    let target = r.literal_arg0.to_ascii_lowercase();
                    if let Some(ep) = table_endpoints.get(&target) {
                        ctx.add_edge(
                            r.from_symbol_id.clone(),
                            ep.clone(),
                            HinEdgeKind::UsesTypeSchema,
                            1.0,
                        );
                    }
                }
            }
            for s in &f.symbols {
                if matches!(
                    s.kind,
                    SymbolKind::Struct | SymbolKind::Class | SymbolKind::TraitInterface
                ) {
                    let low = s.name.to_ascii_lowercase();
                    let plural = format!("{low}s");
                    if let Some(ep) = table_endpoints
                        .get(&low)
                        .or_else(|| table_endpoints.get(&plural))
                    {
                        ctx.add_edge(
                            s.symbol_id.clone(),
                            ep.clone(),
                            HinEdgeKind::UsesTypeSchema,
                            0.85,
                        );
                    }
                }
            }
        }
    }
}
