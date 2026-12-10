//! Pluggable Cross-Boundary Linkers (Part 2 §4 & Part 1 §B.3).

pub mod api_schema;
pub mod config_cli;
pub mod ffi;
pub mod http_sse;
pub mod tests_linker;

use crate::hin::resolver::HinBuildContext;
use crate::uast::FileUast;

pub trait BoundaryLinker: Send + Sync {
    fn name(&self) -> &'static str;
    fn link(&self, files: &[FileUast], ctx: &mut HinBuildContext);
}

/// Returns all 5 universal cross-boundary linkers in deterministic execution order.
pub fn default_linkers() -> Vec<Box<dyn BoundaryLinker>> {
    vec![
        Box::new(http_sse::HttpSseLinker),
        Box::new(api_schema::ApiSchemaLinker),
        Box::new(ffi::FfiLinker),
        Box::new(config_cli::ConfigCliLinker),
        Box::new(tests_linker::TestsAndCiLinker),
    ]
}
