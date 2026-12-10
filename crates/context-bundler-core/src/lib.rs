//! `context-bundler-core` — Pure-Rust polyglot repository context compaction engine.

pub mod cache;
pub mod crypto;
pub mod error;
pub mod firewall;
pub mod git;
pub mod hin;
pub mod llm;
pub mod pack_ir;
pub mod packer;
pub mod pipeline;
pub mod uast;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_non_empty() {
        assert!(!version().is_empty());
    }
}
