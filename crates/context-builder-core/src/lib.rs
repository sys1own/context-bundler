//! `context-builder-core`: the Mode 1/2/3 compiler from `cbir.v1` back to a native repository.
//!
//! Stage 1 validates the IR and schedules Kahn waves; Stage 2 deterministically assembles skeletons, verbatim
//! units, manifests and the locked oracle; Stage 3 (optional) synthesizes function bodies with an LLM; gates 1-5
//! plus a bounded repair loop prove the result; the output tree is swapped in atomically.

pub mod apply;
pub mod assemble;
pub mod compile;
pub mod devmode;
pub mod diff;
pub mod error;
pub mod failure;
pub mod gates;
pub mod mcp;
pub mod mcp_dev;
pub mod repair;
pub mod sandbox;
pub mod splice;
pub mod stage1;
pub mod synth;
pub mod toolchain;
pub mod verify;
pub mod workspace;

pub use error::{BuilderError, Result};
