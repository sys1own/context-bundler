//! Portable Structured Output Schemas for Pass-1 `ClusterCard` and Pass-2 `ArchitecturalSpine`.
//!
//! Strictly adheres to Part 1 §D.1 portability rules:
//! - Root `type: "object"`
//! - `#[serde(deny_unknown_fields)]` (`additionalProperties: false`)
//! - Maximum nesting depth <= 3
//! - Zero `$ref`, `anyOf`, or union types

use serde::{Deserialize, Serialize};

pub const CLUSTER_CARD_SCHEMA_VER: &str = "context_bundler.cluster_card.v1";
pub const ARCHITECTURAL_SPINE_SCHEMA_VER: &str = "context_bundler.architectural_spine.v1";
pub const PROMPT_TEMPLATE_VER: &str = "context_bundler.prompt.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractRule {
    pub rule: String,
    pub tier: String, // "HARD_INVARIANT" | "PROCEDURAL_GATE" | "SOFT_CONTRACT"
    pub anchor_symbol: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFlow {
    pub flow_name: String,
    pub entry_symbol: String,
    pub exit_symbol: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModificationTrap {
    pub trap: String,
    pub anchor_file: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolAnnotation {
    pub symbol_id: String,
    pub one_line_role: String,
}

/// Pass-1 Leaf Cluster Card Schema (depth 3, zero unions, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterCard {
    #[serde(default)]
    pub cluster_id: String,
    pub title: String,
    pub purpose: String,
    #[serde(default)]
    pub core_mechanisms: Vec<String>,
    #[serde(default)]
    pub public_contracts_and_invariants: Vec<ContractRule>,
    #[serde(default)]
    pub state_and_side_effects: Vec<String>,
    #[serde(default)]
    pub key_flows: Vec<KeyFlow>,
    #[serde(default)]
    pub modification_risks_and_traps: Vec<ModificationTrap>,
    #[serde(default)]
    pub symbol_annotations: Vec<SymbolAnnotation>,
}

/// Pass-2 Repository Architectural Spine Schema (depth 2, zero unions, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitecturalSpine {
    pub repo_summary: String,
    #[serde(default)]
    pub architectural_layers: Vec<String>,
    #[serde(default)]
    pub critical_data_flows: Vec<String>,
    #[serde(default)]
    pub cross_boundary_contracts: Vec<String>,
    #[serde(default)]
    pub system_wide_invariants: Vec<String>,
    #[serde(default)]
    pub top_modification_traps: Vec<String>,
}

pub fn cluster_card_json_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "cluster_id",
            "title",
            "purpose",
            "core_mechanisms",
            "public_contracts_and_invariants",
            "state_and_side_effects",
            "key_flows",
            "modification_risks_and_traps",
            "symbol_annotations"
        ],
        "properties": {
            "cluster_id": { "type": "string" },
            "title": { "type": "string" },
            "purpose": { "type": "string" },
            "core_mechanisms": { "type": "array", "items": { "type": "string" } },
            "public_contracts_and_invariants": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["rule", "tier", "anchor_symbol"],
                    "properties": {
                        "rule": { "type": "string" },
                        "tier": { "type": "string", "enum": ["HARD_INVARIANT", "PROCEDURAL_GATE", "SOFT_CONTRACT"] },
                        "anchor_symbol": { "type": "string" }
                    }
                }
            },
            "state_and_side_effects": { "type": "array", "items": { "type": "string" } },
            "key_flows": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["flow_name", "entry_symbol", "exit_symbol", "summary"],
                    "properties": {
                        "flow_name": { "type": "string" },
                        "entry_symbol": { "type": "string" },
                        "exit_symbol": { "type": "string" },
                        "summary": { "type": "string" }
                    }
                }
            },
            "modification_risks_and_traps": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["trap", "anchor_file"],
                    "properties": {
                        "trap": { "type": "string" },
                        "anchor_file": { "type": "string" }
                    }
                }
            },
            "symbol_annotations": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["symbol_id", "one_line_role"],
                    "properties": {
                        "symbol_id": { "type": "string" },
                        "one_line_role": { "type": "string" }
                    }
                }
            }
        }
    })
}

pub fn architectural_spine_json_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "repo_summary",
            "architectural_layers",
            "critical_data_flows",
            "cross_boundary_contracts",
            "system_wide_invariants",
            "top_modification_traps"
        ],
        "properties": {
            "repo_summary": { "type": "string" },
            "architectural_layers": { "type": "array", "items": { "type": "string" } },
            "critical_data_flows": { "type": "array", "items": { "type": "string" } },
            "cross_boundary_contracts": { "type": "array", "items": { "type": "string" } },
            "system_wide_invariants": { "type": "array", "items": { "type": "string" } },
            "top_modification_traps": { "type": "array", "items": { "type": "string" } }
        }
    })
}
