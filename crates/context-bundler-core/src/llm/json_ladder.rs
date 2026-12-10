//! 4-Tier JSON Recovery Ladder (Part 2 §3):
//! - Tier A: Native constrained decoding (`json_schema` strict / Gemini `responseSchema`)
//! - Tier B: Function/tool calling (Anthropic mandatory tool call)
//! - Tier C: JSON mode (`response_format: { type: "json_object" }`)
//! - Tier D: Deterministic pure-Rust JSON repair (DeepSeek `U+0020` empty-whitespace detection,
//!   markdown fence stripping, trailing comma removal, raw newline/backslash escape repair,
//!   truncated array/object bracket closing, strict `serde` deserialization with `deny_unknown_fields`).

use std::sync::LazyLock;

use regex::Regex;
use serde::de::DeserializeOwned;

use crate::error::{ContextBundlerError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodingTier {
    TierAStrictSchema,
    TierBToolCall,
    TierCJsonMode,
    TierDDeterministicRepair,
}

#[derive(Debug, Clone)]
pub struct RecoveryOutcome<T> {
    pub value: T,
    pub tier_used: DecodingTier,
    pub repair_steps: Vec<String>,
}

static FENCE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)```(?:json|JSON)?\s*(.*?)\s*```").unwrap());
static TRAILING_COMMA_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r",\s*([}\]])").unwrap());

/// Detect DeepSeek blank `U+0020` / whitespace-only keepalive stalls.
pub fn is_whitespace_only(raw: &str) -> bool {
    raw.trim().is_empty()
}

/// Attempt direct parse (Tier A/B/C), falling back to Tier-D deterministic Rust JSON repair.
pub fn decode_with_ladder<T: DeserializeOwned>(
    raw: &str,
    initial_tier: DecodingTier,
) -> Result<RecoveryOutcome<T>> {
    if is_whitespace_only(raw) {
        return Err(ContextBundlerError::Llm(
            "LLM returned empty or U+0020 whitespace-only response".into(),
        ));
    }

    let trimmed = raw.trim();
    if let Ok(val) = serde_json::from_str::<T>(trimmed) {
        return Ok(RecoveryOutcome {
            value: val,
            tier_used: initial_tier,
            repair_steps: vec![],
        });
    }

    // Tier D: Deterministic Rust JSON repair
    let (repaired, steps) = repair_json_deterministic(trimmed)?;
    let val = serde_json::from_str::<T>(&repaired).map_err(|e| {
        ContextBundlerError::Llm(format!(
            "Tier-D JSON schema validation failed after steps {:?}: {e}",
            steps
        ))
    })?;

    Ok(RecoveryOutcome {
        value: val,
        tier_used: DecodingTier::TierDDeterministicRepair,
        repair_steps: steps,
    })
}

/// Deterministic structural repair of LLM JSON output without inventing semantic content.
pub fn repair_json_deterministic(raw: &str) -> Result<(String, Vec<String>)> {
    if is_whitespace_only(raw) {
        return Err(ContextBundlerError::Llm(
            "empty or whitespace-only JSON payload".into(),
        ));
    }

    let mut steps = Vec::new();
    let mut candidate = raw.trim().to_owned();

    // 1. Strip markdown fences ```json ... ```
    if let Some(caps) = FENCE_RE.captures(&candidate) {
        if let Some(inner) = caps.get(1) {
            candidate = inner.as_str().trim().to_owned();
            steps.push("strip_markdown_fence".to_owned());
        }
    }

    // 2. Isolate from first '{' onwards (drops leading conversational prose)
    if let Some(start) = candidate.find('{') {
        if start > 0 {
            candidate = candidate[start..].to_owned();
            steps.push("trim_leading_prose".to_owned());
        }
    } else {
        return Err(ContextBundlerError::Llm(
            "no JSON object start '{' found in LLM response".into(),
        ));
    }

    // 3. Escape raw newlines & invalid backslashes inside string literals
    let (escaped, fixed_nl, fixed_bs) = escape_raw_string_issues(&candidate);
    if fixed_nl {
        steps.push("escape_raw_newlines".to_owned());
    }
    if fixed_bs {
        steps.push("escape_invalid_backslashes".to_owned());
    }
    candidate = escaped;

    // 4. Close truncated strings/arrays/objects or slice at balanced root object end
    let (balanced, did_extract, did_close) = balance_and_close_json(&candidate);
    if did_extract {
        steps.push("extract_balanced_object".to_owned());
    }
    if did_close {
        steps.push("close_truncated_delimiters".to_owned());
    }
    candidate = balanced;

    // 5. Strip trailing commas before '}' or ']'
    let cleaned = TRAILING_COMMA_RE.replace_all(&candidate, "$1").into_owned();
    if cleaned != candidate {
        steps.push("strip_trailing_commas".to_owned());
        candidate = cleaned;
    }

    Ok((candidate, steps))
}

fn escape_raw_string_issues(text: &str) -> (String, bool, bool) {
    let mut out = String::with_capacity(text.len() + 16);
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut in_str = false;
    let mut fixed_nl = false;
    let mut fixed_bs = false;

    while i < n {
        let ch = chars[i];
        if !in_str {
            out.push(ch);
            if ch == '"' {
                in_str = true;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            out.push(ch);
            in_str = false;
            i += 1;
            continue;
        }
        if ch == '\n' {
            out.push_str("\\n");
            fixed_nl = true;
            i += 1;
            continue;
        }
        if ch == '\r' {
            out.push_str("\\r");
            fixed_nl = true;
            i += 1;
            continue;
        }
        if ch == '\\' {
            if i + 1 < n
                && matches!(
                    chars[i + 1],
                    '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' | 'u'
                )
            {
                out.push(ch);
                out.push(chars[i + 1]);
                i += 2;
            } else {
                out.push_str("\\\\");
                fixed_bs = true;
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }

    (out, fixed_nl, fixed_bs)
}

fn balance_and_close_json(text: &str) -> (String, bool, bool) {
    let mut stack: Vec<char> = Vec::new();
    let mut in_str = false;
    let mut escape = false;

    for (idx, ch) in text.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => stack.push('}'),
            '[' => stack.push(']'),
            '}' | ']' if stack.last() == Some(&ch) => {
                stack.pop();
                if stack.is_empty() {
                    let end = idx + ch.len_utf8();
                    let did_extract = end < text.len();
                    return (text[..end].to_owned(), did_extract, false);
                }
            }
            _ => {}
        }
    }

    // Truncated payload: close open string and all open brackets/braces in reverse order
    let mut repaired = text.trim_end().to_owned();
    let mut did_close = false;
    if in_str {
        repaired.push('"');
        did_close = true;
    }
    // Strip dangling comma before closing
    while repaired.ends_with(',') {
        repaired.pop();
        repaired = repaired.trim_end().to_owned();
    }
    while let Some(closer) = stack.pop() {
        repaired.push(closer);
        did_close = true;
    }
    (repaired, false, did_close)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::schemas::ArchitecturalSpine;

    #[test]
    fn tier_d_repairs_fenced_trailing_comma_and_truncated_json() {
        let corrupted = r#"Here is the JSON:
```json
{
  "repo_summary": "Pure-Rust context compaction CLI.",
  "architectural_layers": ["Layer 0: crypto", "Layer 1: hin",],
  "critical_data_flows": ["scan -> parse -> hin -> pack"],
  "cross_boundary_contracts": ["HTTP /api/v1/items"],
  "system_wide_invariants": ["output_tokens <= budget_tokens"],
  "top_modification_traps": ["Do not bypass secret firewall"
```"#;
        let out: RecoveryOutcome<ArchitecturalSpine> =
            decode_with_ladder(corrupted, DecodingTier::TierCJsonMode).unwrap();
        assert_eq!(out.tier_used, DecodingTier::TierDDeterministicRepair);
        assert_eq!(out.value.repo_summary, "Pure-Rust context compaction CLI.");
        assert_eq!(out.value.top_modification_traps.len(), 1);
    }

    #[test]
    fn rejects_deepseek_u0020_whitespace_only_and_unknown_fields() {
        assert!(decode_with_ladder::<ArchitecturalSpine>(
            "     \n\t  ",
            DecodingTier::TierCJsonMode
        )
        .is_err());

        let unknown_field = r#"{
            "repo_summary": "ok",
            "architectural_layers": [],
            "critical_data_flows": [],
            "cross_boundary_contracts": [],
            "system_wide_invariants": [],
            "top_modification_traps": [],
            "hallucinated_extra_key": true
        }"#;
        assert!(decode_with_ladder::<ArchitecturalSpine>(
            unknown_field,
            DecodingTier::TierCJsonMode
        )
        .is_err());

        // DeepSeek Tier-C omitted empty arrays should deserialize cleanly via #[serde(default)]
        let sparse_deepseek = r#"{"repo_summary": "Minimal valid spine."}"#;
        let ok =
            decode_with_ladder::<ArchitecturalSpine>(sparse_deepseek, DecodingTier::TierCJsonMode)
                .unwrap();
        assert_eq!(ok.value.repo_summary, "Minimal valid spine.");
        assert!(ok.value.architectural_layers.is_empty());
    }
}
