//! Multi-Provider Async Rust LLM Engine (Part 2 §3).
//!
//! Supports 7 providers over `reqwest` (`rustls-tls`, zero OpenSSL):
//! `gemini`, `openai`, `anthropic`, `deepseek`, `openrouter`, `groq`, `custom` (`--base-url`
//! with localhost keyless bypass for Ollama / vLLM / LM Studio).

use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::{ContextBundlerError, Result};
use crate::llm::json_ladder::{DecodingTier, is_whitespace_only};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Gemini,
    OpenAi,
    Anthropic,
    DeepSeek,
    OpenRouter,
    Groq,
    Custom,
}

impl ProviderKind {
    pub fn from_str_name(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "gemini" | "google" => Ok(Self::Gemini),
            "openai" => Ok(Self::OpenAi),
            "anthropic" | "claude" => Ok(Self::Anthropic),
            "deepseek" => Ok(Self::DeepSeek),
            "openrouter" => Ok(Self::OpenRouter),
            "groq" => Ok(Self::Groq),
            "custom" | "ollama" | "vllm" | "local" => Ok(Self::Custom),
            other => Err(ContextBundlerError::InvalidConfig(format!(
                "unsupported LLM provider '{other}'; expected one of: gemini, openai, anthropic, deepseek, openrouter, groq, custom"
            ))),
        }
    }

    pub fn default_model(self) -> &'static str {
        match self {
            Self::Gemini => "gemini-2.5-flash",
            Self::OpenAi => "gpt-4.1-mini",
            Self::Anthropic => "claude-3-5-haiku-latest",
            Self::DeepSeek => "deepseek-flash",
            Self::OpenRouter => "google/gemini-2.5-flash",
            Self::Groq => "llama-3.3-70b-versatile",
            Self::Custom => "qwen2.5-coder:7b",
        }
    }

    pub fn default_base_url(self) -> &'static str {
        match self {
            Self::Gemini => "https://generativelanguage.googleapis.com",
            Self::OpenAi => "https://api.openai.com/v1",
            Self::Anthropic => "https://api.anthropic.com/v1",
            Self::DeepSeek => "https://api.deepseek.com/v1",
            Self::OpenRouter => "https://openrouter.ai/api/v1",
            Self::Groq => "https://api.groq.com/openai/v1",
            Self::Custom => "http://127.0.0.1:11434/v1",
        }
    }

    pub fn env_var_name(self) -> &'static str {
        match self {
            Self::Gemini => "GEMINI_API_KEY",
            Self::OpenAi => "OPENAI_API_KEY",
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::DeepSeek => "DEEPSEEK_API_KEY",
            Self::OpenRouter => "OPENROUTER_API_KEY",
            Self::Groq => "GROQ_API_KEY",
            Self::Custom => "CONTEXT_BUNDLER_API_KEY",
        }
    }

    /// Estimated `(input_usd_per_1m, output_usd_per_1m)` for `--dry-run` cost projections.
    pub fn pricing_per_1m_tokens(self) -> (f64, f64) {
        match self {
            Self::Gemini => (0.15, 0.60),
            Self::OpenAi => (0.40, 1.60),
            Self::Anthropic => (0.80, 4.00),
            Self::DeepSeek => (0.27, 1.10),
            Self::OpenRouter => (0.20, 0.80),
            Self::Groq => (0.10, 0.30),
            Self::Custom => (0.0, 0.0),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LlmRequest {
    pub system_prompt: String,
    pub user_prompt: String,
    pub schema_name: String,
    pub json_schema: serde_json::Value,
    pub max_tokens: u32,
}

#[derive(Debug, Clone)]
pub struct LlmRawResponse {
    pub content: String,
    pub tier: DecodingTier,
    pub prompt_tokens: u32,
    pub cached_tokens: u32,
    pub completion_tokens: u32,
}

#[derive(Debug, Clone)]
pub enum ProviderCallError {
    RateLimited {
        retry_after_ms: Option<u64>,
        message: String,
    },
    ServerError {
        status: u16,
        message: String,
    },
    EmptyWhitespace,
    Fatal(String),
}

#[async_trait]
pub trait LlmProvider: Send + Sync {
    fn provider_kind(&self) -> ProviderKind;
    fn model_id(&self) -> &str;
    async fn complete_structured(
        &self,
        req: &LlmRequest,
    ) -> std::result::Result<LlmRawResponse, ProviderCallError>;
}

/// Check if a `--base-url` targets a loopback address (`localhost`, `127.0.0.1`, `::1`).
pub fn is_localhost_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("://localhost") || lower.contains("://127.0.0.1") || lower.contains("://[::1]")
}

/// Resolve API key using the strict credential hierarchy:
/// 1. Explicit CLI `--api-key` (caller emits deprecation warning)
/// 2. `CONTEXT_BUNDLER_API_KEY` or provider-specific env var
/// 3. XDG `config.toml` fallback
/// 4. Localhost keyless bypass for `--base-url http://127.0.0.1:...` / `localhost`
pub fn resolve_api_key(
    kind: ProviderKind,
    cli_api_key: Option<&str>,
    config_api_key: Option<&str>,
    base_url: &str,
) -> Result<String> {
    if let Some(k) = cli_api_key.filter(|s| !s.trim().is_empty()) {
        return Ok(k.trim().to_owned());
    }
    if let Ok(k) = std::env::var("CONTEXT_BUNDLER_API_KEY") {
        if !k.trim().is_empty() {
            return Ok(k.trim().to_owned());
        }
    }
    if let Ok(k) = std::env::var(kind.env_var_name()) {
        if !k.trim().is_empty() {
            return Ok(k.trim().to_owned());
        }
    }
    if let Some(k) = config_api_key.filter(|s| !s.trim().is_empty()) {
        return Ok(k.trim().to_owned());
    }
    if is_localhost_url(base_url) {
        return Ok(String::new());
    }
    Err(ContextBundlerError::InvalidConfig(format!(
        "missing API key for provider {:?}; set {} or CONTEXT_BUNDLER_API_KEY",
        kind,
        kind.env_var_name()
    )))
}

pub struct HttpLlmProvider {
    kind: ProviderKind,
    model: String,
    base_url: String,
    api_key: String,
    client: reqwest::Client,
}

impl HttpLlmProvider {
    pub fn new(
        kind: ProviderKind,
        model: Option<String>,
        base_url: Option<String>,
        api_key: String,
        timeout_secs: u64,
    ) -> Result<Self> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(timeout_secs.max(15)))
            .build()
            .map_err(|e| {
                ContextBundlerError::Llm(format!("failed to build reqwest client: {e}"))
            })?;

        let resolved_base = base_url
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| kind.default_base_url().to_owned())
            .trim_end_matches('/')
            .to_owned();
        let resolved_model = model
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| kind.default_model().to_owned());

        Ok(Self {
            kind,
            model: resolved_model,
            base_url: resolved_base,
            api_key,
            client,
        })
    }

    async fn call_openai_compatible(
        &self,
        req: &LlmRequest,
    ) -> std::result::Result<LlmRawResponse, ProviderCallError> {
        let url = format!("{}/chat/completions", self.base_url);

        let mut body = serde_json::json!({
            "model": self.model,
            "messages": [
                { "role": "system", "content": req.system_prompt },
                { "role": "user", "content": req.user_prompt }
            ],
            "max_tokens": req.max_tokens,
        });

        let tier = match self.kind {
            ProviderKind::OpenAi => {
                body["response_format"] = serde_json::json!({
                    "type": "json_schema",
                    "json_schema": {
                        "name": req.schema_name,
                        "strict": true,
                        "schema": req.json_schema,
                    }
                });
                DecodingTier::TierAStrictSchema
            }
            ProviderKind::DeepSeek => {
                // DeepSeek: JSON mode, never send temperature (thinking-mode safe), disable thinking
                body["response_format"] = serde_json::json!({ "type": "json_object" });
                body["thinking"] = serde_json::json!({ "type": "disabled" });
                DecodingTier::TierCJsonMode
            }
            _ => {
                body["response_format"] = serde_json::json!({ "type": "json_object" });
                DecodingTier::TierCJsonMode
            }
        };

        let mut builder = self.client.post(&url).json(&body);
        if !self.api_key.is_empty() {
            builder = builder.bearer_auth(&self.api_key);
        }
        if self.kind == ProviderKind::OpenRouter {
            builder = builder
                .header("HTTP-Referer", "https://github.com/sys1own/context-bundler")
                .header("X-Title", "context-bundler");
        }

        let resp = builder
            .send()
            .await
            .map_err(|e| ProviderCallError::ServerError {
                status: 0,
                message: format!("transport error: {e}"),
            })?;

        let status = resp.status().as_u16();
        let retry_after_ms = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .map(|secs| secs * 1000);
        let text = resp.text().await.unwrap_or_default();

        if status == 429 {
            return Err(ProviderCallError::RateLimited {
                retry_after_ms,
                message: text.chars().take(240).collect(),
            });
        }
        if status >= 500 {
            return Err(ProviderCallError::ServerError {
                status,
                message: text.chars().take(240).collect(),
            });
        }
        if status >= 400 {
            return Err(ProviderCallError::Fatal(format!(
                "HTTP {status}: {}",
                text.chars().take(300).collect::<String>()
            )));
        }

        let val: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| ProviderCallError::Fatal(format!("invalid provider JSON: {e}")))?;
        let content = val
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_owned();

        if is_whitespace_only(&content) {
            return Err(ProviderCallError::EmptyWhitespace);
        }

        let usage = val.get("usage");
        let prompt_tokens = usage
            .and_then(|u| u.get("prompt_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let completion_tokens = usage
            .and_then(|u| u.get("completion_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let cached_tokens = usage
            .and_then(|u| {
                u.get("prompt_cache_hit_tokens").or_else(|| {
                    u.get("prompt_tokens_details")
                        .and_then(|d| d.get("cached_tokens"))
                })
            })
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;

        Ok(LlmRawResponse {
            content,
            tier,
            prompt_tokens,
            cached_tokens,
            completion_tokens,
        })
    }

    async fn call_anthropic(
        &self,
        req: &LlmRequest,
    ) -> std::result::Result<LlmRawResponse, ProviderCallError> {
        let url = format!("{}/messages", self.base_url);
        let body = serde_json::json!({
            "model": self.model,
            "max_tokens": req.max_tokens,
            "system": [{
                "type": "text",
                "text": req.system_prompt,
                "cache_control": { "type": "ephemeral" }
            }],
            "tools": [{
                "name": req.schema_name,
                "description": "Emit structured JSON matching schema",
                "input_schema": req.json_schema
            }],
            "tool_choice": { "type": "tool", "name": req.schema_name },
            "messages": [{ "role": "user", "content": req.user_prompt }]
        });

        let resp = self
            .client
            .post(&url)
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .json(&body)
            .send()
            .await
            .map_err(|e| ProviderCallError::ServerError {
                status: 0,
                message: e.to_string(),
            })?;

        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if status == 429 {
            return Err(ProviderCallError::RateLimited {
                retry_after_ms: None,
                message: text.chars().take(240).collect(),
            });
        }
        if status >= 500 {
            return Err(ProviderCallError::ServerError {
                status,
                message: text.chars().take(240).collect(),
            });
        }
        if status >= 400 {
            return Err(ProviderCallError::Fatal(format!("HTTP {status}: {text}")));
        }

        let val: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| ProviderCallError::Fatal(format!("invalid anthropic JSON: {e}")))?;

        let tool_input = val
            .get("content")
            .and_then(|c| c.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|item| item.get("type").and_then(|t| t.as_str()) == Some("tool_use"))
                    .and_then(|item| item.get("input"))
            });
        let content = if let Some(inp) = tool_input {
            serde_json::to_string(inp).unwrap_or_default()
        } else {
            val.get("content")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("text"))
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_owned()
        };

        let usage = val.get("usage");
        let prompt_tokens = usage
            .and_then(|u| u.get("input_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let cached_tokens = usage
            .and_then(|u| u.get("cache_read_input_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let completion_tokens = usage
            .and_then(|u| u.get("output_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;

        Ok(LlmRawResponse {
            content,
            tier: DecodingTier::TierBToolCall,
            prompt_tokens,
            cached_tokens,
            completion_tokens,
        })
    }

    async fn call_gemini(
        &self,
        req: &LlmRequest,
    ) -> std::result::Result<LlmRawResponse, ProviderCallError> {
        let url = format!(
            "{}/v1beta/models/{}:generateContent?key={}",
            self.base_url, self.model, self.api_key
        );
        let body = serde_json::json!({
            "system_instruction": { "parts": [{ "text": req.system_prompt }] },
            "contents": [{ "role": "user", "parts": [{ "text": req.user_prompt }] }],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseSchema": req.json_schema,
                "maxOutputTokens": req.max_tokens
            }
        });

        let resp = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| ProviderCallError::ServerError {
                status: 0,
                message: e.to_string(),
            })?;

        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if status == 429 {
            return Err(ProviderCallError::RateLimited {
                retry_after_ms: None,
                message: text.chars().take(240).collect(),
            });
        }
        if status >= 500 {
            return Err(ProviderCallError::ServerError {
                status,
                message: text.chars().take(240).collect(),
            });
        }
        if status >= 400 {
            return Err(ProviderCallError::Fatal(format!("HTTP {status}: {text}")));
        }

        let val: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| ProviderCallError::Fatal(format!("invalid gemini JSON: {e}")))?;
        let content = val
            .get("candidates")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("content"))
            .and_then(|c| c.get("parts"))
            .and_then(|p| p.get(0))
            .and_then(|p| p.get("text"))
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_owned();

        let usage = val.get("usageMetadata");
        let prompt_tokens = usage
            .and_then(|u| u.get("promptTokenCount"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let cached_tokens = usage
            .and_then(|u| u.get("cachedContentTokenCount"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let completion_tokens = usage
            .and_then(|u| u.get("candidatesTokenCount"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;

        Ok(LlmRawResponse {
            content,
            tier: DecodingTier::TierAStrictSchema,
            prompt_tokens,
            cached_tokens,
            completion_tokens,
        })
    }
}

#[async_trait]
impl LlmProvider for HttpLlmProvider {
    fn provider_kind(&self) -> ProviderKind {
        self.kind
    }

    fn model_id(&self) -> &str {
        &self.model
    }

    async fn complete_structured(
        &self,
        req: &LlmRequest,
    ) -> std::result::Result<LlmRawResponse, ProviderCallError> {
        match self.kind {
            ProviderKind::Anthropic => self.call_anthropic(req).await,
            ProviderKind::Gemini => self.call_gemini(req).await,
            _ => self.call_openai_compatible(req).await,
        }
    }
}

/// Build an HTTP provider from CLI-style settings. `api_key_env` names an environment variable that holds
/// the key (never the key itself), which keeps secrets out of argv and shell history.
pub fn build_provider(
    provider_name: &str,
    model: Option<String>,
    base_url: Option<String>,
    api_key_env: Option<&str>,
    cli_api_key: Option<&str>,
    config_api_key: Option<&str>,
    timeout_secs: u64,
) -> Result<std::sync::Arc<dyn LlmProvider>> {
    let kind = ProviderKind::from_str_name(provider_name)?;
    let resolved_base = base_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| kind.default_base_url().to_owned());
    let env_key = api_key_env
        .and_then(|n| std::env::var(n).ok())
        .filter(|k| !k.trim().is_empty());
    let key = match env_key.as_deref() {
        Some(k) => k.trim().to_owned(),
        None => resolve_api_key(kind, cli_api_key, config_api_key, &resolved_base)?,
    };
    Ok(std::sync::Arc::new(HttpLlmProvider::new(
        kind,
        model,
        base_url,
        key,
        timeout_secs,
    )?))
}
