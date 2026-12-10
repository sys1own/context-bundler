//! Persistent user configuration (`~/.config/context-bundler/config.toml` with 0600 POSIX perms)
//! and project-local `.context-bundler.toml` (strictly forbidden from storing API secrets).

use std::fs;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use context_bundler_core::error::{ContextBundlerError, Result};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserConfig {
    pub default_provider: Option<String>,
    pub default_model: Option<String>,
    pub default_budget: Option<usize>,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    pub budget_tokens: Option<usize>,
    pub format: Option<String>,
    pub ignore: Option<Vec<String>>,
    pub focus: Option<Vec<String>>,
}

pub fn user_config_path() -> PathBuf {
    ProjectDirs::from("", "sys1own", "context-bundler")
        .map(|p| p.config_dir().join("config.toml"))
        .unwrap_or_else(|| PathBuf::from(".context-bundler-user.toml"))
}

pub fn load_user_config() -> UserConfig {
    let path = user_config_path();
    fs::read_to_string(&path)
        .ok()
        .and_then(|s| toml::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn init_user_config(force: bool) -> Result<PathBuf> {
    let path = user_config_path();
    if path.exists() && !force {
        return Ok(path);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let template = r#"# context-bundler user configuration
# Prefer environment variables (OPENAI_API_KEY, DEEPSEEK_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY)
# over storing API keys directly in this file.

default_provider = "deepseek"
default_budget = 24000
"#;
    fs::write(&path, template)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(path)
}

/// Load project-local `.context-bundler.toml`. Rejects any file containing secret-like keys.
pub fn load_project_config(repo_root: &Path) -> Result<ProjectConfig> {
    let path = repo_root.join(".context-bundler.toml");
    if !path.is_file() {
        return Ok(ProjectConfig::default());
    }
    let raw = fs::read_to_string(&path)?;
    // Enforce Part 2 §3 rule: project-local config is strictly forbidden from housing API secrets
    let lower = raw.to_ascii_lowercase();
    if lower.contains("api_key") || lower.contains("secret") || lower.contains("token =") {
        return Err(ContextBundlerError::InvalidConfig(
            ".context-bundler.toml must not contain API keys or secrets; use environment variables or XDG config.toml".into(),
        ));
    }
    toml::from_str(&raw).map_err(|e| {
        ContextBundlerError::InvalidConfig(format!("invalid .context-bundler.toml: {e}"))
    })
}
