//! Gate 5 of the Fail-Closed Firewall: Windows/Unix/UNC host-path scanner and sanitizer.

use std::sync::LazyLock;

use regex::Regex;

use crate::error::{ContextBundlerError, Result};

static WIN_DRIVE_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[^A-Za-z])[A-Z]:[\\/](?:Users|home|Program Files|Windows|Documents and Settings)[^\s'"`<>]*"#).unwrap()
});

static UNIX_HOME_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:^|[^\w.])/(?:Users|home|root)/[^\s'"`<>]+"#).unwrap());

static UNC_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\\\\[A-Za-z0-9_.$-]+\\[A-Za-z0-9_.$-]+").unwrap());

static FILE_URI_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bfile://[^\s'"`<>]+"#).unwrap());

/// Collapse repeated backslashes and URL-encoded path separators before scanning.
fn normalize_for_scan(text: &str) -> String {
    let mut t = text
        .replace("%5C", "\\")
        .replace("%5c", "\\")
        .replace("%3A", ":")
        .replace("%3a", ":")
        .replace("%2F", "/")
        .replace("%2f", "/");
    while t.contains("\\\\") {
        t = t.replace("\\\\", "\\");
    }
    t
}

/// Detect residual host paths (Windows drive paths, Unix `/Users/` / `/home/` / `/root/`, UNC, `file://`).
pub fn find_host_path_leaks(text: &str) -> Vec<String> {
    let mut leaks = Vec::new();
    if let Some(m) = UNC_PATH_RE.find(text) {
        leaks.push(format!("unc:{}", m.as_str()));
    }
    let norm = normalize_for_scan(text);
    if let Some(m) = WIN_DRIVE_PATH_RE.find(&norm) {
        leaks.push(format!("win_path:{}", m.as_str().trim()));
    }
    if let Some(m) = UNIX_HOME_PATH_RE.find(&norm) {
        leaks.push(format!("unix_path:{}", m.as_str().trim()));
    }
    if let Some(m) = FILE_URI_RE.find(&norm) {
        leaks.push(format!("file_uri:{}", m.as_str()));
    }
    leaks
}

/// Fail-closed check: returns `Err(FirewallRefusal)` if any host path is detected in output.
pub fn assert_no_host_path_leaks(text: &str) -> Result<()> {
    let leaks = find_host_path_leaks(text);
    if !leaks.is_empty() {
        return Err(ContextBundlerError::FirewallRefusal(format!(
            "host-path leak detected in emitted payload: {}",
            leaks.join(", ")
        )));
    }
    Ok(())
}

/// Replace every match but keep the single leading delimiter character that the pattern consumed for its
/// look-behind (a quote, paren or space), so that sanitizing source code never changes its syntax.
fn replace_keep_prefix(re: &Regex, text: &str, starts_path: impl Fn(&str) -> bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for m in re.find_iter(text) {
        out.push_str(&text[last..m.start()]);
        let s = m.as_str();
        if !starts_path(s) {
            let c = s.chars().next().map(char::len_utf8).unwrap_or(0);
            out.push_str(&s[..c]);
        }
        out.push_str("<REDACTED_HOST_PATH>");
        last = m.end();
    }
    out.push_str(&text[last..]);
    out
}

/// Sanitize host paths in free-form strings (docstrings, comments, error messages) by replacing
/// them with `<REDACTED_HOST_PATH>`. Surrounding delimiters are preserved byte-for-byte.
pub fn sanitize_host_paths(text: &str) -> String {
    let s = FILE_URI_RE
        .replace_all(text, "<REDACTED_HOST_PATH>")
        .into_owned();
    let s = UNC_PATH_RE
        .replace_all(&s, "<REDACTED_HOST_PATH>")
        .into_owned();
    let s = replace_keep_prefix(&WIN_DRIVE_PATH_RE, &s, |m| {
        let mut ch = m.chars();
        matches!((ch.next(), ch.next()), (Some(a), Some(':')) if a.is_ascii_alphabetic())
    });
    replace_keep_prefix(&UNIX_HOME_PATH_RE, &s, |m| m.starts_with('/'))
}

/// Convert any repo-relative path to canonical POSIX `/` form.
pub fn to_posix_rel_path(rel: &std::path::Path) -> String {
    rel.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_sanitizes_host_paths() {
        assert!(!find_host_path_leaks(r"C:\Users\alice\project\main.rs").is_empty());
        assert!(!find_host_path_leaks("/Users/alice/dev/app.py").is_empty());
        assert!(!find_host_path_leaks("/home/bob/repo/lib.rs").is_empty());
        assert!(!find_host_path_leaks(r"\\fileserver\share\secret").is_empty());
        assert!(!find_host_path_leaks("file:///Users/alice/foo").is_empty());

        // Repo-relative paths must pass cleanly
        assert!(find_host_path_leaks("crates/context-bundler-core/src/lib.rs").is_empty());
        assert!(find_host_path_leaks("/api/v1/users/profile").is_empty());

        let clean = sanitize_host_paths(r"Loaded from C:\Users\alice\repo\config.toml");
        assert!(find_host_path_leaks(&clean).is_empty());
        assert!(clean.contains("<REDACTED_HOST_PATH>"));
    }
}
