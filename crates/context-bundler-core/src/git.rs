//! Git repository root discovery and `--diff <ref>` changed-file extraction.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{ContextBundlerError, Result};

/// Walk upwards from `start` to find the nearest enclosing `.git` root directory.
pub fn find_git_root(start: &Path) -> Option<PathBuf> {
    let mut cur = std::fs::canonicalize(start).ok()?;
    loop {
        if cur.join(".git").exists() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

/// Return repo-relative POSIX file paths modified since `diff_ref` (including untracked/unstaged).
pub fn git_diff_files(target_root: &Path, diff_ref: &str) -> Result<Vec<String>> {
    let git_root = find_git_root(target_root).ok_or_else(|| {
        ContextBundlerError::Git(format!(
            "cannot run --diff {diff_ref}: no .git directory found above {}",
            target_root.display()
        ))
    })?;

    let output = Command::new("git")
        .current_dir(&git_root)
        .args(["diff", "--name-only", diff_ref])
        .output()
        .map_err(|e| ContextBundlerError::Git(format!("failed to execute git diff: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ContextBundlerError::Git(format!(
            "git diff {diff_ref} failed: {}",
            stderr.trim()
        )));
    }

    let canon_target =
        std::fs::canonicalize(target_root).unwrap_or_else(|_| target_root.to_path_buf());
    let sub_prefix = canon_target
        .strip_prefix(&git_root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut files: Vec<String> = stdout
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .filter_map(|p| {
            if sub_prefix.is_empty() {
                Some(p)
            } else {
                let pref = format!("{sub_prefix}/");
                p.strip_prefix(&pref).map(str::to_owned)
            }
        })
        .collect();

    files.sort();
    files.dedup();
    Ok(files)
}
