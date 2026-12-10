//! Baseline sources, tree hashing and the atomic stage-and-swap workspace writer.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use context_bundler_core::pack_ir::sidecar::BaseSidecar;
use context_ir::{bytes_blake3_0x01, path_escapes_root};

use crate::assemble::OutFile;
use crate::error::{BuilderError, Result};

/// Where untouched bytes and assets are restored from: a rebuilt/original directory or a `.cbir-base` sidecar.
pub enum BaseSource {
    Dir(PathBuf),
    Sidecar(BaseSidecar),
}

impl BaseSource {
    pub fn open(p: &Path) -> Result<Self> {
        if p.is_dir() {
            return Ok(Self::Dir(p.to_path_buf()));
        }
        if p.is_file() {
            return BaseSidecar::open(p)
                .map(Self::Sidecar)
                .map_err(BuilderError::from);
        }
        Err(BuilderError::RuntimeIo(
            "--base path does not exist".to_owned(),
        ))
    }

    pub fn read(&self, rel: &str) -> Option<Vec<u8>> {
        if path_escapes_root(rel) {
            return None;
        }
        match self {
            Self::Dir(d) => std::fs::read(d.join(rel)).ok(),
            Self::Sidecar(s) => s.restore_file(rel).ok().flatten(),
        }
    }

    pub fn baseline_ir(&self) -> Option<String> {
        match self {
            Self::Dir(_) => None,
            Self::Sidecar(s) => s.baseline_ir(),
        }
    }
}

/// Directory names produced by native build/test tools; never part of the rebuilt source tree.
/// Transient directories created by this tool next to or inside an output tree; they never ship.
pub const TRANSIENT_PREFIXES: &[&str] = &[
    ".cbir-target.",
    ".cbir-scratch.",
    ".cbir-stage.",
    ".cbir-bak.",
];

pub const ARTIFACT_DIRS: &[&str] = &[
    "target",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "node_modules",
    ".cbir-run",
];

fn is_artifact(rel: &str) -> bool {
    rel.split('/').any(|seg| {
        ARTIFACT_DIRS.contains(&seg) || TRANSIENT_PREFIXES.iter().any(|p| seg.starts_with(p))
    })
}

/// Read every regular file under `root` (relative POSIX paths), skipping tool artifacts.
pub fn read_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !e.file_type().is_file() {
            continue;
        }
        let Ok(rel) = e.path().strip_prefix(root) else {
            continue;
        };
        let rel = rel.to_string_lossy().replace('\\', "/");
        if is_artifact(&rel) || rel.starts_with(".git/") {
            continue;
        }
        if let Ok(b) = std::fs::read(e.path()) {
            out.insert(rel, b);
        }
    }
    out
}

/// Deterministic Merkle commitment over a file tree.
pub fn tree_merkle(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut acc = String::new();
    for (p, b) in files {
        acc.push_str(p);
        acc.push('\0');
        acc.push_str(&bytes_blake3_0x01(b));
        acc.push('\n');
    }
    bytes_blake3_0x01(acc.as_bytes())
}

/// Stage-then-swap writer: nothing in the destination changes until `commit`, and `commit` rolls back on failure.
pub struct StagedWorkspace {
    pub stage_dir: PathBuf,
    out: PathBuf,
    run_id: String,
}

impl StagedWorkspace {
    pub fn begin(out: &Path, run_id: &str, force: bool, resume: bool) -> Result<Self> {
        // Always work with absolute paths: sandboxed tools run with the stage as cwd, so a relative scratch or
        // target directory would otherwise be created inside the output tree.
        let out_abs = std::path::absolute(out).map_err(BuilderError::from)?;
        let out = out_abs.as_path();
        let parent = out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        std::fs::create_dir_all(&parent)?;
        if out.exists() {
            let non_empty = std::fs::read_dir(out)?.next().is_some();
            if non_empty && !force {
                return Err(BuilderError::RuntimeIo(
                    "output directory exists and is not empty; pass --force to replace it atomically".to_owned(),
                ));
            }
        }
        let stage_dir = parent.join(format!(".cbir-stage.{run_id}"));
        if stage_dir.exists() && !resume {
            std::fs::remove_dir_all(&stage_dir)?;
        }
        std::fs::create_dir_all(&stage_dir)?;
        Ok(Self {
            stage_dir,
            out: out.to_path_buf(),
            run_id: run_id.to_owned(),
        })
    }

    pub fn write(&self, rel: &str, bytes: &[u8]) -> Result<()> {
        if path_escapes_root(rel) {
            return Err(BuilderError::IrValidationFailed(format!(
                "refusing to write outside the workspace: {rel}"
            )));
        }
        let p = self.stage_dir.join(rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(p, bytes)?;
        Ok(())
    }

    pub fn write_all(&self, files: &[OutFile]) -> Result<()> {
        for f in files {
            self.write(&f.rel_path, &f.bytes)?;
        }
        Ok(())
    }

    /// Remove tool artifacts so only source ships, then atomically swap the stage into place.
    pub fn commit(self) -> Result<()> {
        for d in ARTIFACT_DIRS {
            let p = self.stage_dir.join(d);
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
            }
        }
        if let Ok(rd) = std::fs::read_dir(&self.stage_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if TRANSIENT_PREFIXES.iter().any(|p| n.starts_with(p)) {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
        let parent = self
            .stage_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let bak = parent.join(format!(".cbir-bak.{}", self.run_id));
        let had_old = self.out.exists();
        if had_old {
            std::fs::rename(&self.out, &bak)?;
        }
        if let Err(e) = std::fs::rename(&self.stage_dir, &self.out) {
            if had_old {
                let _ = std::fs::rename(&bak, &self.out);
            }
            return Err(BuilderError::RuntimeIo(format!(
                "atomic swap failed and was rolled back: {e}"
            )));
        }
        if had_old {
            let _ = std::fs::remove_dir_all(&bak);
        }
        Ok(())
    }

    /// Discard the stage (the destination was never touched).
    pub fn abort(self) {
        let _ = std::fs::remove_dir_all(&self.stage_dir);
    }
}

/// Directory holding baseline IR snapshots keyed by output-tree Merkle (override with `CBIR_BASELINE_DIR`).
pub fn baseline_dir() -> PathBuf {
    if let Ok(d) = std::env::var("CBIR_BASELINE_DIR") {
        if !d.trim().is_empty() {
            return PathBuf::from(d);
        }
    }
    directories::ProjectDirs::from("", "sys1own", "context-bundler")
        .map(|p| p.data_dir().join("baselines"))
        .unwrap_or_else(|| std::env::temp_dir().join("context-bundler-baselines"))
}

/// Persist the IR a workspace was compiled from so a later `apply --base <dir>` can diff against it.
pub fn store_baseline(tree_merkle: &str, ir_text: &str) -> Result<()> {
    let dir = baseline_dir();
    std::fs::create_dir_all(&dir)?;
    let z = zstd::encode_all(ir_text.as_bytes(), 3).map_err(BuilderError::from)?;
    std::fs::write(dir.join(format!("{tree_merkle}.cbir.zst")), z)?;
    Ok(())
}

pub fn load_baseline(tree_merkle: &str) -> Option<String> {
    let z = std::fs::read(baseline_dir().join(format!("{tree_merkle}.cbir.zst"))).ok()?;
    String::from_utf8(zstd::decode_all(&z[..]).ok()?).ok()
}
