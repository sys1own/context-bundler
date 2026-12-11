//! `.cbir-base` (exact baseline bytes, redb + zstd) and `.cbir.oracle` (locked test oracle) sidecars.
//!
//! Secret-bearing paths (`.env`, `*.pem`, `*.key`, ...) are never admitted into either sidecar.

use std::collections::BTreeMap;
use std::path::Path;

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use context_ir::{CbirBundle, bytes_blake3_0x01};

use super::BaseFile;
use crate::error::{ContextBundlerError, Result};
use crate::firewall::is_secret_denied_path;

const META: TableDefinition<&str, &str> = TableDefinition::new("meta");
const BASELINE_IR: TableDefinition<&str, &[u8]> = TableDefinition::new("baseline_ir");
const BLOBS: TableDefinition<&str, &[u8]> = TableDefinition::new("blobs");
const FILES: TableDefinition<&str, &str> = TableDefinition::new("files");

pub const BASE_FORMAT: &str = "cbir-base.v1";

fn cache_err<E: std::fmt::Display>(e: E) -> ContextBundlerError {
    ContextBundlerError::Cache(e.to_string())
}

pub struct BaseSidecar {
    db: Database,
}

impl BaseSidecar {
    /// Write a fresh sidecar. `baseline_ir` is the canonical single-document emission of the sealed bundle.
    pub fn create(
        path: &Path,
        files: &[BaseFile],
        baseline_ir: &str,
        bundle: &CbirBundle,
    ) -> Result<()> {
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let db = Database::create(path).map_err(cache_err)?;
        let tx = db.begin_write().map_err(cache_err)?;
        {
            let mut meta = tx.open_table(META).map_err(cache_err)?;
            meta.insert("format", BASE_FORMAT).map_err(cache_err)?;
            meta.insert("bundle_root", bundle.header.bundle_root_blake3.as_str())
                .map_err(cache_err)?;
            meta.insert("repo_name", bundle.header.repo_name.as_str())
                .map_err(cache_err)?;
            meta.insert("base_git_commit", bundle.header.base_git_commit.as_str())
                .map_err(cache_err)?;
            let mut ir = tx.open_table(BASELINE_IR).map_err(cache_err)?;
            let z = zstd::encode_all(baseline_ir.as_bytes(), 3).map_err(ContextBundlerError::Io)?;
            ir.insert("ir", z.as_slice()).map_err(cache_err)?;
            let mut blobs = tx.open_table(BLOBS).map_err(cache_err)?;
            let mut idx = tx.open_table(FILES).map_err(cache_err)?;
            for f in files {
                if is_secret_denied_path(&f.rel_path) {
                    continue;
                }
                let h = bytes_blake3_0x01(&f.bytes);
                if blobs.get(h.as_str()).map_err(cache_err)?.is_none() {
                    let z = zstd::encode_all(&f.bytes[..], 3).map_err(ContextBundlerError::Io)?;
                    blobs.insert(h.as_str(), z.as_slice()).map_err(cache_err)?;
                }
                idx.insert(f.rel_path.as_str(), h.as_str())
                    .map_err(cache_err)?;
            }
        }
        tx.commit().map_err(cache_err)?;
        Ok(())
    }

    pub fn open(path: &Path) -> Result<Self> {
        let db = Database::open(path).map_err(cache_err)?;
        let s = Self { db };
        match s.meta("format").as_deref() {
            Some(BASE_FORMAT) => Ok(s),
            other => Err(ContextBundlerError::InvalidConfig(format!(
                "not a {BASE_FORMAT} sidecar (format = {other:?})"
            ))),
        }
    }

    pub fn meta(&self, key: &str) -> Option<String> {
        let tx = self.db.begin_read().ok()?;
        let t = tx.open_table(META).ok()?;
        let v = t.get(key).ok()??;
        Some(v.value().to_owned())
    }

    pub fn baseline_ir(&self) -> Option<String> {
        let tx = self.db.begin_read().ok()?;
        let t = tx.open_table(BASELINE_IR).ok()?;
        let v = t.get("ir").ok()??;
        let raw = zstd::decode_all(v.value()).ok()?;
        String::from_utf8(raw).ok()
    }

    /// `path -> 0x01 digest` index.
    pub fn file_index(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let Ok(tx) = self.db.begin_read() else {
            return out;
        };
        let Ok(t) = tx.open_table(FILES) else {
            return out;
        };
        if let Ok(it) = t.iter() {
            for (k, v) in it.flatten() {
                out.insert(k.value().to_owned(), v.value().to_owned());
            }
        }
        out
    }

    /// Fetch a blob by digest; the digest is re-verified so a corrupted sidecar can never restore wrong bytes.
    pub fn blob(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        let tx = self.db.begin_read().map_err(cache_err)?;
        let t = tx.open_table(BLOBS).map_err(cache_err)?;
        let Some(v) = t.get(hash).map_err(cache_err)? else {
            return Ok(None);
        };
        let raw = zstd::decode_all(v.value()).map_err(ContextBundlerError::Io)?;
        if bytes_blake3_0x01(&raw) != hash {
            return Err(ContextBundlerError::Cache(format!(
                "sidecar blob {hash} failed integrity check"
            )));
        }
        Ok(Some(raw))
    }

    pub fn restore_file(&self, rel_path: &str) -> Result<Option<Vec<u8>>> {
        let idx = self.file_index();
        match idx.get(rel_path) {
            Some(h) => self.blob(h),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleSidecarFile {
    pub rel_path: String,
    pub kind: String,
    pub append_to: String,
    pub blake3: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleSidecar {
    pub format: String,
    pub oracle_lock_blake3: String,
    pub build_commands: Vec<String>,
    pub test_commands: Vec<String>,
    pub files: Vec<OracleSidecarFile>,
}

pub const ORACLE_FORMAT: &str = "cbir-oracle.v1";

impl OracleSidecar {
    pub fn from_bundle(b: &CbirBundle) -> Self {
        Self {
            format: ORACLE_FORMAT.to_owned(),
            oracle_lock_blake3: b.oracle.oracle_lock_blake3.clone(),
            build_commands: b.oracle.build_commands.clone(),
            test_commands: b.oracle.test_commands.clone(),
            files: b
                .oracle
                .test_files
                .iter()
                .map(|f| OracleSidecarFile {
                    rel_path: f.rel_path.clone(),
                    kind: f.kind.clone(),
                    append_to: f.append_to.clone(),
                    blake3: f.blake3.clone(),
                    content: f.content.clone(),
                })
                .collect(),
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let raw = serde_json::to_vec(self)?;
        zstd::encode_all(&raw[..], 3).map_err(ContextBundlerError::Io)
    }

    pub fn from_bytes(z: &[u8]) -> Result<Self> {
        let raw = zstd::decode_all(z).map_err(ContextBundlerError::Io)?;
        let s: Self = serde_json::from_slice(&raw)?;
        if s.format != ORACLE_FORMAT {
            return Err(ContextBundlerError::InvalidConfig(format!(
                "not a {ORACLE_FORMAT} sidecar"
            )));
        }
        Ok(s)
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        if let Some(p) = path.parent() {
            if !p.as_os_str().is_empty() {
                std::fs::create_dir_all(p)?;
            }
        }
        let z = self.to_bytes()?;
        std::fs::write(path, z)?;
        Ok(())
    }

    pub fn read(path: &Path) -> Result<Self> {
        let z = std::fs::read(path)?;
        Self::from_bytes(&z)
    }
}
