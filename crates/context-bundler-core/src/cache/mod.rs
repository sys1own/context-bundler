//! Pure-Rust external `redb` incremental cache with OS XDG/AppData path hygiene,
//! `zstd` compression, read-only/in-memory lock-contention fallback, and two-tier Merkle keys
//! (Part 2 §1, Part 1 §C.1–C.2).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use directories::ProjectDirs;
use redb::{Database, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::crypto::{
    DOMAIN_ARTIFACT_MANIFEST, DOMAIN_CLUSTER_DISTILL_KEY, DOMAIN_SPINE_SYNTHESIS_KEY,
    commit_jcs_value, domain_blake3_hex,
};
use crate::error::{ContextBundlerError, Result};
use crate::uast::FileUast;

pub const CACHE_SCHEMA_VERSION: &str = "context-bundler.cache.v2";

const META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("cache_meta");
const FILE_UAST_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("file_uast_cache");
const CLUSTER_CARD_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("cluster_card_cache");
const SPINE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("spine_cache");
const MANIFEST_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("manifest_cache");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileUast {
    pub mtime_ns: u64,
    pub byte_size: u64,
    pub uast: FileUast,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedClusterCard {
    pub cluster_id: String,
    pub model_id: String,
    pub prompt_ver: String,
    pub schema_ver: String,
    pub grounding_score: f64,
    pub synthesis_mode: String, // "llm" | "deterministic_fallback"
    pub card_json: String,
    pub card_blake3: String,
    pub prompt_tokens: u32,
    pub cached_tokens: u32,
    pub completion_tokens: u32,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedSpine {
    pub model_id: String,
    pub prompt_ver: String,
    pub spine_json: String,
    pub grounding_score: f64,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextManifest {
    pub repo_merkle_blake3: String,
    pub graph_blake3: String,
    pub budget_tokens: usize,
    pub focus: Vec<String>,
    pub diff_ref: String,
    pub manifest_blake3: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStats {
    pub cache_path: String,
    pub in_memory_fallback: bool,
    pub file_uast_entries: usize,
    pub cluster_card_entries: usize,
    pub spine_entries: usize,
    pub db_size_bytes: u64,
}

enum CacheBackend {
    Redb(Database),
    InMemory {
        files: HashMap<String, Vec<u8>>,
        cards: HashMap<String, Vec<u8>>,
        spines: HashMap<String, Vec<u8>>,
        manifests: HashMap<String, Vec<u8>>,
    },
}

pub struct CacheStore {
    path: PathBuf,
    backend: CacheBackend,
}

impl CacheStore {
    /// Resolve the non-intrusive OS XDG/AppData cache path for `target_repo`:
    /// `<os_cache_dir>/context-bundler/<blake3_canonical_target_hash>/cache.redb`
    pub fn default_cache_path(target_repo: &Path) -> Result<PathBuf> {
        let canon = fs::canonicalize(target_repo).unwrap_or_else(|_| target_repo.to_path_buf());
        let repo_hash = blake3::hash(canon.to_string_lossy().as_bytes())
            .to_hex()
            .to_string();
        let short_hash = &repo_hash[..24];

        let base = ProjectDirs::from("", "sys1own", "context-bundler")
            .map(|p| p.cache_dir().to_path_buf())
            .unwrap_or_else(|| std::env::temp_dir().join("context-bundler-cache"));

        Ok(base.join(short_hash).join("cache.redb"))
    }

    /// Resolve a cache path honoring `--cache-dir` or `--local-cache`.
    pub fn resolve_cache_path(
        target_repo: &Path,
        cache_dir_override: Option<&Path>,
        local_cache: bool,
    ) -> Result<PathBuf> {
        if let Some(dir) = cache_dir_override {
            return Ok(dir.join("cache.redb"));
        }
        if local_cache {
            return Ok(target_repo
                .join(".context-bundler-cache")
                .join("cache.redb"));
        }
        Self::default_cache_path(target_repo)
    }

    /// Open or create the `redb` store. Falls back gracefully to an in-memory store on lock contention.
    pub fn open(path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        match Database::create(&path) {
            Ok(db) => {
                // Check if existing schema_version mismatches; if so, clear stale tables cleanly
                let needs_reset = db
                    .begin_read()
                    .ok()
                    .and_then(|r| r.open_table(META_TABLE).ok())
                    .and_then(|t| t.get("schema_version").ok().flatten())
                    .is_some_and(|v| v.value() != CACHE_SCHEMA_VERSION);

                let write_txn = db
                    .begin_write()
                    .map_err(|e| ContextBundlerError::Cache(format!("redb begin_write: {e}")))?;
                {
                    if needs_reset {
                        let _ = write_txn.delete_table(FILE_UAST_TABLE);
                        let _ = write_txn.delete_table(CLUSTER_CARD_TABLE);
                        let _ = write_txn.delete_table(SPINE_TABLE);
                        let _ = write_txn.delete_table(MANIFEST_TABLE);
                    }
                    let mut meta = write_txn
                        .open_table(META_TABLE)
                        .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
                    meta.insert("schema_version", CACHE_SCHEMA_VERSION)
                        .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
                    let now_s = now_unix_secs().to_string();
                    meta.insert("last_accessed", now_s.as_str())
                        .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
                    let _ = write_txn.open_table(FILE_UAST_TABLE);
                    let _ = write_txn.open_table(CLUSTER_CARD_TABLE);
                    let _ = write_txn.open_table(SPINE_TABLE);
                    let _ = write_txn.open_table(MANIFEST_TABLE);
                }
                write_txn
                    .commit()
                    .map_err(|e| ContextBundlerError::Cache(format!("redb commit: {e}")))?;
                Ok(Self {
                    path,
                    backend: CacheBackend::Redb(db),
                })
            }
            Err(err) => {
                // Graceful fallback to in-memory cache on lock contention or read-only FS
                tracing::warn!(
                    "redb cache unavailable ({err}); falling back to ephemeral in-memory cache"
                );
                Ok(Self {
                    path,
                    backend: CacheBackend::InMemory {
                        files: HashMap::new(),
                        cards: HashMap::new(),
                        spines: HashMap::new(),
                        manifests: HashMap::new(),
                    },
                })
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn get_file_uast(&self, rel_path: &str) -> Option<CachedFileUast> {
        self.get_compressed(FILE_UAST_TABLE, rel_path, |m| {
            m.files.get(rel_path).cloned()
        })
    }

    pub fn put_file_uast(&mut self, rel_path: &str, entry: &CachedFileUast) -> Result<()> {
        self.put_compressed(FILE_UAST_TABLE, rel_path, entry, |m, b| {
            m.files.insert(rel_path.to_owned(), b);
        })
    }

    /// Persist multiple freshly parsed `FileUast` entries in a single atomic `redb` write
    /// transaction (avoids N separate fsyncs on cold builds).
    pub fn put_file_uast_batch(&mut self, entries: &[(String, CachedFileUast)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut encoded = Vec::with_capacity(entries.len());
        for (rel_path, entry) in entries {
            let json_bytes = serde_json::to_vec(entry)?;
            let compressed = zstd::encode_all(json_bytes.as_slice(), 3)
                .map_err(|e| ContextBundlerError::Cache(format!("zstd compress: {e}")))?;
            encoded.push((rel_path.as_str(), compressed));
        }
        match &mut self.backend {
            CacheBackend::Redb(db) => {
                let write_txn = db
                    .begin_write()
                    .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
                {
                    let mut table = write_txn
                        .open_table(FILE_UAST_TABLE)
                        .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
                    for (rel_path, compressed) in &encoded {
                        table
                            .insert(*rel_path, compressed.as_slice())
                            .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
                    }
                }
                write_txn
                    .commit()
                    .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
            }
            CacheBackend::InMemory { files, .. } => {
                for (rel_path, compressed) in encoded {
                    files.insert(rel_path.to_owned(), compressed);
                }
            }
        }
        Ok(())
    }

    pub fn get_cluster_card(&self, cache_key: &str) -> Option<CachedClusterCard> {
        self.get_compressed(CLUSTER_CARD_TABLE, cache_key, |m| {
            m.cards.get(cache_key).cloned()
        })
    }

    pub fn put_cluster_card(&mut self, cache_key: &str, entry: &CachedClusterCard) -> Result<()> {
        self.put_compressed(CLUSTER_CARD_TABLE, cache_key, entry, |m, b| {
            m.cards.insert(cache_key.to_owned(), b);
        })
    }

    pub fn get_spine(&self, cache_key: &str) -> Option<CachedSpine> {
        self.get_compressed(SPINE_TABLE, cache_key, |m| m.spines.get(cache_key).cloned())
    }

    pub fn put_spine(&mut self, cache_key: &str, entry: &CachedSpine) -> Result<()> {
        self.put_compressed(SPINE_TABLE, cache_key, entry, |m, b| {
            m.spines.insert(cache_key.to_owned(), b);
        })
    }

    pub fn get_manifest(&self, key: &str) -> Option<ContextManifest> {
        self.get_compressed(MANIFEST_TABLE, key, |m| m.manifests.get(key).cloned())
    }

    pub fn put_manifest(&mut self, key: &str, entry: &ContextManifest) -> Result<()> {
        self.put_compressed(MANIFEST_TABLE, key, entry, |m, b| {
            m.manifests.insert(key.to_owned(), b);
        })
    }

    pub fn stats(&self) -> Result<CacheStats> {
        let db_size_bytes = fs::metadata(&self.path).map_or(0, |m| m.len());
        match &self.backend {
            CacheBackend::Redb(db) => {
                let read_txn = db
                    .begin_read()
                    .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
                let file_uast_entries = read_txn
                    .open_table(FILE_UAST_TABLE)
                    .map(|t| t.len().unwrap_or(0) as usize)
                    .unwrap_or(0);
                let cluster_card_entries = read_txn
                    .open_table(CLUSTER_CARD_TABLE)
                    .map(|t| t.len().unwrap_or(0) as usize)
                    .unwrap_or(0);
                let spine_entries = read_txn
                    .open_table(SPINE_TABLE)
                    .map(|t| t.len().unwrap_or(0) as usize)
                    .unwrap_or(0);
                Ok(CacheStats {
                    cache_path: self.path.to_string_lossy().into_owned(),
                    in_memory_fallback: false,
                    file_uast_entries,
                    cluster_card_entries,
                    spine_entries,
                    db_size_bytes,
                })
            }
            CacheBackend::InMemory {
                files,
                cards,
                spines,
                ..
            } => Ok(CacheStats {
                cache_path: self.path.to_string_lossy().into_owned(),
                in_memory_fallback: true,
                file_uast_entries: files.len(),
                cluster_card_entries: cards.len(),
                spine_entries: spines.len(),
                db_size_bytes,
            }),
        }
    }

    /// Clear either LLM-only caches (preserving `file_uast_cache`) or all cache tables.
    pub fn clear(&mut self, llm_only: bool) -> Result<()> {
        match &mut self.backend {
            CacheBackend::Redb(db) => {
                let write_txn = db
                    .begin_write()
                    .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
                {
                    let _ = write_txn.delete_table(CLUSTER_CARD_TABLE);
                    let _ = write_txn.delete_table(SPINE_TABLE);
                    let _ = write_txn.open_table(CLUSTER_CARD_TABLE);
                    let _ = write_txn.open_table(SPINE_TABLE);
                    if !llm_only {
                        let _ = write_txn.delete_table(FILE_UAST_TABLE);
                        let _ = write_txn.delete_table(MANIFEST_TABLE);
                        let _ = write_txn.open_table(FILE_UAST_TABLE);
                        let _ = write_txn.open_table(MANIFEST_TABLE);
                    }
                }
                write_txn
                    .commit()
                    .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
            }
            CacheBackend::InMemory {
                files,
                cards,
                spines,
                manifests,
            } => {
                cards.clear();
                spines.clear();
                if !llm_only {
                    files.clear();
                    manifests.clear();
                }
            }
        }
        Ok(())
    }

    /// Garbage-collect stale global cache directories older than `max_age_days`.
    pub fn gc_global_caches(max_age_days: u64) -> Result<usize> {
        let Some(proj) = ProjectDirs::from("", "sys1own", "context-bundler") else {
            return Ok(0);
        };
        let base = proj.cache_dir();
        if !base.is_dir() {
            return Ok(0);
        }
        let cutoff = now_unix_secs().saturating_sub(max_age_days.saturating_mul(86_400));
        let mut removed = 0usize;
        if let Ok(entries) = fs::read_dir(base) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let db_file = p.join("cache.redb");
                let mtime = fs::metadata(&db_file)
                    .or_else(|_| fs::metadata(&p))
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(now_unix_secs(), |d| d.as_secs());
                if mtime < cutoff && fs::remove_dir_all(&p).is_ok() {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    fn get_compressed<T: DeserializeOwned>(
        &self,
        table_def: TableDefinition<&str, &[u8]>,
        key: &str,
        mem_get: impl FnOnce(InMemRef<'_>) -> Option<Vec<u8>>,
    ) -> Option<T> {
        let compressed = match &self.backend {
            CacheBackend::Redb(db) => {
                let read_txn = db.begin_read().ok()?;
                let table = read_txn.open_table(table_def).ok()?;
                let val = table.get(key).ok()??;
                val.value().to_vec()
            }
            CacheBackend::InMemory {
                files,
                cards,
                spines,
                manifests,
            } => mem_get(InMemRef {
                files,
                cards,
                spines,
                manifests,
            })?,
        };
        let raw = zstd::decode_all(compressed.as_slice()).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    fn put_compressed<T: Serialize>(
        &mut self,
        table_def: TableDefinition<&str, &[u8]>,
        key: &str,
        val: &T,
        mem_put: impl FnOnce(InMemMut<'_>, Vec<u8>),
    ) -> Result<()> {
        let json_bytes = serde_json::to_vec(val)?;
        let compressed = zstd::encode_all(json_bytes.as_slice(), 3)
            .map_err(|e| ContextBundlerError::Cache(format!("zstd compress: {e}")))?;

        match &mut self.backend {
            CacheBackend::Redb(db) => {
                let write_txn = db
                    .begin_write()
                    .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
                {
                    let mut table = write_txn
                        .open_table(table_def)
                        .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
                    table
                        .insert(key, compressed.as_slice())
                        .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
                }
                write_txn
                    .commit()
                    .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
            }
            CacheBackend::InMemory {
                files,
                cards,
                spines,
                manifests,
            } => {
                mem_put(
                    InMemMut {
                        files,
                        cards,
                        spines,
                        manifests,
                    },
                    compressed,
                );
            }
        }
        Ok(())
    }
}

struct InMemRef<'a> {
    files: &'a HashMap<String, Vec<u8>>,
    cards: &'a HashMap<String, Vec<u8>>,
    spines: &'a HashMap<String, Vec<u8>>,
    manifests: &'a HashMap<String, Vec<u8>>,
}

struct InMemMut<'a> {
    files: &'a mut HashMap<String, Vec<u8>>,
    cards: &'a mut HashMap<String, Vec<u8>>,
    spines: &'a mut HashMap<String, Vec<u8>>,
    manifests: &'a mut HashMap<String, Vec<u8>>,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn file_mtime_ns(path: &Path) -> u64 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos().min(u64::MAX as u128) as u64)
}

/// Tag `0x04` Pass-1 `ClusterDistillKey` (Early-Cutoff Merkle rule).
pub fn compute_cluster_distill_key(
    cluster_file_bodies: &[(String, String)],
    dep_iface_hashes: &[String],
    prompt_ver: &str,
    model_id: &str,
    schema_ver: &str,
) -> String {
    let mut files_sorted = cluster_file_bodies.to_vec();
    files_sorted.sort();
    let mut deps_sorted = dep_iface_hashes.to_vec();
    deps_sorted.sort();
    deps_sorted.dedup();

    let payload = serde_json::json!({
        "files": files_sorted,
        "dep_ifaces": deps_sorted,
        "prompt_ver": prompt_ver,
        "model_id": model_id,
        "schema_ver": schema_ver,
    });
    commit_jcs_value(DOMAIN_CLUSTER_DISTILL_KEY, &payload)
        .unwrap_or_else(|_| domain_blake3_hex(DOMAIN_CLUSTER_DISTILL_KEY, prompt_ver.as_bytes()))
}

/// Tag `0x05` Pass-2 `SpineSynthesisKey`.
pub fn compute_spine_synthesis_key(
    cluster_card_hashes: &[(String, String)],
    topology_blake3: &str,
    prompt_ver: &str,
    model_id: &str,
    schema_ver: &str,
) -> String {
    let mut cards_sorted = cluster_card_hashes.to_vec();
    cards_sorted.sort();
    let payload = serde_json::json!({
        "cards": cards_sorted,
        "topology": topology_blake3,
        "prompt_ver": prompt_ver,
        "model_id": model_id,
        "schema_ver": schema_ver,
    });
    commit_jcs_value(DOMAIN_SPINE_SYNTHESIS_KEY, &payload).unwrap_or_else(|_| {
        domain_blake3_hex(DOMAIN_SPINE_SYNTHESIS_KEY, topology_blake3.as_bytes())
    })
}

/// Tag `0x06` Repository Merkle Root over sorted `(rel_path, file_body_blake3)`.
pub fn compute_repo_merkle_root(files: &[FileUast]) -> String {
    let mut pairs: Vec<(&str, &str)> = files
        .iter()
        .map(|f| (f.rel_path.as_str(), f.file_body_blake3.as_str()))
        .collect();
    pairs.sort_unstable();
    commit_jcs_value(DOMAIN_ARTIFACT_MANIFEST, &pairs)
        .unwrap_or_else(|_| domain_blake3_hex(DOMAIN_ARTIFACT_MANIFEST, b"empty"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uast::parse_file_uast;
    use tempfile::TempDir;

    #[test]
    fn redb_cache_roundtrip_and_clear_llm_only() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("cache.redb");
        let mut store = CacheStore::open(db_path).unwrap();

        let uast = parse_file_uast("src/a.rs", 20, "pub fn a() -> i32 { 1 }\n");
        store
            .put_file_uast(
                "src/a.rs",
                &CachedFileUast {
                    mtime_ns: 100,
                    byte_size: 20,
                    uast: uast.clone(),
                },
            )
            .unwrap();

        store
            .put_cluster_card(
                "key_1",
                &CachedClusterCard {
                    cluster_id: "C_src__a".into(),
                    model_id: "deepseek-chat".into(),
                    prompt_ver: "v1".into(),
                    schema_ver: "v1".into(),
                    grounding_score: 1.0,
                    synthesis_mode: "llm".into(),
                    card_json: "{}".into(),
                    card_blake3: "abc".into(),
                    prompt_tokens: 10,
                    cached_tokens: 0,
                    completion_tokens: 5,
                    created_at: 1,
                },
            )
            .unwrap();

        assert_eq!(
            store
                .get_file_uast("src/a.rs")
                .unwrap()
                .uast
                .file_body_blake3,
            uast.file_body_blake3
        );
        assert!(store.get_cluster_card("key_1").is_some());

        // Clear LLM-only preserves file UAST cache
        store.clear(true).unwrap();
        assert!(store.get_file_uast("src/a.rs").is_some());
        assert!(store.get_cluster_card("key_1").is_none());
    }
}
