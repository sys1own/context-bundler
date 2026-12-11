//! Unified container loader/writer (`IrPackage`) for `cbir.v1`:
//! - Single `.cbir.md` file
//! - Sharded bundle directory (`index.cbir.toml` + `layers/*.cbir.md`) or direct path to `index.cbir.toml`
//! - Unpacked single-layout directory (`cbir-package.toml` + `bundle.cbir.md`)
//! - Portable deterministic `.cbir.zip` archive with fail-closed security and BLAKE3 integrity verification.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

use crate::emit::{ShardedBundle, emit_sharded, emit_single};
use crate::hash::{bytes_blake3_0x01, seal_bundle};
use crate::parser::{parse_bundle, parse_shard_set};
use crate::schema::{CbirBundle, CbirParseDiagnostic, IrLayout};
use crate::v2::{
    BundleMode, DevIrDocument, DevLoadOptions, DevPackage, DevState, STATE_ENTRY_NAME,
    ToBundleOptions, emit_dev, emit_dev_sharded, is_v2_text, load_dev_text, state_path_for_file,
    to_bundle,
};

pub const PACKAGE_FORMAT_VERSION: u32 = 1;
pub const PACKAGE_MANIFEST_NAME: &str = "cbir-package.toml";
pub const DEFAULT_SINGLE_ENTRY: &str = "bundle.cbir.md";
pub const DEFAULT_SHARDED_ENTRY: &str = "index.cbir.toml";
pub const DEFAULT_EMBEDDED_ORACLE: &str = "oracle.cbir.oracle";
pub const DEFAULT_EMBEDDED_BASE: &str = "base.cbir-base";

pub const MAX_ZIP_ENTRIES: usize = 4096;
pub const MAX_ZIP_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
pub const MAX_ZIP_DECOMPRESSION_RATIO: u64 = 100;
const RATIO_CHECK_MIN_BYTES: u64 = 1024 * 1024; // 1 MiB

#[derive(Debug, Error)]
pub enum PackageError {
    #[error("package security violation: {0}")]
    Security(String),
    #[error("invalid package manifest: {0}")]
    InvalidManifest(String),
    #[error("IR parse failed ({} diagnostic(s))", .0.len())]
    Parse(Vec<CbirParseDiagnostic>),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl PackageError {
    pub fn format_diagnostics(&self) -> String {
        match self {
            Self::Parse(diags) => diags
                .iter()
                .take(32)
                .map(|d| {
                    format!(
                        "{}:{}:{} {} {} ({})",
                        d.file, d.line, d.column, d.code, d.message, d.hint
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
            other => other.to_string(),
        }
    }
}

/// Detected container format on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrSourceKind {
    SingleFile(PathBuf),
    ShardedDir { dir: PathBuf, index_path: PathBuf },
    UnpackedSingleDir { dir: PathBuf, bundle_path: PathBuf },
    ZipArchive(PathBuf),
}

/// Manifest stored in `cbir-package.toml` inside `.cbir.zip` archives and sharded/unpacked directories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageManifest {
    pub format_version: u32,
    pub layout: IrLayout,
    pub entry: String,
    pub bundle_root_blake3: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle_lock_blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_blake3: Option<String>,
    /// `cbir.v2` when the entry is a hashless v2 document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Name of the `.cbir-state` sidecar inside the package (v2 only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_file: Option<String>,
}

/// Loaded `cbir.v1` package with resolved sidecars.
#[derive(Debug, Clone)]
pub struct IrPackage {
    pub source: IrSourceKind,
    pub layout: IrLayout,
    pub bundle: CbirBundle,
    pub manifest: Option<PackageManifest>,
    /// Raw bytes of embedded `oracle.cbir.oracle` (when loaded from a `.cbir.zip`).
    pub embedded_oracle: Option<Vec<u8>>,
    /// Path on disk to an auto-discovered oracle sidecar (when loaded from a directory).
    pub oracle_path: Option<PathBuf>,
    /// Raw bytes of embedded `base.cbir-base` (when loaded from a `.cbir.zip`).
    pub embedded_base: Option<Vec<u8>>,
    /// Path on disk to an auto-discovered baseline sidecar (when loaded from a directory).
    pub base_path: Option<PathBuf>,
    /// Present when the package holds a `cbir.v2` document (the editable dev/sealed form).
    pub dev: Option<Box<DevPackage>>,
}

/// Check if a path is a ZIP archive by extension (`.zip` / `.cbir.zip`) or ZIP magic bytes (`PK\x03\x04`).
pub fn is_zip_path(path: &Path) -> bool {
    if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
    {
        return true;
    }
    if let Ok(mut f) = File::open(path) {
        let mut magic = [0u8; 4];
        if f.read_exact(&mut magic).is_ok() {
            return magic == [0x50, 0x4B, 0x03, 0x04] || magic == [0x50, 0x4B, 0x05, 0x06];
        }
    }
    false
}

/// Validate that a relative archive/shard path cannot escape its root.
pub fn validate_archive_entry_path(name: &str) -> Result<(), PackageError> {
    if name.is_empty() {
        return Err(PackageError::Security("empty archive entry name".into()));
    }
    if name.contains('\0') {
        return Err(PackageError::Security(format!(
            "archive entry contains NUL byte: {name:?}"
        )));
    }
    if name.contains('\\') {
        return Err(PackageError::Security(format!(
            "archive entry contains backslash: `{name}`"
        )));
    }
    if name.starts_with('/') {
        return Err(PackageError::Security(format!(
            "archive entry is absolute: `{name}`"
        )));
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(PackageError::Security(format!(
            "archive entry has Windows drive prefix: `{name}`"
        )));
    }
    for seg in name.split('/') {
        if seg == ".." || seg == "." {
            return Err(PackageError::Security(format!(
                "archive entry contains path traversal segment `{seg}`: `{name}`"
            )));
        }
    }
    Ok(())
}

fn check_not_symlink(path: &Path) -> Result<(), PackageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PackageError::Security(format!(
                    "symlink refused in bundle path: `{}`",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(PackageError::Io(e)),
    }
}

/// Write bytes atomically to `dest` via a sibling temporary file + rename.
pub fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<(), PackageError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file_name = dest
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bundle".to_owned());
    let tmp = dest.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    let mut f = File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(PackageError::Io(e));
    }
    Ok(())
}

/// Verify that a bundle's content matches its declared `bundle_root_blake3` (`0x0C`) and optional manifest.
pub fn verify_bundle_root_seal(
    bundle: &CbirBundle,
    manifest: Option<&PackageManifest>,
) -> Result<(), PackageError> {
    let declared = &bundle.header.bundle_root_blake3;
    let mut recomputed = bundle.clone();
    seal_bundle(&mut recomputed);
    let actual = &recomputed.header.bundle_root_blake3;

    if !declared.is_empty() && declared != actual {
        return Err(PackageError::Security(format!(
            "bundle_root (0x0C) mismatch: declared `{declared}` != computed `{actual}` (bundle or layer file was tampered)"
        )));
    }
    if let Some(m) = manifest {
        if !m.bundle_root_blake3.is_empty() && &m.bundle_root_blake3 != actual {
            return Err(PackageError::Security(format!(
                "manifest bundle_root (0x0C) mismatch: manifest `{}` != computed `{actual}`",
                m.bundle_root_blake3
            )));
        }
        if let Some(ref ml) = m.oracle_lock_blake3 {
            if !ml.is_empty() && ml != &recomputed.oracle.oracle_lock_blake3 {
                return Err(PackageError::Security(format!(
                    "manifest oracle_lock (0x0B) mismatch: manifest `{ml}` != bundle `{}`",
                    recomputed.oracle.oracle_lock_blake3
                )));
            }
        }
    }
    Ok(())
}

fn fixed_zip_options(method: CompressionMethod) -> SimpleFileOptions {
    SimpleFileOptions::default()
        .compression_method(method)
        .unix_permissions(0o644)
        .last_modified_time(
            DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0)
                .expect("1980-01-01 00:00:00 is a valid DOS datetime"),
        )
}

impl IrPackage {
    /// Detect the container kind for `path`.
    pub fn detect_source(path: &Path) -> Result<IrSourceKind, PackageError> {
        check_not_symlink(path)?;
        if path.is_dir() {
            let index_path = path.join(DEFAULT_SHARDED_ENTRY);
            if index_path.exists() {
                return Ok(IrSourceKind::ShardedDir {
                    dir: path.to_path_buf(),
                    index_path,
                });
            }
            let bundle_path = path.join(DEFAULT_SINGLE_ENTRY);
            if bundle_path.exists() {
                return Ok(IrSourceKind::UnpackedSingleDir {
                    dir: path.to_path_buf(),
                    bundle_path,
                });
            }
            return Err(PackageError::InvalidManifest(format!(
                "directory `{}` contains neither `{DEFAULT_SHARDED_ENTRY}` nor `{DEFAULT_SINGLE_ENTRY}`",
                path.display()
            )));
        }
        if path.file_name().is_some_and(|n| n == DEFAULT_SHARDED_ENTRY) {
            let dir = path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            return Ok(IrSourceKind::ShardedDir {
                dir,
                index_path: path.to_path_buf(),
            });
        }
        if path.file_name().is_some_and(|n| n == PACKAGE_MANIFEST_NAME) {
            let dir = path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            return Self::detect_source(&dir);
        }
        if is_zip_path(path) {
            return Ok(IrSourceKind::ZipArchive(path.to_path_buf()));
        }
        Ok(IrSourceKind::SingleFile(path.to_path_buf()))
    }

    /// Strict load: enforces all ZIP/directory security checks and verifies `0x0C` / `0x0B` / `0x01` seals.
    pub fn load(path: &Path) -> Result<Self, PackageError> {
        Self::load_with_options(path, true)
    }

    /// Load for edit/diff/apply/pack workflows: enforces all ZIP/directory security checks and
    /// verifies `0x0C` for `.cbir.zip` archives, while allowing locally edited `.cbir.md` files
    /// or unpacked directories whose `0x0C` seal has not been recomputed yet.
    pub fn load_for_edit(path: &Path) -> Result<Self, PackageError> {
        Self::load_with_options(path, false)
    }

    pub fn load_with_options(path: &Path, verify_local_seal: bool) -> Result<Self, PackageError> {
        Self::load_with_dev_options(
            path,
            verify_local_seal,
            DevLoadOptions {
                verify_sealed: true,
                allow_confirm: false,
            },
        )
    }

    /// Like [`Self::load_with_options`], with control over how `cbir.v2` documents are verified.
    /// Sealed `cbir.v2` documents are always verified unless `dev.verify_sealed` is false.
    pub fn load_with_dev_options(
        path: &Path,
        verify_local_seal: bool,
        dev: DevLoadOptions,
    ) -> Result<Self, PackageError> {
        let source = Self::detect_source(path)?;
        match &source {
            IrSourceKind::SingleFile(p) => {
                check_not_symlink(p)?;
                let display = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "bundle.cbir.md".to_owned());
                let text = fs::read_to_string(p)?;
                if is_v2_text(&text) {
                    let sp = state_path_for_file(p);
                    let state_json = read_optional_text(&sp)?;
                    let (bundle, dp) =
                        load_dev_text(&text, &display, state_json.as_deref(), Some(sp), dev)?;
                    return Ok(Self {
                        source,
                        layout: IrLayout::Single,
                        bundle,
                        manifest: None,
                        embedded_oracle: None,
                        oracle_path: None,
                        embedded_base: None,
                        base_path: None,
                        dev: Some(Box::new(dp)),
                    });
                }
                let bundle = parse_bundle(&text, &display).map_err(PackageError::Parse)?;
                if verify_local_seal {
                    verify_bundle_root_seal(&bundle, None)?;
                }
                Ok(Self {
                    source,
                    layout: IrLayout::Single,
                    bundle,
                    manifest: None,
                    embedded_oracle: None,
                    oracle_path: None,
                    embedded_base: None,
                    base_path: None,
                    dev: None,
                })
            }
            IrSourceKind::UnpackedSingleDir { dir, bundle_path } => {
                check_not_symlink(bundle_path)?;
                let manifest = load_optional_dir_manifest(dir)?;
                let text = fs::read_to_string(bundle_path)?;
                if is_v2_text(&text) {
                    let sp = dir.join(STATE_ENTRY_NAME);
                    let state_json = read_optional_text(&sp)?;
                    let (bundle, dp) = load_dev_text(
                        &text,
                        DEFAULT_SINGLE_ENTRY,
                        state_json.as_deref(),
                        Some(sp),
                        dev,
                    )?;
                    if verify_local_seal && dp.doc.mode == BundleMode::Sealed {
                        verify_bundle_root_seal(&bundle, manifest.as_ref())?;
                    }
                    let (oracle_path, base_path) =
                        discover_dir_sidecars(dir, manifest.as_ref(), verify_local_seal)?;
                    return Ok(Self {
                        source,
                        layout: IrLayout::Single,
                        bundle,
                        manifest,
                        embedded_oracle: None,
                        oracle_path,
                        embedded_base: None,
                        base_path,
                        dev: Some(Box::new(dp)),
                    });
                }
                let bundle =
                    parse_bundle(&text, DEFAULT_SINGLE_ENTRY).map_err(PackageError::Parse)?;
                if verify_local_seal {
                    verify_bundle_root_seal(&bundle, manifest.as_ref())?;
                }
                let (oracle_path, base_path) =
                    discover_dir_sidecars(dir, manifest.as_ref(), verify_local_seal)?;
                Ok(Self {
                    source,
                    layout: IrLayout::Single,
                    bundle,
                    manifest,
                    embedded_oracle: None,
                    oracle_path,
                    embedded_base: None,
                    base_path,
                    dev: None,
                })
            }
            IrSourceKind::ShardedDir { dir, index_path } => {
                check_not_symlink(index_path)?;
                let manifest = load_optional_dir_manifest(dir)?;
                let index_text = fs::read_to_string(index_path)?;
                let shard_paths = extract_index_shard_paths(&index_text)?;
                let mut shards = Vec::with_capacity(shard_paths.len());
                for rel in shard_paths {
                    validate_archive_entry_path(&rel)?;
                    let full = dir.join(&rel);
                    check_not_symlink(&full)?;
                    if let Some(parent) = full.parent() {
                        check_not_symlink(parent)?;
                    }
                    let text = fs::read_to_string(&full)?;
                    shards.push((rel, text));
                }
                if index_is_v2(&index_text) {
                    let text: String = shards.iter().map(|(_, t)| t.as_str()).collect();
                    let sp = dir.join(STATE_ENTRY_NAME);
                    let state_json = read_optional_text(&sp)?;
                    let (bundle, mut dp) = load_dev_text(
                        &text,
                        DEFAULT_SHARDED_ENTRY,
                        state_json.as_deref(),
                        Some(sp),
                        dev,
                    )?;
                    dp.text = text;
                    if verify_local_seal && dp.doc.mode == BundleMode::Sealed {
                        verify_bundle_root_seal(&bundle, manifest.as_ref())?;
                    }
                    let (oracle_path, base_path) =
                        discover_dir_sidecars(dir, manifest.as_ref(), verify_local_seal)?;
                    return Ok(Self {
                        source,
                        layout: IrLayout::Sharded,
                        bundle,
                        manifest,
                        embedded_oracle: None,
                        oracle_path,
                        embedded_base: None,
                        base_path,
                        dev: Some(Box::new(dp)),
                    });
                }
                let bundle = parse_shard_set(&index_text, &shards, DEFAULT_SHARDED_ENTRY)
                    .map_err(PackageError::Parse)?;
                if verify_local_seal {
                    verify_bundle_root_seal(&bundle, manifest.as_ref())?;
                }
                let (oracle_path, base_path) =
                    discover_dir_sidecars(dir, manifest.as_ref(), verify_local_seal)?;
                Ok(Self {
                    source,
                    layout: IrLayout::Sharded,
                    bundle,
                    manifest,
                    embedded_oracle: None,
                    oracle_path,
                    embedded_base: None,
                    base_path,
                    dev: None,
                })
            }
            IrSourceKind::ZipArchive(zip_path) => Self::load_zip(zip_path, dev),
        }
    }

    fn load_zip(zip_path: &Path, dev_opts: DevLoadOptions) -> Result<Self, PackageError> {
        check_not_symlink(zip_path)?;
        let raw_bytes = fs::read(zip_path)?;
        let cursor = Cursor::new(raw_bytes);
        let mut archive = ZipArchive::new(cursor)
            .map_err(|e| PackageError::Security(format!("invalid or corrupt ZIP archive: {e}")))?;

        if archive.len() > MAX_ZIP_ENTRIES {
            return Err(PackageError::Security(format!(
                "ZIP archive has {} entries, exceeding limit of {MAX_ZIP_ENTRIES}",
                archive.len()
            )));
        }

        let mut seen = HashSet::new();
        let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut total_uncompressed: u64 = 0;

        for i in 0..archive.len() {
            let entry = archive.by_index(i).map_err(|e| {
                PackageError::Security(format!("failed reading ZIP entry #{i}: {e}"))
            })?;
            let name = entry.name().to_owned();
            if entry.is_dir() {
                let trimmed = name.trim_end_matches('/');
                if !trimmed.is_empty() {
                    validate_archive_entry_path(trimmed)?;
                }
                continue;
            }
            validate_archive_entry_path(&name)?;
            if !seen.insert(name.clone()) {
                return Err(PackageError::Security(format!(
                    "duplicate ZIP entry `{name}`"
                )));
            }
            if let Some(mode) = entry.unix_mode() {
                if (mode & 0o170000) == 0o120000 {
                    return Err(PackageError::Security(format!(
                        "symlink entry refused in ZIP archive: `{name}`"
                    )));
                }
            }
            let declared_size = entry.size();
            let compressed_size = entry.compressed_size();
            if declared_size > RATIO_CHECK_MIN_BYTES
                && compressed_size > 0
                && declared_size / compressed_size > MAX_ZIP_DECOMPRESSION_RATIO
            {
                return Err(PackageError::Security(format!(
                    "zip-bomb decompression ratio exceeded for `{name}` ({declared_size} / {compressed_size})"
                )));
            }
            let remaining = MAX_ZIP_UNCOMPRESSED_BYTES.saturating_sub(total_uncompressed);
            let mut buf = Vec::new();
            let mut limited = entry.take(remaining + 1);
            limited.read_to_end(&mut buf)?;
            if (buf.len() as u64) > remaining {
                return Err(PackageError::Security(format!(
                    "ZIP archive exceeds maximum uncompressed size of {MAX_ZIP_UNCOMPRESSED_BYTES} bytes"
                )));
            }
            if (buf.len() as u64) > RATIO_CHECK_MIN_BYTES
                && compressed_size > 0
                && (buf.len() as u64) / compressed_size > MAX_ZIP_DECOMPRESSION_RATIO
            {
                return Err(PackageError::Security(format!(
                    "zip-bomb actual decompression ratio exceeded for `{name}`"
                )));
            }
            total_uncompressed += buf.len() as u64;
            entries.insert(name, buf);
        }

        let manifest_bytes = entries.get(PACKAGE_MANIFEST_NAME).ok_or_else(|| {
            PackageError::InvalidManifest(format!(
                "ZIP archive is missing `{PACKAGE_MANIFEST_NAME}`"
            ))
        })?;
        let manifest_str = std::str::from_utf8(manifest_bytes).map_err(|e| {
            PackageError::InvalidManifest(format!("{PACKAGE_MANIFEST_NAME} is not UTF-8: {e}"))
        })?;
        let manifest: PackageManifest = toml::from_str(manifest_str).map_err(|e| {
            PackageError::InvalidManifest(format!("invalid {PACKAGE_MANIFEST_NAME}: {e}"))
        })?;
        if manifest.format_version != PACKAGE_FORMAT_VERSION {
            return Err(PackageError::InvalidManifest(format!(
                "unsupported package format_version `{}` (expected `{PACKAGE_FORMAT_VERSION}`)",
                manifest.format_version
            )));
        }

        let is_v2 = manifest.schema.as_deref() == Some("cbir.v2");
        let (bundle, dev) = if is_v2 {
            let text = match manifest.layout {
                IrLayout::Single => {
                    let b = entries.get(&manifest.entry).ok_or_else(|| {
                        PackageError::InvalidManifest(format!(
                            "ZIP archive is missing entry `{}`",
                            manifest.entry
                        ))
                    })?;
                    String::from_utf8(b.clone()).map_err(|e| {
                        PackageError::InvalidManifest(format!(
                            "entry `{}` is not valid UTF-8: {e}",
                            manifest.entry
                        ))
                    })?
                }
                IrLayout::Sharded => {
                    let idx_bytes = entries.get(&manifest.entry).ok_or_else(|| {
                        PackageError::InvalidManifest(format!(
                            "ZIP archive is missing sharded index `{}`",
                            manifest.entry
                        ))
                    })?;
                    let idx_text = std::str::from_utf8(idx_bytes).map_err(|e| {
                        PackageError::InvalidManifest(format!("index is not valid UTF-8: {e}"))
                    })?;
                    let mut all = String::new();
                    for rel in extract_index_shard_paths(idx_text)? {
                        validate_archive_entry_path(&rel)?;
                        let sb = entries.get(&rel).ok_or_else(|| {
                            PackageError::InvalidManifest(format!(
                                "ZIP archive is missing shard `{rel}`"
                            ))
                        })?;
                        all.push_str(std::str::from_utf8(sb).map_err(|e| {
                            PackageError::InvalidManifest(format!(
                                "shard `{rel}` is not UTF-8: {e}"
                            ))
                        })?);
                    }
                    all
                }
            };
            let state_name = manifest
                .state_file
                .clone()
                .unwrap_or_else(|| STATE_ENTRY_NAME.to_owned());
            validate_archive_entry_path(&state_name)?;
            let state_json = match entries.get(&state_name) {
                Some(b) => Some(String::from_utf8(b.clone()).map_err(|e| {
                    PackageError::InvalidManifest(format!("`{state_name}` is not UTF-8: {e}"))
                })?),
                None => None,
            };
            let (b, dp) = load_dev_text(
                &text,
                &manifest.entry,
                state_json.as_deref(),
                None,
                dev_opts,
            )?;
            (b, Some(Box::new(dp)))
        } else {
            let bundle = match manifest.layout {
                IrLayout::Single => {
                    let b = entries.get(&manifest.entry).ok_or_else(|| {
                        PackageError::InvalidManifest(format!(
                            "ZIP archive is missing entry `{}`",
                            manifest.entry
                        ))
                    })?;
                    let text = std::str::from_utf8(b).map_err(|e| {
                        PackageError::InvalidManifest(format!(
                            "entry `{}` is not valid UTF-8: {e}",
                            manifest.entry
                        ))
                    })?;
                    parse_bundle(text, &manifest.entry).map_err(PackageError::Parse)?
                }
                IrLayout::Sharded => {
                    let idx_bytes = entries.get(&manifest.entry).ok_or_else(|| {
                        PackageError::InvalidManifest(format!(
                            "ZIP archive is missing sharded index `{}`",
                            manifest.entry
                        ))
                    })?;
                    let idx_text = std::str::from_utf8(idx_bytes).map_err(|e| {
                        PackageError::InvalidManifest(format!(
                            "index `{}` is not valid UTF-8: {e}",
                            manifest.entry
                        ))
                    })?;
                    let shard_paths = extract_index_shard_paths(idx_text)?;
                    let mut shards = Vec::with_capacity(shard_paths.len());
                    for rel in shard_paths {
                        validate_archive_entry_path(&rel)?;
                        let sb = entries.get(&rel).ok_or_else(|| {
                            PackageError::InvalidManifest(format!(
                                "ZIP archive is missing shard `{rel}`"
                            ))
                        })?;
                        let st = std::str::from_utf8(sb).map_err(|e| {
                            PackageError::InvalidManifest(format!(
                                "shard `{rel}` is not UTF-8: {e}"
                            ))
                        })?;
                        shards.push((rel, st.to_owned()));
                    }
                    parse_shard_set(idx_text, &shards, &manifest.entry)
                        .map_err(PackageError::Parse)?
                }
            };
            (bundle, None)
        };

        // Fail-closed 0x0C & manifest 0x0B verification.
        verify_bundle_root_seal(&bundle, Some(&manifest))?;

        let embedded_oracle = if let Some(ref ofile) = manifest.oracle_file {
            validate_archive_entry_path(ofile)?;
            Some(
                entries
                    .get(ofile)
                    .ok_or_else(|| {
                        PackageError::InvalidManifest(format!(
                            "manifest references oracle `{ofile}` which is missing from ZIP"
                        ))
                    })?
                    .clone(),
            )
        } else {
            entries.get(DEFAULT_EMBEDDED_ORACLE).cloned()
        };

        let embedded_base = if let Some(ref bfile) = manifest.base_file {
            validate_archive_entry_path(bfile)?;
            let data = entries
                .get(bfile)
                .ok_or_else(|| {
                    PackageError::InvalidManifest(format!(
                        "manifest references base `{bfile}` which is missing from ZIP"
                    ))
                })?
                .clone();
            if let Some(ref expected) = manifest.base_blake3 {
                let actual = bytes_blake3_0x01(&data);
                if &actual != expected {
                    return Err(PackageError::Security(format!(
                        "embedded base `{bfile}` BLAKE3 (0x01) mismatch: expected `{expected}`, got `{actual}`"
                    )));
                }
            }
            Some(data)
        } else {
            entries.get(DEFAULT_EMBEDDED_BASE).cloned()
        };

        Ok(Self {
            source: IrSourceKind::ZipArchive(zip_path.to_path_buf()),
            layout: manifest.layout,
            bundle,
            manifest: Some(manifest),
            embedded_oracle,
            oracle_path: None,
            embedded_base,
            base_path: None,
            dev,
        })
    }

    /// Deterministically pack a sealed `CbirBundle` (plus optional oracle/base sidecars) into a `.cbir.zip` archive.
    pub fn write_zip(
        bundle: &CbirBundle,
        dest: &Path,
        internal_layout: IrLayout,
        oracle_bytes: Option<&[u8]>,
        base_bytes: Option<&[u8]>,
    ) -> Result<PackageManifest, PackageError> {
        // the embedded sidecar holds the oracle files; the shards do not repeat them
        let mut sealed = if oracle_bytes.is_some() {
            crate::emit::without_inline_oracle(bundle)
        } else {
            bundle.clone()
        };
        seal_bundle(&mut sealed);

        let mut files: BTreeMap<String, (Vec<u8>, CompressionMethod)> = BTreeMap::new();
        let entry = match internal_layout {
            IrLayout::Single => {
                let text = emit_single(&sealed);
                files.insert(
                    DEFAULT_SINGLE_ENTRY.to_owned(),
                    (text.into_bytes(), CompressionMethod::Deflated),
                );
                DEFAULT_SINGLE_ENTRY.to_owned()
            }
            IrLayout::Sharded => {
                let sb = emit_sharded(&sealed);
                files.insert(
                    DEFAULT_SHARDED_ENTRY.to_owned(),
                    (sb.index_toml.into_bytes(), CompressionMethod::Deflated),
                );
                for (rel, content) in sb.shards {
                    validate_archive_entry_path(&rel)?;
                    files.insert(rel, (content.into_bytes(), CompressionMethod::Deflated));
                }
                DEFAULT_SHARDED_ENTRY.to_owned()
            }
        };

        let (oracle_file, oracle_lock_blake3) = if let Some(ob) = oracle_bytes {
            files.insert(
                DEFAULT_EMBEDDED_ORACLE.to_owned(),
                (ob.to_vec(), CompressionMethod::Deflated),
            );
            (
                Some(DEFAULT_EMBEDDED_ORACLE.to_owned()),
                Some(sealed.oracle.oracle_lock_blake3.clone()),
            )
        } else {
            (None, None)
        };

        let (base_file, base_blake3) = if let Some(bb) = base_bytes {
            let h = bytes_blake3_0x01(bb);
            files.insert(
                DEFAULT_EMBEDDED_BASE.to_owned(),
                (bb.to_vec(), CompressionMethod::Stored),
            );
            (Some(DEFAULT_EMBEDDED_BASE.to_owned()), Some(h))
        } else {
            (None, None)
        };

        let manifest = PackageManifest {
            format_version: PACKAGE_FORMAT_VERSION,
            layout: internal_layout,
            entry,
            bundle_root_blake3: sealed.header.bundle_root_blake3.clone(),
            oracle_file,
            oracle_lock_blake3,
            base_file,
            base_blake3,
            schema: None,
            state_file: None,
        };
        let manifest_toml = format!(
            "{}\n",
            toml::to_string(&manifest)
                .map_err(|e| PackageError::InvalidManifest(e.to_string()))?
                .trim_end_matches('\n')
        );
        files.insert(
            PACKAGE_MANIFEST_NAME.to_owned(),
            (manifest_toml.into_bytes(), CompressionMethod::Deflated),
        );

        zip_files(&files, dest)?;
        Ok(manifest)
    }

    /// Write a sharded bundle directory along with its `cbir-package.toml` manifest.
    pub fn write_sharded_dir(
        bundle: &CbirBundle,
        dest: &Path,
        oracle_file: Option<String>,
        base_file: Option<String>,
        base_blake3: Option<String>,
    ) -> Result<(ShardedBundle, PackageManifest), PackageError> {
        let mut sealed = if oracle_file.is_some() {
            crate::emit::without_inline_oracle(bundle)
        } else {
            bundle.clone()
        };
        seal_bundle(&mut sealed);
        let sb = emit_sharded(&sealed);

        fs::create_dir_all(dest)?;
        write_atomic(&dest.join(DEFAULT_SHARDED_ENTRY), sb.index_toml.as_bytes())?;
        for (rel, content) in &sb.shards {
            validate_archive_entry_path(rel)?;
            write_atomic(&dest.join(rel), content.as_bytes())?;
        }

        let oracle_lock_blake3 = oracle_file
            .as_ref()
            .map(|_| sealed.oracle.oracle_lock_blake3.clone());
        let manifest = PackageManifest {
            format_version: PACKAGE_FORMAT_VERSION,
            layout: IrLayout::Sharded,
            entry: DEFAULT_SHARDED_ENTRY.to_owned(),
            bundle_root_blake3: sealed.header.bundle_root_blake3.clone(),
            oracle_file,
            oracle_lock_blake3,
            base_file,
            base_blake3,
            schema: None,
            state_file: None,
        };
        let manifest_toml = format!(
            "{}\n",
            toml::to_string(&manifest)
                .map_err(|e| PackageError::InvalidManifest(e.to_string()))?
                .trim_end_matches('\n')
        );
        write_atomic(&dest.join(PACKAGE_MANIFEST_NAME), manifest_toml.as_bytes())?;
        Ok((sb, manifest))
    }

    /// Write a `cbir.v2` document as a single file plus its `.cbir-state` sidecar.
    pub fn write_dev_file(
        doc: &DevIrDocument,
        state: Option<&DevState>,
        dest: &Path,
    ) -> Result<(), PackageError> {
        write_atomic(dest, emit_dev(doc).as_bytes())?;
        if let Some(st) = state {
            write_atomic(&state_path_for_file(dest), st.to_json().as_bytes())?;
        }
        Ok(())
    }

    /// Deterministic `.cbir.zip` holding a `cbir.v2` document (plus optional state/oracle/base).
    pub fn write_dev_zip(
        doc: &DevIrDocument,
        state: Option<&DevState>,
        dest: &Path,
        internal_layout: IrLayout,
        oracle_bytes: Option<&[u8]>,
        base_bytes: Option<&[u8]>,
    ) -> Result<PackageManifest, PackageError> {
        let bundle = dev_document_bundle(doc, state);
        let mut files: BTreeMap<String, (Vec<u8>, CompressionMethod)> = BTreeMap::new();
        let entry = match internal_layout {
            IrLayout::Single => {
                files.insert(
                    DEFAULT_SINGLE_ENTRY.to_owned(),
                    (emit_dev(doc).into_bytes(), CompressionMethod::Deflated),
                );
                DEFAULT_SINGLE_ENTRY.to_owned()
            }
            IrLayout::Sharded => {
                let sh = emit_dev_sharded(doc);
                files.insert(
                    DEFAULT_SHARDED_ENTRY.to_owned(),
                    (sh.index_toml.into_bytes(), CompressionMethod::Deflated),
                );
                for (rel, text) in sh.shards {
                    validate_archive_entry_path(&rel)?;
                    files.insert(rel, (text.into_bytes(), CompressionMethod::Deflated));
                }
                DEFAULT_SHARDED_ENTRY.to_owned()
            }
        };
        let state_file = state.map(|st| {
            files.insert(
                STATE_ENTRY_NAME.to_owned(),
                (st.to_json().into_bytes(), CompressionMethod::Deflated),
            );
            STATE_ENTRY_NAME.to_owned()
        });
        let (oracle_file, oracle_lock_blake3) = match oracle_bytes {
            Some(ob) => {
                files.insert(
                    DEFAULT_EMBEDDED_ORACLE.to_owned(),
                    (ob.to_vec(), CompressionMethod::Deflated),
                );
                (
                    Some(DEFAULT_EMBEDDED_ORACLE.to_owned()),
                    Some(bundle.oracle.oracle_lock_blake3.clone()),
                )
            }
            None => (None, None),
        };
        let (base_file, base_blake3) = match base_bytes {
            Some(bb) => {
                files.insert(
                    DEFAULT_EMBEDDED_BASE.to_owned(),
                    (bb.to_vec(), CompressionMethod::Stored),
                );
                (
                    Some(DEFAULT_EMBEDDED_BASE.to_owned()),
                    Some(bytes_blake3_0x01(bb)),
                )
            }
            None => (None, None),
        };
        let manifest = PackageManifest {
            format_version: PACKAGE_FORMAT_VERSION,
            layout: internal_layout,
            entry,
            bundle_root_blake3: bundle.header.bundle_root_blake3.clone(),
            oracle_file,
            oracle_lock_blake3,
            base_file,
            base_blake3,
            schema: Some("cbir.v2".to_owned()),
            state_file,
        };
        files.insert(
            PACKAGE_MANIFEST_NAME.to_owned(),
            (
                manifest_toml(&manifest)?.into_bytes(),
                CompressionMethod::Deflated,
            ),
        );
        zip_files(&files, dest)?;
        Ok(manifest)
    }

    /// Write a `cbir.v2` document as a directory (`bundle.cbir.md` or sharded) with its manifest and state.
    pub fn write_dev_dir(
        doc: &DevIrDocument,
        state: Option<&DevState>,
        dest: &Path,
        layout: IrLayout,
        oracle_file: Option<String>,
        base_file: Option<String>,
        base_blake3: Option<String>,
    ) -> Result<PackageManifest, PackageError> {
        let bundle = dev_document_bundle(doc, state);
        fs::create_dir_all(dest)?;
        let entry = match layout {
            IrLayout::Single => {
                write_atomic(&dest.join(DEFAULT_SINGLE_ENTRY), emit_dev(doc).as_bytes())?;
                DEFAULT_SINGLE_ENTRY.to_owned()
            }
            IrLayout::Sharded => {
                let sh = emit_dev_sharded(doc);
                write_atomic(&dest.join(DEFAULT_SHARDED_ENTRY), sh.index_toml.as_bytes())?;
                for (rel, text) in &sh.shards {
                    validate_archive_entry_path(rel)?;
                    write_atomic(&dest.join(rel), text.as_bytes())?;
                }
                DEFAULT_SHARDED_ENTRY.to_owned()
            }
        };
        let state_file = match state {
            Some(st) => {
                write_atomic(&dest.join(STATE_ENTRY_NAME), st.to_json().as_bytes())?;
                Some(STATE_ENTRY_NAME.to_owned())
            }
            None => None,
        };
        let oracle_lock_blake3 = oracle_file
            .as_ref()
            .map(|_| bundle.oracle.oracle_lock_blake3.clone());
        let manifest = PackageManifest {
            format_version: PACKAGE_FORMAT_VERSION,
            layout,
            entry,
            bundle_root_blake3: bundle.header.bundle_root_blake3.clone(),
            oracle_file,
            oracle_lock_blake3,
            base_file,
            base_blake3,
            schema: Some("cbir.v2".to_owned()),
            state_file,
        };
        write_atomic(
            &dest.join(PACKAGE_MANIFEST_NAME),
            manifest_toml(&manifest)?.as_bytes(),
        )?;
        Ok(manifest)
    }

    /// Write a `cbir.v2` document where `out` points: `.zip` archive, directory, or single file
    /// (plus its `.cbir-state` sidecar). Oracle/base bytes are embedded for zips and directories.
    pub fn write_dev_auto(
        doc: &DevIrDocument,
        state: Option<&DevState>,
        out: &Path,
        layout: IrLayout,
        oracle_bytes: Option<&[u8]>,
        base_bytes: Option<&[u8]>,
    ) -> Result<(), PackageError> {
        let name = out
            .file_name()
            .map(|s| s.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if name.ends_with(".zip") {
            Self::write_dev_zip(doc, state, out, layout, oracle_bytes, base_bytes)?;
        } else if out.is_dir() || (!name.ends_with(".md") && out.extension().is_none()) {
            Self::write_dev_dir(
                doc,
                state,
                out,
                layout,
                oracle_bytes.map(|_| DEFAULT_EMBEDDED_ORACLE.to_owned()),
                base_bytes.map(|_| DEFAULT_EMBEDDED_BASE.to_owned()),
                base_bytes.map(bytes_blake3_0x01),
            )?;
            if let Some(b) = oracle_bytes {
                write_atomic(&out.join(DEFAULT_EMBEDDED_ORACLE), b)?;
            }
            if let Some(b) = base_bytes {
                write_atomic(&out.join(DEFAULT_EMBEDDED_BASE), b)?;
            }
        } else {
            Self::write_dev_file(doc, state, out)?;
        }
        Ok(())
    }

    /// The v2 document inside a loaded package, if any.
    pub fn dev_doc(&self) -> Option<&DevIrDocument> {
        self.dev.as_deref().map(|d| &d.doc)
    }

    /// Extract and validate a `.cbir.zip` archive into an editable directory.
    pub fn unpack_zip(zip_path: &Path, out_dir: &Path) -> Result<Self, PackageError> {
        let pkg = Self::load_zip(
            zip_path,
            DevLoadOptions {
                verify_sealed: true,
                allow_confirm: true,
            },
        )?;
        fs::create_dir_all(out_dir)?;

        if let Some(dp) = pkg.dev.as_deref() {
            match pkg.layout {
                IrLayout::Single => {
                    write_atomic(
                        &out_dir.join(DEFAULT_SINGLE_ENTRY),
                        emit_dev(&dp.doc).as_bytes(),
                    )?;
                }
                IrLayout::Sharded => {
                    let sh = emit_dev_sharded(&dp.doc);
                    write_atomic(
                        &out_dir.join(DEFAULT_SHARDED_ENTRY),
                        sh.index_toml.as_bytes(),
                    )?;
                    for (rel, text) in &sh.shards {
                        write_atomic(&out_dir.join(rel), text.as_bytes())?;
                    }
                }
            }
            if let Some(st) = &dp.state {
                write_atomic(&out_dir.join(STATE_ENTRY_NAME), st.to_json().as_bytes())?;
            }
        } else {
            match pkg.layout {
                IrLayout::Single => {
                    let text = emit_single(&pkg.bundle);
                    write_atomic(&out_dir.join(DEFAULT_SINGLE_ENTRY), text.as_bytes())?;
                }
                IrLayout::Sharded => {
                    let sb = emit_sharded(&pkg.bundle);
                    write_atomic(
                        &out_dir.join(DEFAULT_SHARDED_ENTRY),
                        sb.index_toml.as_bytes(),
                    )?;
                    for (rel, content) in &sb.shards {
                        write_atomic(&out_dir.join(rel), content.as_bytes())?;
                    }
                }
            }
        }
        if let Some(ref ob) = pkg.embedded_oracle {
            let name = pkg
                .manifest
                .as_ref()
                .and_then(|m| m.oracle_file.as_deref())
                .unwrap_or(DEFAULT_EMBEDDED_ORACLE);
            write_atomic(&out_dir.join(name), ob)?;
        }
        if let Some(ref bb) = pkg.embedded_base {
            let name = pkg
                .manifest
                .as_ref()
                .and_then(|m| m.base_file.as_deref())
                .unwrap_or(DEFAULT_EMBEDDED_BASE);
            write_atomic(&out_dir.join(name), bb)?;
        }
        if let Some(ref manifest) = pkg.manifest {
            let manifest_toml = format!(
                "{}\n",
                toml::to_string(manifest)
                    .map_err(|e| PackageError::InvalidManifest(e.to_string()))?
                    .trim_end_matches('\n')
            );
            write_atomic(
                &out_dir.join(PACKAGE_MANIFEST_NAME),
                manifest_toml.as_bytes(),
            )?;
        }
        Ok(pkg)
    }
}

/// Deterministic zip of `files` (lexicographic order, fixed timestamps).
fn zip_files(
    files: &BTreeMap<String, (Vec<u8>, CompressionMethod)>,
    dest: &Path,
) -> Result<(), PackageError> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        for (name, (bytes, method)) in files {
            let opts = fixed_zip_options(*method);
            writer
                .start_file(name, opts)
                .map_err(|e| PackageError::Io(std::io::Error::other(e.to_string())))?;
            writer.write_all(bytes)?;
        }
        writer
            .finish()
            .map_err(|e| PackageError::Io(std::io::Error::other(e.to_string())))?;
    }
    write_atomic(dest, cursor.get_ref())
}

fn manifest_toml(m: &PackageManifest) -> Result<String, PackageError> {
    Ok(format!(
        "{}\n",
        toml::to_string(m)
            .map_err(|e| PackageError::InvalidManifest(e.to_string()))?
            .trim_end_matches('\n')
    ))
}

/// Compiler-facing bundle of a `cbir.v2` document (sealed hashes recomputed).
pub fn dev_document_bundle(doc: &DevIrDocument, state: Option<&DevState>) -> CbirBundle {
    let out = to_bundle(
        doc,
        &ToBundleOptions {
            state,
            baseline: None,
        },
    );
    let mut b = out.bundle;
    seal_bundle(&mut b);
    b
}

/// Sidecar (`.cbir-state`) JSON of a document sealed or snapshotted right now.
pub fn dev_state_for(doc: &DevIrDocument, base_blake3: Option<String>) -> DevState {
    let b = dev_document_bundle(doc, None);
    DevState::from_bundle(&b, doc.mode, base_blake3)
}

fn read_optional_text(p: &Path) -> Result<Option<String>, PackageError> {
    if !p.exists() {
        return Ok(None);
    }
    check_not_symlink(p)?;
    Ok(Some(fs::read_to_string(p)?))
}

/// `true` when a sharded index declares `schema_version = "cbir.v2"`.
fn index_is_v2(index_toml: &str) -> bool {
    index_toml
        .lines()
        .any(|l| l.trim().replace(' ', "") == "schema_version=\"cbir.v2\"")
}

fn load_optional_dir_manifest(dir: &Path) -> Result<Option<PackageManifest>, PackageError> {
    let p = dir.join(PACKAGE_MANIFEST_NAME);
    if !p.exists() {
        return Ok(None);
    }
    check_not_symlink(&p)?;
    let raw = fs::read_to_string(&p)?;
    let m: PackageManifest = toml::from_str(&raw).map_err(|e| {
        PackageError::InvalidManifest(format!("invalid {PACKAGE_MANIFEST_NAME}: {e}"))
    })?;
    if m.format_version != PACKAGE_FORMAT_VERSION {
        return Err(PackageError::InvalidManifest(format!(
            "unsupported package format_version `{}`",
            m.format_version
        )));
    }
    Ok(Some(m))
}

fn resolve_dir_ref(dir: &Path, rel: &str) -> Result<PathBuf, PackageError> {
    if rel.contains('\0') || rel.starts_with('/') || rel.starts_with('\\') {
        return Err(PackageError::Security(format!(
            "manifest sidecar path `{rel}` must be relative"
        )));
    }
    let p = Path::new(rel);
    for c in p.components() {
        if matches!(c, Component::Prefix(_) | Component::RootDir) {
            return Err(PackageError::Security(format!(
                "manifest sidecar path `{rel}` must not be absolute"
            )));
        }
    }
    Ok(dir.join(p))
}

fn discover_dir_sidecars(
    dir: &Path,
    manifest: Option<&PackageManifest>,
    verify_base_hash: bool,
) -> Result<(Option<PathBuf>, Option<PathBuf>), PackageError> {
    let oracle_path = if let Some(ref ofile) = manifest.and_then(|m| m.oracle_file.clone()) {
        let p = resolve_dir_ref(dir, ofile)?;
        if p.exists() {
            check_not_symlink(&p)?;
            Some(p)
        } else {
            None
        }
    } else {
        let p = dir.join(DEFAULT_EMBEDDED_ORACLE);
        if p.exists() {
            check_not_symlink(&p)?;
            Some(p)
        } else {
            None
        }
    };

    let base_path = if let Some(ref bfile) = manifest.and_then(|m| m.base_file.clone()) {
        let p = resolve_dir_ref(dir, bfile)?;
        if p.exists() {
            check_not_symlink(&p)?;
            if verify_base_hash {
                if let Some(ref expected) = manifest.and_then(|m| m.base_blake3.clone()) {
                    let actual = bytes_blake3_0x01(&fs::read(&p)?);
                    if &actual != expected {
                        return Err(PackageError::Security(format!(
                            "baseline `{bfile}` BLAKE3 (0x01) mismatch: expected `{expected}`, got `{actual}`"
                        )));
                    }
                }
            }
            Some(p)
        } else {
            None
        }
    } else {
        let p = dir.join(DEFAULT_EMBEDDED_BASE);
        if p.exists() {
            check_not_symlink(&p)?;
            Some(p)
        } else {
            None
        }
    };

    Ok((oracle_path, base_path))
}

fn extract_index_shard_paths(index_toml: &str) -> Result<Vec<String>, PackageError> {
    #[derive(Deserialize)]
    struct IndexRefs {
        #[serde(default)]
        shards: Vec<ShardRef>,
    }
    #[derive(Deserialize)]
    struct ShardRef {
        path: String,
    }
    let idx: IndexRefs = toml::from_str(index_toml).map_err(|e| {
        PackageError::InvalidManifest(format!("invalid {DEFAULT_SHARDED_ENTRY}: {e}"))
    })?;
    Ok(idx.shards.into_iter().map(|s| s.path).collect())
}
