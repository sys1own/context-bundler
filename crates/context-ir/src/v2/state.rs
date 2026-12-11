//! `.cbir-state`: out-of-band commitments for hashless dev documents.
//!
//! The editable `cbir.v2` text carries no hashes. The state sidecar stores the baseline bundle root (`0x0C`), the
//! locked oracle commitment (`0x0B`) with per-file digests, manifest digests, per-unit interface/body commitments and
//! the reconcile profiles, so reconciliation and tamper checks work without inline hashes.

use serde::{Deserialize, Serialize};

use crate::hash::{qualname_of, seal_bundle};
use crate::schema::*;
use crate::v2::reconcile::{BaselineIndex, BaselineUnit, UnitProfile};
use crate::v2::schema::BundleMode;

pub const STATE_FORMAT_VERSION: u32 = 1;
pub const STATE_ENTRY_NAME: &str = ".cbir-state";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateOracleFile {
    pub path: String,
    pub blake3: String,
    pub bytes: u64,
    pub kind: String,
    pub append_to: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFile {
    pub path: String,
    pub blake3: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateModule {
    pub path: String,
    pub merkle: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateUnit {
    pub uid: String,
    pub module: String,
    pub name: String,
    pub iface: String,
    pub body: String,
    pub sig: String,
    #[serde(default)]
    pub calls: Vec<String>,
    #[serde(default)]
    pub tokens: Vec<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevState {
    pub format: u32,
    pub mode: String,
    pub bundle_root_blake3: String,
    pub oracle_lock_blake3: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_blake3: Option<String>,
    #[serde(default)]
    pub oracle_files: Vec<StateOracleFile>,
    #[serde(default)]
    pub manifests: Vec<StateFile>,
    #[serde(default)]
    pub modules: Vec<StateModule>,
    #[serde(default)]
    pub units: Vec<StateUnit>,
}

impl DevState {
    /// Record the commitments of a bundle (sealed in place on a clone).
    pub fn from_bundle(bundle: &CbirBundle, mode: BundleMode, base_blake3: Option<String>) -> Self {
        let mut b = bundle.clone();
        seal_bundle(&mut b);
        let idx = BaselineIndex::from_bundle(&b);
        Self {
            format: STATE_FORMAT_VERSION,
            mode: mode.as_str().to_owned(),
            bundle_root_blake3: b.header.bundle_root_blake3.clone(),
            oracle_lock_blake3: b.oracle.oracle_lock_blake3.clone(),
            base_blake3,
            oracle_files: b
                .oracle
                .test_files
                .iter()
                .map(|f| StateOracleFile {
                    path: f.rel_path.clone(),
                    blake3: f.blake3.clone(),
                    bytes: f.bytes,
                    kind: f.kind.clone(),
                    append_to: f.append_to.clone(),
                })
                .collect(),
            manifests: b
                .manifests
                .iter()
                .map(|m| StateFile {
                    path: m.rel_path.clone(),
                    blake3: m.content_blake3.clone(),
                })
                .collect(),
            modules: b
                .modules
                .iter()
                .map(|m| StateModule {
                    path: m.rel_path.clone(),
                    merkle: m.module_merkle_blake3.clone(),
                })
                .collect(),
            units: idx
                .units
                .into_iter()
                .map(|u| StateUnit {
                    uid: u.uid.0,
                    module: u.module,
                    name: u.name,
                    iface: u.iface,
                    body: u.body,
                    sig: u.profile.sig,
                    calls: u.profile.calls.into_iter().collect(),
                    tokens: u.profile.tokens.into_iter().collect(),
                })
                .collect(),
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default() + "\n"
    }

    pub fn from_json(text: &str) -> Result<Self, String> {
        let s: Self =
            serde_json::from_str(text).map_err(|e| format!("invalid {STATE_ENTRY_NAME}: {e}"))?;
        if s.format != STATE_FORMAT_VERSION {
            return Err(format!(
                "unsupported {STATE_ENTRY_NAME} format {}",
                s.format
            ));
        }
        Ok(s)
    }

    pub fn mode(&self) -> BundleMode {
        BundleMode::parse(&self.mode).unwrap_or(BundleMode::Dev)
    }

    pub fn baseline_index(&self) -> BaselineIndex {
        BaselineIndex {
            units: self
                .units
                .iter()
                .map(|u| BaselineUnit {
                    uid: UnitUid(u.uid.clone()),
                    module: u.module.clone(),
                    name: u.name.clone(),
                    iface: u.iface.clone(),
                    body: u.body.clone(),
                    profile: UnitProfile {
                        sig: u.sig.clone(),
                        calls: u.calls.iter().cloned().collect(),
                        tokens: u.tokens.iter().copied().collect(),
                    },
                })
                .collect(),
        }
    }

    /// Fill oracle digests / sizes for test files whose content lives in a sidecar, and the manifest-independent
    /// oracle lock expectations. Returns the locked `0x0B` commitment recorded at seal / pack time.
    pub fn apply_oracle_hints(&self, bundle: &mut CbirBundle) {
        for f in &mut bundle.oracle.test_files {
            if f.content.is_empty() {
                if let Some(h) = self.oracle_files.iter().find(|h| h.path == f.rel_path) {
                    f.blake3 = h.blake3.clone();
                    f.bytes = h.bytes;
                }
            }
        }
    }

    /// Fail-closed integrity check for sealed documents: recompute every commitment and compare.
    pub fn verify_sealed(&self, bundle: &CbirBundle) -> Result<(), String> {
        let mut b = bundle.clone();
        seal_bundle(&mut b);
        if b.oracle.oracle_lock_blake3 != self.oracle_lock_blake3 {
            return Err(format!(
                "oracle lock (0x0B) mismatch: sealed `{}` != computed `{}` (the locked oracle was altered)",
                self.oracle_lock_blake3, b.oracle.oracle_lock_blake3
            ));
        }
        if b.header.bundle_root_blake3 != self.bundle_root_blake3 {
            // locate the first diverging unit for a precise message
            let idx = BaselineIndex::from_bundle(&b);
            for u in &idx.units {
                match self.units.iter().find(|s| s.uid == u.uid.0) {
                    Some(s) if s.iface == u.iface && s.body == u.body => {}
                    Some(_) => {
                        return Err(format!(
                            "sealed unit `{}::{}` was modified after sealing (0x07/0x08 mismatch)",
                            u.module, u.name
                        ));
                    }
                    None => {
                        return Err(format!(
                            "unit `{}::{}` is not part of the sealed bundle",
                            u.module, u.name
                        ));
                    }
                }
            }
            return Err(format!(
                "bundle root (0x0C) mismatch: sealed `{}` != computed `{}`",
                self.bundle_root_blake3, b.header.bundle_root_blake3
            ));
        }
        Ok(())
    }
}

/// Display key of a unit inside a state index.
pub fn unit_key(module: &str, symbol: &str) -> String {
    format!("{module}::{}", qualname_of(symbol))
}
