//! Deterministic derivation of the `0x0A` boundary contract ledger from the Code-HIN graph, and the
//! reverse observation used by Gate 2 (all five `BoundaryLinker`s re-run over compiled files).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use context_ir::schema::*;

use crate::hin::{CodeHinGraph, HinNodeKind};

/// Identity key of a contract inside the ledger (the Code-HIN boundary endpoint id).
pub fn ledger_ids(l: &BoundaryContractLedger) -> BTreeSet<String> {
    let mut s = BTreeSet::new();
    for c in &l.http_sse_ws {
        s.insert(c.id.clone());
    }
    for c in &l.ffi {
        s.insert(c.id.clone());
    }
    for c in &l.rpc_sql {
        s.insert(c.id.clone());
    }
    for c in &l.env_vars {
        s.insert(c.id.clone());
    }
    for c in &l.cli_commands {
        s.insert(c.id.clone());
    }
    s
}

/// Endpoint ids observed in a freshly built graph (what Gate 2 compares against the ledger).
pub fn observed_endpoint_ids(hin: &CodeHinGraph) -> BTreeSet<String> {
    hin.nodes
        .iter()
        .filter(|n| n.kind == HinNodeKind::BoundaryEndpoint)
        .map(|n| n.id.clone())
        .collect()
}

/// Build the ledger. `uid_lookup(module_path, leaf_name)` resolves a producer symbol to a `UnitUid`.
/// Resolver from `(module_path, leaf_name)` to the producing unit and its argument names.
pub type UidLookup<'a> = dyn Fn(&str, &str) -> Option<(UnitUid, Vec<String>)> + 'a;

pub fn build_ledger(hin: &CodeHinGraph, uid_lookup: &UidLookup<'_>) -> BoundaryContractLedger {
    // endpoint idx -> (producers [(file, symbol_label)], consumers [file])
    let mut producers: HashMap<usize, Vec<(String, String)>> = HashMap::new();
    let mut consumers: HashMap<usize, BTreeSet<String>> = HashMap::new();
    let is_ep: Vec<bool> = hin
        .nodes
        .iter()
        .map(|n| n.kind == HinNodeKind::BoundaryEndpoint)
        .collect();
    for u in 0..hin.nodes.len() {
        for (v, _kind, _c) in hin.outgoing(u) {
            if is_ep[u] && !is_ep[v] {
                let n = &hin.nodes[v];
                let leaf = n.id.rsplit("::").next().unwrap_or(&n.id).to_owned();
                producers
                    .entry(u)
                    .or_default()
                    .push((n.file_path.clone(), leaf));
            }
            if is_ep[v] && !is_ep[u] {
                let n = &hin.nodes[u];
                if !n.file_path.is_empty() {
                    consumers.entry(v).or_default().insert(n.file_path.clone());
                }
            }
        }
    }

    let mut ledger = BoundaryContractLedger::default();
    for (idx, n) in hin.nodes.iter().enumerate() {
        if n.kind != HinNodeKind::BoundaryEndpoint {
            continue;
        }
        let id = n.id.clone();
        let prods = producers.get(&idx).cloned().unwrap_or_default();
        let (prod_module, prod_uid, prod_attrs) = match prods.first() {
            Some((file, leaf)) => match uid_lookup(file, leaf) {
                Some((uid, attrs)) => (file.clone(), uid.0, attrs),
                None => (file.clone(), String::new(), vec![]),
            },
            None => (String::new(), String::new(), vec![]),
        };
        let cons: Vec<String> = consumers
            .get(&idx)
            .map(|s| s.iter().filter(|f| **f != prod_module).cloned().collect())
            .unwrap_or_default();

        if let Some(rest) = id.strip_prefix("http::") {
            let (method, path) = rest.split_once(':').unwrap_or(("ANY", rest));
            let (method, path) = (method.to_owned(), path.to_owned());
            ledger.http_sse_ws.push(HttpContract {
                id,
                protocol: "http".into(),
                method,
                path,
                producer_uid: prod_uid,
                producer_module: prod_module,
                consumer_modules: cons,
                external: false,
            });
        } else if let Some(path) = id.strip_prefix("sse::") {
            let path = path.to_owned();
            ledger.http_sse_ws.push(HttpContract {
                id: id.clone(),
                protocol: "sse".into(),
                method: "GET".into(),
                path,
                producer_uid: prod_uid,
                producer_module: prod_module,
                consumer_modules: cons,
                external: false,
            });
        } else if let Some(rest) = id.strip_prefix("ffi::") {
            let abi = if prod_attrs.iter().any(|a| {
                a.contains("pyfunction")
                    || a.contains("pyclass")
                    || a.contains("pymodule")
                    || a.contains("pymethods")
            }) {
                "pyo3"
            } else if prod_attrs.iter().any(|a| a.contains("napi")) {
                "napi"
            } else if prod_attrs.iter().any(|a| a.contains("wasm_bindgen")) {
                "wasm"
            } else {
                "c"
            };
            let _ = rest;
            ledger.ffi.push(FfiContract {
                id,
                producer_uid: prod_uid,
                producer_module: prod_module,
                consumer_modules: cons,
                abi: abi.to_owned(),
                py_signature: String::new(),
                external: false,
            });
        } else if let Some(name) = id.strip_prefix("env::") {
            ledger.env_vars.push(EnvContract {
                id: id.clone(),
                name: name.to_owned(),
                consumer_modules: {
                    let mut c = cons;
                    if !prod_module.is_empty() {
                        c.push(prod_module);
                    }
                    c.sort();
                    c.dedup();
                    c
                },
                external: false,
            });
        } else if let Some(name) = id.strip_prefix("cli::") {
            ledger.cli_commands.push(CliContract {
                id: id.clone(),
                name: name.to_owned(),
                handler_module: prod_module,
                external: false,
            });
        } else if id.starts_with("table::") || id.starts_with("schema:") {
            let name = id.rsplit([':']).next().unwrap_or(&id).to_owned();
            let mut c = cons;
            if !prod_module.is_empty() {
                c.push(prod_module.clone());
            }
            c.sort();
            c.dedup();
            ledger.rpc_sql.push(SchemaContract {
                id,
                kind: "sql".into(),
                schema_path: prod_module,
                name,
                consumer_modules: c,
                external: false,
            });
        }
    }
    ledger.http_sse_ws.sort_by(|a, b| a.id.cmp(&b.id));
    ledger.ffi.sort_by(|a, b| a.id.cmp(&b.id));
    ledger.rpc_sql.sort_by(|a, b| a.id.cmp(&b.id));
    ledger.env_vars.sort_by(|a, b| a.id.cmp(&b.id));
    ledger.cli_commands.sort_by(|a, b| a.id.cmp(&b.id));
    ledger
}

/// Derive `RedactedSecretSlot`s from firewall placeholders found in `scrubbed` source text.
pub fn secret_slots_from_text(module: &str, scrubbed: &str) -> Vec<RedactedSecretSlot> {
    let mut slots: BTreeMap<String, RedactedSecretSlot> = BTreeMap::new();
    for line in scrubbed.lines() {
        let Some(pos) = line.find("<REDACTED_SECRET:len=") else {
            continue;
        };
        let len: u32 = line[pos + "<REDACTED_SECRET:len=".len()..]
            .split('>')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let before = &line[..pos];
        let key = before
            .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
            .find(|s| !s.is_empty() && s.chars().any(|c| c.is_alphabetic()))
            .unwrap_or("SECRET");
        let env_key = key.to_ascii_uppercase();
        slots.entry(env_key.clone()).or_insert(RedactedSecretSlot {
            env_key,
            source_module: module.to_owned(),
            redacted_len: len,
        });
    }
    slots.into_values().collect()
}
