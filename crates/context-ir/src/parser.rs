//! Linear-time, zero-backtracking `cbir.v1` parser with line-numbered diagnostics (spec §1.2/§1.4).
//!
//! The parser is a single forward pass over the line index of the (BOM-stripped, LF-normalized)
//! input. Fences are consumed by exact-length closing-line match (`^~{N}[ \t]*$`), so shorter or
//! longer tilde runs and every backtick are inert content. Errors never panic: each defect is mapped
//! onto the exact outer-file line, the parser synchronizes on the next `@@` anchor and keeps going
//! (up to [`MAX_PARSE_DIAGNOSTICS`]) so an editing agent can repair every defect in one turn.

use std::collections::HashMap;

use serde::Deserialize;

use crate::schema::*;

// ---- diagnostic codes ----
pub const E001_UNCLOSED_FENCE: &str = "CBIR_E001_UNCLOSED_FENCE";
pub const E002_BAD_DIRECTIVE: &str = "CBIR_E002_BAD_DIRECTIVE";
pub const E003_TOML_INVALID: &str = "CBIR_E003_TOML_INVALID";
pub const E004_DUP_UID: &str = "CBIR_E004_DUP_UID";
pub const E005_UNSUPPORTED_SCHEMA: &str = "CBIR_E005_UNSUPPORTED_SCHEMA";
pub const E006_MISSING_END: &str = "CBIR_E006_MISSING_END";
pub const E007_MISSING_ATTR: &str = "CBIR_E007_MISSING_ATTR";
pub const E008_EXPECTED_FENCE: &str = "CBIR_E008_EXPECTED_FENCE";
pub const E009_BYTES_MISMATCH: &str = "CBIR_E009_BYTES_MISMATCH";
pub const E010_STRAY_TEXT: &str = "CBIR_E010_STRAY_TEXT";
pub const E011_STRAY_END: &str = "CBIR_E011_STRAY_END";
pub const E012_UNKNOWN_DIRECTIVE: &str = "CBIR_E012_UNKNOWN_DIRECTIVE";
pub const E013_UNSUPPORTED_FEATURE: &str = "CBIR_E013_UNSUPPORTED_FEATURE";
pub const E014_BAD_UID: &str = "CBIR_E014_BAD_UID";
pub const E015_ORPHAN_TESTFILE: &str = "CBIR_E015_ORPHAN_TESTFILE";
pub const E016_MISSING_HEADER: &str = "CBIR_E016_MISSING_HEADER";

#[derive(Debug, Clone)]
pub struct ParseOutcome {
    pub bundle: Option<CbirBundle>,
    pub diagnostics: Vec<CbirParseDiagnostic>,
}

#[derive(Default)]
struct Partial {
    header: Option<CbirHeader>,
    manifests: Vec<CbirManifest>,
    schemas: Vec<CbirSchemaFile>,
    contracts: Option<BoundaryContractLedger>,
    oracle: Option<VerificationOracle>,
    testfiles: Vec<(String, String, u32)>, // (path, content, line)
    assets: Vec<AssetEntry>,
    modules: Vec<CbirModule>,
}

struct Directive {
    name: String,
    attrs: Vec<(String, String)>,
    bare: Vec<String>,
}

impl Directive {
    fn get(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    fn get_or(&self, key: &str) -> String {
        self.get(key).unwrap_or("").to_owned()
    }
}

struct Parser<'a> {
    file: &'a str,
    text: &'a str,
    /// `(start, end)` byte offsets of each line, `end` exclusive of the `\n`.
    lines: Vec<(usize, usize)>,
    diags: Vec<CbirParseDiagnostic>,
    uid_lines: HashMap<String, u32>,
    stray_reported: bool,
}

fn normalize_input(raw: &str) -> String {
    let no_bom = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    no_bom.replace("\r\n", "\n")
}

fn is_closer(line: &str, n: usize) -> bool {
    let b = line.as_bytes();
    if b.len() < n || b[..n].iter().any(|c| *c != b'~') {
        return false;
    }
    b[n..].iter().all(|c| *c == b' ' || *c == b'\t')
}

impl<'a> Parser<'a> {
    fn new(file: &'a str, text: &'a str) -> Self {
        let mut lines = Vec::new();
        let mut start = 0usize;
        for (i, b) in text.bytes().enumerate() {
            if b == b'\n' {
                lines.push((start, i));
                start = i + 1;
            }
        }
        if start < text.len() {
            lines.push((start, text.len()));
        }
        Self {
            file,
            text,
            lines,
            diags: Vec::new(),
            uid_lines: HashMap::new(),
            stray_reported: false,
        }
    }

    fn n(&self) -> usize {
        self.lines.len()
    }

    fn l(&self, i: usize) -> &'a str {
        let (a, b) = self.lines[i];
        &self.text[a..b]
    }

    fn diag(
        &mut self,
        line: u32,
        col: u32,
        code: &str,
        msg: impl Into<String>,
        hint: impl Into<String>,
    ) {
        if self.diags.len() >= MAX_PARSE_DIAGNOSTICS {
            return;
        }
        self.diags.push(CbirParseDiagnostic {
            file: self.file.to_owned(),
            line,
            column: col,
            code: code.to_owned(),
            message: msg.into(),
            hint: hint.into(),
        });
    }

    fn parse_directive(&mut self, i: usize) -> Option<Directive> {
        let line = self.l(i);
        let lineno = (i + 1) as u32;
        let rest = &line[2..];
        let name_end = rest.find([' ', '\t']).unwrap_or(rest.len());
        let name = rest[..name_end].to_owned();
        if name.is_empty() {
            self.diag(
                lineno,
                3,
                E002_BAD_DIRECTIVE,
                "empty directive name after `@@`",
                "write `@@<kind> key=\"value\"`",
            );
            return None;
        }
        let bytes = rest.as_bytes();
        let mut p = name_end;
        let mut attrs = Vec::new();
        let mut bare = Vec::new();
        while p < bytes.len() {
            while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
                p += 1;
            }
            if p >= bytes.len() {
                break;
            }
            let ks = p;
            while p < bytes.len() && !matches!(bytes[p], b'=' | b' ' | b'\t') {
                p += 1;
            }
            let key = rest[ks..p].to_owned();
            if p < bytes.len() && bytes[p] == b'=' {
                p += 1;
                if p >= bytes.len() || bytes[p] != b'"' {
                    self.diag(
                        lineno,
                        (p + 3) as u32,
                        E002_BAD_DIRECTIVE,
                        format!("attribute `{key}` value must be a double-quoted string"),
                        format!("write {key}=\"...\""),
                    );
                    return None;
                }
                p += 1;
                let mut val = String::new();
                let mut closed = false;
                let mut chars = rest[p..].char_indices();
                let mut consumed = 0usize;
                while let Some((off, ch)) = chars.next() {
                    consumed = off + ch.len_utf8();
                    match ch {
                        '\\' => match chars.next() {
                            Some((o2, 'n')) => {
                                val.push('\n');
                                consumed = o2 + 1;
                            }
                            Some((o2, 'r')) => {
                                val.push('\r');
                                consumed = o2 + 1;
                            }
                            Some((o2, 't')) => {
                                val.push('\t');
                                consumed = o2 + 1;
                            }
                            Some((o2, c2)) => {
                                val.push(c2);
                                consumed = o2 + c2.len_utf8();
                            }
                            None => break,
                        },
                        '"' => {
                            closed = true;
                            break;
                        }
                        c => val.push(c),
                    }
                }
                if !closed {
                    self.diag(
                        lineno,
                        (p + 3) as u32,
                        E002_BAD_DIRECTIVE,
                        format!("unterminated quoted value for attribute `{key}`"),
                        "close the string with a double quote",
                    );
                    return None;
                }
                p += consumed;
                attrs.push((key, val));
            } else if !key.is_empty() {
                bare.push(key);
            }
        }
        Some(Directive { name, attrs, bare })
    }

    /// Reads a fence whose opening line is `open_idx`. Returns `(lang, content, next_line_idx, closed)`.
    fn read_fence(
        &mut self,
        open_idx: usize,
        bytes: Option<usize>,
    ) -> Option<(String, String, usize, bool)> {
        if open_idx >= self.n() {
            return None;
        }
        let open = self.l(open_idx);
        let n = open.bytes().take_while(|b| *b == b'~').count();
        if n < 4 {
            self.diag(
                (open_idx + 1) as u32,
                1,
                E008_EXPECTED_FENCE,
                "expected an opening fence of four or more `~` characters",
                "start the block body with `~~~~<lang>` on its own line",
            );
            return None;
        }
        let lang = open[n..].trim().to_owned();
        let content_start = if open_idx + 1 < self.n() {
            self.lines[open_idx + 1].0
        } else {
            self.text.len()
        };

        if let Some(nbytes) = bytes {
            let end = content_start + nbytes;
            if end <= self.text.len() && self.text.is_char_boundary(end) {
                // closing line must follow `\n`
                let rest = &self.text[end..];
                if let Some(after) = rest.strip_prefix('\n') {
                    let closer_line = after.split('\n').next().unwrap_or("");
                    if is_closer(closer_line, n) {
                        let content = self.text[content_start..end].to_owned();
                        // find line index of closer
                        let closer_off = end + 1;
                        let idx = self
                            .lines
                            .iter()
                            .position(|(s, _)| *s == closer_off)
                            .unwrap_or(self.n());
                        return Some((lang, content, idx + 1, true));
                    }
                }
            }
            self.diag(
                (open_idx + 1) as u32,
                1,
                E009_BYTES_MISMATCH,
                format!("`bytes={nbytes}` framing does not end at a closing fence of {n} tildes"),
                "recompute bytes=<N> as the exact UTF-8 byte length of the block body",
            );
        }

        let mut j = open_idx + 1;
        while j < self.n() {
            if is_closer(self.l(j), n) {
                let content = if j == open_idx + 1 {
                    String::new()
                } else {
                    self.text[content_start..self.lines[j].0 - 1].to_owned()
                };
                return Some((lang, content, j + 1, true));
            }
            j += 1;
        }
        // Unclosed: report at the opener and resynchronize on the first later `@@` anchor line.
        self.diag(
            (open_idx + 1) as u32,
            1,
            E001_UNCLOSED_FENCE,
            format!("fence opened with {n} tildes is never closed"),
            format!("add a closing line of exactly {n} `~` characters"),
        );
        let mut sync = open_idx + 1;
        while sync < self.n() {
            if self.l(sync).starts_with("@@") {
                break;
            }
            sync += 1;
        }
        let content = if sync <= open_idx + 1 {
            String::new()
        } else {
            self.text[content_start..self.lines[sync - 1].1].to_owned()
        };
        Some((lang, content, sync, false))
    }

    fn expect_end(&mut self, idx: usize, name: &str, open_line: u32) -> usize {
        let want = format!("@@end {name}");
        if idx < self.n() && self.l(idx).trim_end() == want {
            return idx + 1;
        }
        let at = if idx < self.n() {
            (idx + 1) as u32
        } else {
            open_line
        };
        self.diag(
            at,
            1,
            E006_MISSING_END,
            format!("expected `{want}` closing the block opened at line {open_line}"),
            format!("add a line `{want}` after the fenced body"),
        );
        idx
    }

    /// Standard `@@name attrs` + fence + `@@end name` block.
    fn fenced_block(&mut self, i: usize, d: &Directive) -> (Option<(String, String, u32)>, usize) {
        let open_line = (i + 1) as u32;
        let bytes = d.get("bytes").and_then(|b| b.parse::<usize>().ok());
        match self.read_fence(i + 1, bytes) {
            Some((lang, content, next, closed)) => {
                let next = if closed || (next < self.n() && self.l(next).starts_with("@@end")) {
                    self.expect_end(next, &d.name, open_line)
                } else {
                    // unclosed fence already reported; do not cascade a missing-end error
                    if next < self.n() && self.l(next).trim_end() == format!("@@end {}", d.name) {
                        next + 1
                    } else {
                        next
                    }
                };
                (Some((lang, content, (i + 3) as u32)), next)
            }
            None => (None, i + 1),
        }
    }

    fn toml_diag(&mut self, e: &toml::de::Error, content: &str, content_line: u32, what: &str) {
        let (line, col) = match e.span() {
            Some(sp) => {
                let before = &content[..sp.start.min(content.len())];
                let nl = before.matches('\n').count() as u32;
                let col = before
                    .rsplit('\n')
                    .next()
                    .map(|s| s.chars().count())
                    .unwrap_or(0) as u32;
                (content_line + nl, col + 1)
            }
            None => (content_line, 1),
        };
        let msg = e.message().to_owned();
        self.diag(
            line,
            col,
            E003_TOML_INVALID,
            format!("invalid TOML in {what}: {msg}"),
            "fix the TOML key/value at this position; strings with `\"\"\"` or `~~~~` are fine inside the fence",
        );
    }

    fn parse_all(&mut self) -> Partial {
        let mut part = Partial::default();
        let mut i = 0usize;
        while i < self.n() {
            let line = self.l(i);
            if line.trim().is_empty() {
                i += 1;
                continue;
            }
            if !line.starts_with("@@") {
                if !self.stray_reported {
                    self.stray_reported = true;
                    self.diag(
                        (i + 1) as u32,
                        1,
                        E010_STRAY_TEXT,
                        "text outside any `@@` block",
                        "every line at top level must belong to an `@@<kind> ... @@end <kind>` block",
                    );
                }
                i += 1;
                continue;
            }
            let Some(d) = self.parse_directive(i) else {
                i += 1;
                continue;
            };
            match d.name.as_str() {
                "cbir" => i = self.parse_header(i, &d, &mut part),
                "manifest" | "schema" => {
                    let (blk, next) = self.fenced_block(i, &d);
                    if let Some((_, content, _)) = blk {
                        let path = d.get("path").map(str::to_owned);
                        match path {
                            Some(p) => {
                                if d.name == "manifest" {
                                    part.manifests.push(CbirManifest {
                                        rel_path: p,
                                        kind: d.get_or("kind"),
                                        raw_text: content,
                                        content_blake3: d.get_or("blake3"),
                                    });
                                } else {
                                    part.schemas.push(CbirSchemaFile {
                                        rel_path: p,
                                        kind: d.get_or("kind"),
                                        raw_text: content,
                                        content_blake3: d.get_or("blake3"),
                                    });
                                }
                            }
                            None => self.diag(
                                (i + 1) as u32,
                                1,
                                E007_MISSING_ATTR,
                                format!("`@@{}` requires a `path` attribute", d.name),
                                "add path=\"<repo-relative posix path>\"",
                            ),
                        }
                    }
                    i = next;
                }
                "contracts" => {
                    let (blk, next) = self.fenced_block(i, &d);
                    if let Some((_, content, cl)) = blk {
                        match toml::from_str::<BoundaryContractLedger>(&content) {
                            Ok(v) => part.contracts = Some(v),
                            Err(e) => self.toml_diag(&e, &content, cl, "@@contracts"),
                        }
                    }
                    i = next;
                }
                "oracle" => {
                    let (blk, next) = self.fenced_block(i, &d);
                    if let Some((_, content, cl)) = blk {
                        match toml::from_str::<VerificationOracle>(&content) {
                            Ok(v) => part.oracle = Some(v),
                            Err(e) => self.toml_diag(&e, &content, cl, "@@oracle"),
                        }
                    }
                    i = next;
                }
                "testfile" => {
                    let (blk, next) = self.fenced_block(i, &d);
                    if let Some((_, content, _)) = blk {
                        match d.get("path") {
                            Some(p) => part.testfiles.push((p.to_owned(), content, (i + 1) as u32)),
                            None => self.diag(
                                (i + 1) as u32,
                                1,
                                E007_MISSING_ATTR,
                                "`@@testfile` requires a `path` attribute",
                                "add path=\"<repo-relative posix path>\"",
                            ),
                        }
                    }
                    i = next;
                }
                "assets" => {
                    #[derive(Deserialize)]
                    struct AssetsToml {
                        #[serde(default)]
                        assets: Vec<AssetEntry>,
                    }
                    let (blk, next) = self.fenced_block(i, &d);
                    if let Some((_, content, cl)) = blk {
                        match toml::from_str::<AssetsToml>(&content) {
                            Ok(v) => part.assets.extend(v.assets),
                            Err(e) => self.toml_diag(&e, &content, cl, "@@assets"),
                        }
                    }
                    i = next;
                }
                "module" => i = self.parse_module(i, &d, &mut part),
                "end" => {
                    self.diag(
                        (i + 1) as u32,
                        1,
                        E011_STRAY_END,
                        format!(
                            "`@@end {}` has no matching opener",
                            d.bare.first().cloned().unwrap_or_default()
                        ),
                        "remove the stray closer or restore its `@@<kind>` opener",
                    );
                    i += 1;
                }
                other => {
                    self.diag(
                        (i + 1) as u32,
                        3,
                        E012_UNKNOWN_DIRECTIVE,
                        format!("unknown top-level directive `@@{other}`"),
                        "valid top-level directives: cbir, manifest, schema, contracts, oracle, testfile, assets, module",
                    );
                    i += 1;
                }
            }
        }
        part
    }

    fn parse_header(&mut self, i: usize, d: &Directive, part: &mut Partial) -> usize {
        if !d.bare.iter().any(|b| b == "v1") {
            self.diag(
                (i + 1) as u32,
                1,
                E005_UNSUPPORTED_SCHEMA,
                format!(
                    "`@@cbir {}` is not a supported document version",
                    d.bare.join(" ")
                ),
                "this build reads `@@cbir v1` (schema_version = \"cbir.v1\")",
            );
        }
        let (blk, next) = self.fenced_block(i, d);
        if let Some((_, content, cl)) = blk {
            // Schema version check first, independently of the rest of the header.
            let key_line = content
                .lines()
                .position(|l| l.trim_start().starts_with("schema_version"))
                .map(|p| cl + p as u32)
                .unwrap_or(cl);
            if let Ok(v) = content.parse::<toml::Table>() {
                match v.get("schema_version").and_then(|s| s.as_str()) {
                    Some(CBIR_SCHEMA_V1) => {}
                    Some(other) => self.diag(
                        key_line,
                        1,
                        E005_UNSUPPORTED_SCHEMA,
                        format!("unsupported schema_version `{other}`"),
                        "this build only understands schema_version = \"cbir.v1\"; upgrade context-builder or re-pack",
                    ),
                    None => self.diag(
                        cl,
                        1,
                        E007_MISSING_ATTR,
                        "header is missing `schema_version`",
                        "add schema_version = \"cbir.v1\"",
                    ),
                }
            }
            match toml::from_str::<CbirHeader>(&content) {
                Ok(h) => {
                    for f in &h.required_features {
                        if !SUPPORTED_REQUIRED_FEATURES.contains(&f.as_str()) {
                            let l = content
                                .lines()
                                .position(|l| l.trim_start().starts_with("required_features"))
                                .map(|p| cl + p as u32)
                                .unwrap_or(cl);
                            self.diag(
                                l,
                                1,
                                E013_UNSUPPORTED_FEATURE,
                                format!("bundle requires unsupported feature `{f}`"),
                                "upgrade context-builder; unknown required_features fail closed",
                            );
                        }
                    }
                    part.header = Some(h);
                }
                Err(e) => self.toml_diag(&e, &content, cl, "@@cbir header"),
            }
        }
        next
    }

    fn parse_module(&mut self, i: usize, d: &Directive, part: &mut Partial) -> usize {
        let open_line = (i + 1) as u32;
        let mut m = CbirModule {
            rel_path: d.get_or("path"),
            language: d.get_or("lang"),
            kahn_layer: d.get("layer").and_then(|s| s.parse().ok()).unwrap_or(0),
            scc_id: d.get("scc").unwrap_or("none").to_owned(),
            module_merkle_blake3: d.get_or("merkle"),
            ..Default::default()
        };
        if m.rel_path.is_empty() {
            self.diag(
                open_line,
                1,
                E007_MISSING_ATTR,
                "`@@module` requires a `path` attribute",
                "add path=\"src/lib.rs\"",
            );
        }
        let mut j = i + 1;
        let mut closed = false;
        loop {
            if j >= self.n() {
                break;
            }
            let line = self.l(j);
            if line.trim().is_empty() {
                j += 1;
                continue;
            }
            if line.trim_end() == "@@end module" {
                j += 1;
                closed = true;
                break;
            }
            if !line.starts_with("@@") {
                if !self.stray_reported {
                    self.stray_reported = true;
                    self.diag(
                        (j + 1) as u32,
                        1,
                        E010_STRAY_TEXT,
                        "text outside any `@@` block inside a module",
                        "module bodies consist only of @@imports/@@types/@@container/@@unit/@@verbatim/@@tail blocks",
                    );
                }
                j += 1;
                continue;
            }
            let Some(cd) = self.parse_directive(j) else {
                j += 1;
                continue;
            };
            match cd.name.as_str() {
                "imports" => {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct ImportsToml {
                        #[serde(default)]
                        uses: Vec<String>,
                    }
                    let (blk, next) = self.fenced_block(j, &cd);
                    if let Some((_, content, cl)) = blk {
                        match toml::from_str::<ImportsToml>(&content) {
                            Ok(v) => m.imports = v.uses,
                            Err(e) => self.toml_diag(&e, &content, cl, "@@imports"),
                        }
                    }
                    j = next;
                }
                "types" => {
                    let (blk, next) = self.fenced_block(j, &cd);
                    if let Some((_, content, _)) = blk {
                        if m.types_verbatim.is_empty() {
                            m.types_verbatim = content;
                        } else {
                            m.types_verbatim.push('\n');
                            m.types_verbatim.push_str(&content);
                        }
                    }
                    j = next;
                }
                "tail" => {
                    let (blk, next) = self.fenced_block(j, &cd);
                    if let Some((_, content, _)) = blk {
                        m.tail_verbatim = content;
                    }
                    j = next;
                }
                "container" => {
                    let (blk, next) = self.fenced_block(j, &cd);
                    if let Some((_, content, _)) = blk {
                        match cd.get("id") {
                            Some(id) => m.containers.push(ContainerShell {
                                id: id.to_owned(),
                                shell: content,
                            }),
                            None => self.diag(
                                (j + 1) as u32,
                                1,
                                E007_MISSING_ATTR,
                                "`@@container` requires an `id` attribute",
                                "add id=\"c0\"",
                            ),
                        }
                    }
                    j = next;
                }
                "unit" => {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct UnitToml {
                        #[serde(default)]
                        attrs: Vec<String>,
                        signature: String,
                        #[serde(default)]
                        preconditions: Vec<String>,
                        #[serde(default)]
                        postconditions: Vec<String>,
                        #[serde(default)]
                        errors_panics: Vec<String>,
                        #[serde(default)]
                        state_mutations: Vec<String>,
                        #[serde(default)]
                        constants_used: Vec<String>,
                        #[serde(default)]
                        calls: Vec<UnitUid>,
                        #[serde(default)]
                        invariants: Vec<String>,
                        #[serde(default)]
                        logic: String,
                    }
                    let dline = (j + 1) as u32;
                    let (blk, next) = self.fenced_block(j, &cd);
                    let uid = cd.get_or("uid");
                    self.check_uid(&uid, dline);
                    if let Some((_, content, cl)) = blk {
                        match toml::from_str::<UnitToml>(&content) {
                            Ok(t) => {
                                if uid.is_empty() || cd.get("symbol").is_none() {
                                    self.diag(
                                        dline,
                                        1,
                                        E007_MISSING_ATTR,
                                        "`@@unit` requires `uid` and `symbol` attributes",
                                        "add uid=\"u_xxxxxxxxxx\" symbol=\"path::name\"",
                                    );
                                } else {
                                    m.units.push(CbirUnitItem::Blu(BehavioralLogicUnit {
                                        uid: UnitUid(uid),
                                        symbol: cd.get_or("symbol"),
                                        visibility: cd.get_or("vis"),
                                        kind: cd.get_or("kind"),
                                        container: cd.get_or("container"),
                                        attrs: t.attrs,
                                        signature: t.signature,
                                        preconditions: t.preconditions,
                                        postconditions: t.postconditions,
                                        errors_panics: t.errors_panics,
                                        state_mutations: t.state_mutations,
                                        constants_used: t.constants_used,
                                        calls: t.calls,
                                        invariants: t.invariants,
                                        logic: t.logic,
                                        iface_hash: cd.get_or("iface_hash"),
                                        body_spec_hash: cd.get_or("body_hash"),
                                    }));
                                }
                            }
                            Err(e) => self.toml_diag(&e, &content, cl, "@@unit"),
                        }
                    }
                    j = next;
                }
                "verbatim" => {
                    let dline = (j + 1) as u32;
                    let (blk, next) = self.fenced_block(j, &cd);
                    let uid = cd.get_or("uid");
                    self.check_uid(&uid, dline);
                    if let Some((_, content, _)) = blk {
                        let reason = cd
                            .get("reason")
                            .and_then(VerbatimReason::parse)
                            .unwrap_or(VerbatimReason::PragmaPinned);
                        if uid.is_empty() || cd.get("symbol").is_none() {
                            self.diag(
                                dline,
                                1,
                                E007_MISSING_ATTR,
                                "`@@verbatim` requires `uid` and `symbol` attributes",
                                "add uid=\"u_xxxxxxxxxx\" symbol=\"path::name\" reason=\"unsafe_code\"",
                            );
                        } else {
                            m.units.push(CbirUnitItem::Verbatim(VerbatimBlock {
                                uid: UnitUid(uid),
                                symbol: cd.get_or("symbol"),
                                reason,
                                raw_code: content,
                                container: cd.get_or("container"),
                                visibility: cd.get_or("vis"),
                                kind: cd.get_or("kind"),
                                attrs: cd
                                    .get("attrs")
                                    .map(|a| a.split('\n').map(str::to_owned).collect())
                                    .unwrap_or_default(),
                                signature: cd.get_or("signature"),
                                iface_hash: cd.get_or("iface_hash"),
                                body_blake3: cd.get_or("blake3"),
                            }));
                        }
                    }
                    j = next;
                }
                "module" | "manifest" | "schema" | "contracts" | "oracle" | "testfile"
                | "assets" | "cbir" => {
                    // A new top-level block while a module is open: the module lacks its closer.
                    break;
                }
                "end" => {
                    self.diag(
                        (j + 1) as u32,
                        1,
                        E011_STRAY_END,
                        format!(
                            "unexpected `@@end {}` inside module",
                            cd.bare.first().cloned().unwrap_or_default()
                        ),
                        "remove it or restore the matching opener",
                    );
                    j += 1;
                }
                other => {
                    self.diag(
                        (j + 1) as u32,
                        3,
                        E012_UNKNOWN_DIRECTIVE,
                        format!("unknown module directive `@@{other}`"),
                        "valid module directives: imports, types, container, unit, verbatim, tail",
                    );
                    j += 1;
                }
            }
        }
        if !closed {
            self.diag(
                open_line,
                1,
                E006_MISSING_END,
                format!("module `{}` opened here has no `@@end module`", m.rel_path),
                "add `@@end module` after the last block of this module",
            );
        }
        part.modules.push(m);
        j
    }

    fn check_uid(&mut self, uid: &str, line: u32) {
        if uid.is_empty() {
            return;
        }
        if !UnitUid(uid.to_owned()).is_well_formed() {
            self.diag(
                line,
                1,
                E014_BAD_UID,
                format!("uid `{uid}` is not of the form u_<10 lowercase hex chars>"),
                "use the uid assigned by pack-ir, or `u_` followed by exactly ten hex digits",
            );
        }
        match self.uid_lines.get(uid) {
            Some(first) => {
                let first = *first;
                self.diag(
                    line,
                    1,
                    E004_DUP_UID,
                    format!("duplicate UnitUid `{uid}` (first declared at line {first})"),
                    "every unit/verbatim block needs a globally unique uid; give the new unit a fresh uid",
                );
            }
            None => {
                self.uid_lines.insert(uid.to_owned(), line);
            }
        }
    }
}

fn finish_partial(part: Partial, mut diags: Vec<CbirParseDiagnostic>, file: &str) -> ParseOutcome {
    let Partial {
        header,
        manifests,
        schemas,
        contracts,
        oracle,
        testfiles,
        assets,
        modules,
    } = part;
    let mut oracle = oracle.unwrap_or_default();
    for (path, content, line) in testfiles {
        match oracle.test_files.iter_mut().find(|f| f.rel_path == path) {
            Some(f) => f.content = content,
            None => {
                if diags.len() < MAX_PARSE_DIAGNOSTICS {
                    diags.push(CbirParseDiagnostic {
                        file: file.to_owned(),
                        line,
                        column: 1,
                        code: E015_ORPHAN_TESTFILE.to_owned(),
                        message: format!("`@@testfile path=\"{path}\"` has no matching entry in @@oracle test_files"),
                        hint: "add a [[test_files]] entry with the same rel_path to the @@oracle block".to_owned(),
                    });
                }
            }
        }
    }
    let Some(header) = header else {
        if diags.len() < MAX_PARSE_DIAGNOSTICS {
            diags.push(CbirParseDiagnostic {
                file: file.to_owned(),
                line: 1,
                column: 1,
                code: E016_MISSING_HEADER.to_owned(),
                message: "document has no valid `@@cbir v1` header block".to_owned(),
                hint: "start the file with `@@cbir v1` followed by a ~~~~toml header fence"
                    .to_owned(),
            });
        }
        return ParseOutcome {
            bundle: None,
            diagnostics: diags,
        };
    };
    let bundle = CbirBundle {
        header,
        manifests,
        schemas,
        contracts: contracts.unwrap_or_default(),
        oracle,
        assets,
        modules,
    };
    ParseOutcome {
        bundle: Some(bundle),
        diagnostics: diags,
    }
}

/// Parse tolerant of errors: always returns every diagnostic found (up to 32) and the best-effort bundle.
pub fn parse_bundle_lossy(text: &str, file: &str) -> ParseOutcome {
    let norm = normalize_input(text);
    let mut p = Parser::new(file, &norm);
    let part = p.parse_all();
    let diags = std::mem::take(&mut p.diags);
    finish_partial(part, diags, file)
}

/// Strict parse: `Ok` only when there are zero diagnostics.
pub fn parse_bundle(text: &str, file: &str) -> Result<CbirBundle, Vec<CbirParseDiagnostic>> {
    let out = parse_bundle_lossy(text, file);
    if out.diagnostics.is_empty() {
        out.bundle.ok_or_default()
    } else {
        Err(out.diagnostics)
    }
}

trait OkOrDefault {
    fn ok_or_default(self) -> Result<CbirBundle, Vec<CbirParseDiagnostic>>;
}

impl OkOrDefault for Option<CbirBundle> {
    fn ok_or_default(self) -> Result<CbirBundle, Vec<CbirParseDiagnostic>> {
        self.ok_or_else(Vec::new)
    }
}

/// Parse a sharded bundle: `index.cbir.toml` text plus `(relative path, content)` of every shard.
pub fn parse_shard_set(
    index_toml: &str,
    shards: &[(String, String)],
    index_file: &str,
) -> Result<CbirBundle, Vec<CbirParseDiagnostic>> {
    #[derive(Deserialize)]
    struct Index {
        schema_version: String,
        header: CbirHeader,
        #[serde(default)]
        shards: Vec<ShardRef>,
    }
    #[derive(Deserialize)]
    struct ShardRef {
        path: String,
    }
    let idx: Index = toml::from_str(index_toml).map_err(|e| {
        vec![CbirParseDiagnostic {
            file: index_file.to_owned(),
            line: 1,
            column: 1,
            code: E003_TOML_INVALID.to_owned(),
            message: format!("invalid index.cbir.toml: {e}"),
            hint: "regenerate the index with `context-bundler pack-ir --layout sharded`".to_owned(),
        }]
    })?;
    if idx.schema_version != CBIR_SCHEMA_V1 {
        return Err(vec![CbirParseDiagnostic {
            file: index_file.to_owned(),
            line: 1,
            column: 1,
            code: E005_UNSUPPORTED_SCHEMA.to_owned(),
            message: format!("unsupported schema_version `{}`", idx.schema_version),
            hint: "this build only understands cbir.v1".to_owned(),
        }]);
    }
    let by_path: HashMap<&str, &str> = shards
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    let mut merged = Partial {
        header: Some(idx.header),
        ..Default::default()
    };
    let mut all_diags = Vec::new();
    for sref in &idx.shards {
        let Some(text) = by_path.get(sref.path.as_str()) else {
            all_diags.push(CbirParseDiagnostic {
                file: index_file.to_owned(),
                line: 1,
                column: 1,
                code: E016_MISSING_HEADER.to_owned(),
                message: format!("shard `{}` listed in the index is missing", sref.path),
                hint: "restore the shard file next to index.cbir.toml".to_owned(),
            });
            continue;
        };
        let norm = normalize_input(text);
        let mut p = Parser::new(&sref.path, &norm);
        let part = p.parse_all();
        all_diags.extend(std::mem::take(&mut p.diags));
        merged.manifests.extend(part.manifests);
        merged.schemas.extend(part.schemas);
        if part.contracts.is_some() {
            merged.contracts = part.contracts;
        }
        if part.oracle.is_some() {
            merged.oracle = part.oracle;
        }
        merged.testfiles.extend(part.testfiles);
        merged.assets.extend(part.assets);
        merged.modules.extend(part.modules);
    }
    all_diags.truncate(MAX_PARSE_DIAGNOSTICS);
    let out = finish_partial(merged, all_diags, index_file);
    if out.diagnostics.is_empty() {
        out.bundle.ok_or_default()
    } else {
        Err(out.diagnostics)
    }
}
