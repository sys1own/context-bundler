# context-bundler

`context-bundler` is a standalone, pure-Rust CLI, library crate (`context-bundler-core`), and stdio Model Context Protocol (MCP) server for deterministic and LLM-enriched codebase context compaction.

It compiles arbitrary polyglot repositories into a single, token-budgeted, grounding-verified architectural map (`md`, `xml`, or `json`) while storing incremental caches exclusively in OS-standard XDG/AppData directories so target repositories never have their `git status` dirtied.

## Architecture and Pipeline Overview

```text
Target Repository (arbitrary path or monorepo subdirectory)
  |
  v
[1. 5-Gate Fail-Closed Firewall]
    Gate 1: Canonical confinement, .gitignore, .contextbundlerignore
    Gate 2: Non-overridable secret denylist (.env*, *.pem, *.key, id_rsa*, *.sqlite*)
    Gate 3: Binary (8 KiB probe), vendor/build dirs, lockfiles, minified/@generated filter
    Gate 4: AST-scoped Tier-1 regex + Tier-2 keyword-gated Shannon entropy scrubber
    Gate 5: Fail-closed Windows/Unix/UNC host-path sanitizer
  |
  v
[2. Polyglot Frontend + External redb Cache (zstd)]
    Tree-sitter iterative TreeCursor (Python, Rust, TS/TSX, JS/JSX, C, C++, Go)
    Pure-Rust manifest/schema scanners (TOML, JSON, YAML, SQL DDL, Dockerfile, Make, just, CMake, Protobuf, GraphQL)
    Lexical fallback (> 1.5 MiB or > 50,000 lines) + PartialRecovered ERROR-node salvage
    RFC 8785 UTF-16 JCS + BLAKE3 domain-separated two-tier hashing (0x01 Body, 0x02 Interface)
  |
  v
[3. Zero-LSP Code-HIN CSR + 5 Universal BoundaryLinkers]
    4-stage Zero-LSP resolver (d_barrel <= 8, fan-out disambiguation cap <= 3)
    Linkers: HTTP/SSE/WS, OpenAPI/Protobuf/GraphQL/SQL, PyO3/NAPI/WASM/C FFI, Config/Env/CLI, Tests/CI
    Graph Analytics: Iterative Tarjan SCC, Kahn layering, Multi-Signal Centrality (0.55 PPR + 0.25 BC + 0.20 Reach)
    Partitioning: Directory-Aware Deterministic Leiden CPM (connectedness, split <= 3800 tok / 25 files, coalesce)
  |
  +--> [--no-llm (default)] -------------------------------+
  |                                                        v
  +--> [--llm (optional)]                  [5. Expanding Core MCKP Packer]
        2-Pass Bottom-Up DAG Distillation      Exact cl100k_base BPE via tiktoken-rs
        7 async providers (rustls)             Locked-spine cascade (< 4,000 tokens)
        2-req Prefix Warmup + 429 backoff      Strict output_tokens <= budget_tokens
        4-Tier JSON Recovery Ladder (A..D)                 |
        Grounding Verifier (1.000 purity)                  v
                                           [6. Output Renderers / Stdio MCP Server]
                                               md | xml | json | JSON-RPC 2.0 stdio
```

## Key Capabilities

- **Zero-LSP, Zero-Runtime Dependencies:** Single statically linked Rust binary with 7 compiled Tree-sitter grammars, pure-Rust `redb` embedded storage (no SQLite C compiler dependency or NFS WAL lock issues), and `reqwest` over `rustls` (no OpenSSL dependency).
- **Strict Token-Budget Enforcement:** Expanding Core Multiple-Choice Knapsack Problem (MCKP) solver paired with `tiktoken-rs` (`cl100k_base`) guarantees `output_tokens <= budget_tokens` across Markdown, XML, and JSON formats, including a locked-spine fallback cascade for budgets below 4,000 tokens.
- **Two-Tier Merkle Early-Cutoff Caching:** Formatting-only edits preserve both body (`0x01`) and interface (`0x02`) BLAKE3 commitments; body-only edits invalidate only the owning Leiden cluster (`0x04`) while preserving sibling and downstream clusters.
- **Anti-Hallucination Grounding Verifier:** Every file path and symbol anchor emitted during `--llm` distillation is validated against the verified Code-HIN registry; unverified anchors are pruned to enforce `1.000` Emitted Anchor Purity, with deterministic per-cluster fallback and `--strict` exit code `4`.
- **Non-Intrusive Cache Hygiene:** Writes `.redb` caches to OS-standard cache paths (`$XDG_CACHE_HOME/context-bundler/`, `~/Library/Caches/`, `%LOCALAPPDATA%\sys1own\context-bundler\cache\`) with automatic in-memory fallback under concurrent lock contention.
- **Headless Stdio MCP Server:** Implements newline-delimited JSON-RPC 2.0 over `stdin`/`stdout` with 100% of diagnostics routed to `stderr`.

## Installation

- **Minimum Supported Rust Version (MSRV):** `1.85.0` (verified in `Cargo.toml`).

### From Source
```bash
git clone https://github.com/sys1own/context-bundler
cd context-bundler
cargo install --path crates/context-bundler
```

### Via Cargo or `cargo-binstall`
```bash
# Once published to crates.io:
cargo install context-bundler

# Pre-built release archives (configured via [package.metadata.binstall]):
cargo binstall context-bundler
```

## Quickstart

### Deterministic Offline Bundling (Default)
```bash
# Bundle the current repository into a 24,000-token Markdown map
context-bundler . --budget 24000 --out REPO_CONTEXT_MAP.md

# Explicit bundle subcommand with XML format, subsystem focus, and clean stdout piping
context-bundler bundle ./path/to/repo \
  --no-llm \
  --budget 16000 \
  --format xml \
  --focus src/hin \
  --stdout

# Machine-readable JSON output (strictly budgeted)
context-bundler bundle . --format json --budget 16000 --out repo_map.json

# Restrict analysis to files modified since a git ref
context-bundler bundle . --diff HEAD~1 --budget 12000

# Inspect Tarjan SCC cycles, Kahn layers, cross-boundary bridges, and top central files
context-bundler inspect .
context-bundler inspect . --json

# Zero-LLM Merkle freshness verification (exits 0 if fresh, 2 if stale)
context-bundler check . --manifest REPO_CONTEXT_MAP.md
```

### LLM-Enriched Distillation (`--llm`)
```bash
# 1. Project token usage and USD cost offline (zero network calls)
export DEEPSEEK_API_KEY="sk-..."
context-bundler bundle . --llm --provider deepseek --dry-run

# 2. Run 2-pass Bottom-Up DAG Distillation with grounding verification
context-bundler bundle . \
  --llm \
  --provider deepseek \
  --budget 24000 \
  --out REPO_CONTEXT_MAP.md

# 3. Local OpenAI-compatible server (Ollama, vLLM, LM Studio) with keyless localhost bypass
context-bundler bundle . \
  --llm \
  --provider custom \
  --base-url http://127.0.0.1:11434/v1 \
  --model qwen2.5-coder:7b \
  --budget 24000
```

## CLI Reference and Exit Codes

### Subcommands

| Command | Description |
|---|---|
| `context-bundler [OPTIONS] [PATH]` | Shorthand equivalent to `context-bundler bundle [OPTIONS] [PATH]` |
| `context-bundler bundle [OPTIONS] [PATH]` | Compile a repository into a token-budgeted architectural context map (default path: `.`) |
| `context-bundler check [OPTIONS] [PATH]` | Zero-LLM Merkle freshness verification (`--manifest <FILE>`, `--cache-dir <DIR>`, `--local-cache`) |
| `context-bundler inspect [OPTIONS] [PATH]` | Print Code-HIN topology, Tarjan SCC cycles, Kahn layers, and top central files (`--json`, `--cache-dir`, `--local-cache`) |
| `context-bundler cache stats [PATH]` | Print `redb` cache statistics as JSON (`--cache-dir`, `--local-cache`) |
| `context-bundler cache clear [PATH]` | Clear cached entries (`--llm-only` preserves parsed UASTs; `--cache-dir`, `--local-cache`) |
| `context-bundler cache gc` | Garbage-collect global cache directories older than `--max-age-days <N>` (default: `30`) |
| `context-bundler config init` | Initialize `~/.config/context-bundler/config.toml` (`0600` permissions on Unix; `--force` overwrites) |
| `context-bundler config show` | Display resolved user configuration with API keys redacted |
| `context-bundler config path` | Print the platform-specific user configuration file path |
| `context-bundler mcp [PATH]` | Run the newline-delimited JSON-RPC 2.0 stdio MCP server (`--cache-dir`, `--local-cache`) |

### `bundle` Flags

| Flag | Default | Description |
|---|---|---|
| `--budget <TOKENS>` | `24000` | Hard maximum token budget (`cl100k_base` BPE) |
| `--format <md\|xml\|json>` | `md` | Output serialization format |
| `-o, --out <FILE>` | stdout | Atomic output file path (writes via sibling temp file + rename) |
| `--stdout` | `false` | Force output to `stdout` and keep all diagnostics on `stderr` |
| `--focus <PREFIX>` | none | Bias PageRank teleportation (80% focus mass) and MCKP utility toward matching prefixes (repeatable) |
| `--diff <GIT_REF>` | none | Restrict analysis to files modified since `<GIT_REF>` via upward `.git` discovery |
| `--no-incremental` | `false` | Disable incremental `redb` UAST cache reuse for this run |
| `--cache-dir <DIR>` | OS cache dir | Override external cache directory |
| `--local-cache` | `false` | Store cache locally inside `<PATH>/.context-bundler-cache/` |
| `--no-llm` | `true` (default) | Deterministic offline structural mode |
| `--llm` | `false` | Enable 2-pass LLM semantic distillation |
| `--provider <NAME>` | `deepseek` | Provider adapter (`gemini`, `openai`, `anthropic`, `deepseek`, `openrouter`, `groq`, `custom`) |
| `--model <ID>` | provider default | Override model identifier |
| `--base-url <URL>` | provider default | Custom API base URL (`localhost`/`127.0.0.1`/`::1` bypasses API key requirement) |
| `--api-key <KEY>` | none | Explicit API key (deprecated; emits warning to `stderr`; prefer environment variables) |
| `--dry-run` | `false` | Estimate Merkle cache hits, BPE tokens, and USD cost without making network calls |
| `--strict` | `false` | Exit with code `4` if average `GFS_raw < 0.90` or `> 20%` of clusters fall back deterministically |
| `--max-concurrency <N>` | `6` | Bounded concurrent cluster LLM requests (`1..=16`) after 2-request prefix warmup barrier |

### Deterministic Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Success (or manifest is fresh under `check`) |
| `2` | Stale manifest detected (`repo_merkle` drifted from tracked files) |
| `3` | Hard operational refusal (Security Firewall / host-path leak / path-traversal / forbidden secret in `.context-bundler.toml` / invalid config) |
| `4` | Degraded grounding under `--strict` (`avg GFS_raw < 0.90` or `> 20%` deterministic fallback clusters) |
| `5` | Unrecoverable runtime, network, git, cache, or filesystem I/O error |

## LLM Providers and Configuration

| `--provider` | Default Model | Environment Variable | Decoding Mode |
|---|---|---|---|
| `deepseek` | `deepseek-chat` | `DEEPSEEK_API_KEY` | JSON mode (`thinking: disabled`, `U+0020` keepalive filter) |
| `openai` | `gpt-4.1-mini` | `OPENAI_API_KEY` | Native strict `json_schema` |
| `anthropic` | `claude-3-5-haiku-latest` | `ANTHROPIC_API_KEY` | Mandatory tool call + `ephemeral` prompt caching |
| `gemini` | `gemini-2.5-flash` | `GEMINI_API_KEY` | Native `responseSchema` |
| `openrouter` | `google/gemini-2.5-flash` | `OPENROUTER_API_KEY` | JSON mode |
| `groq` | `llama-3.3-70b-versatile` | `GROQ_API_KEY` | JSON mode |
| `custom` | `qwen2.5-coder:7b` | `CONTEXT_BUNDLER_API_KEY` (optional on localhost) | OpenAI-compatible JSON mode |

**Credential Precedence:**
1. Explicit `--api-key` CLI flag (emits deprecation warning)
2. `CONTEXT_BUNDLER_API_KEY` environment variable
3. Provider-specific environment variable (table above)
4. User configuration file (`~/.config/context-bundler/config.toml`)
5. Keyless bypass when `--base-url` targets `localhost`, `127.0.0.1`, or `[::1]`

Project-local `.context-bundler.toml` files may only set `budget_tokens`, `format`, `ignore`, and `focus`. Any `.context-bundler.toml` containing `api_key`, `secret`, or `token =` is rejected fail-closed with exit code `3`.

## Security Firewall and Trust Boundaries

Before any file enters the Code-UAST, `redb` cache, or LLM prompts, it passes five sequential fail-closed gates:

1. **Path Confinement and Ignore Gate:** Canonicalizes the target root, rejects symlinks escaping the root, and honors `.gitignore`, `.git/info/exclude`, and `.contextbundlerignore`.
2. **Non-Overridable Secret Denylist:** Evaluated strictly after ignore rules (negation rules like `!.env` cannot override it). Blocks `.env`, `.env.*` (except `.env.example`/`.env.template`/`.env.sample`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `.npmrc`, `.pypirc`, `.netrc`, `*.htpasswd`, `credentials.json`, `service-account*.json`, `*kubeconfig*`, `secrets.{yaml,yml,toml,json}`, and `*.sqlite*`/`*.db`.
3. **Binary, Vendor, and Generated-Code Filter:** Rejects NUL/binary files via an 8,192-byte probe (`content_inspector`), skips build/vendor directories (`node_modules`, `target`, `dist`, `.venv`, `__pycache__`, etc.), lockfiles, minified JS/CSS, and `@generated`/`DO NOT EDIT` files.
4. **AST-Scoped Secret Redactor:** Runs linear-time regexes (AWS `AKIA`, `sk-`, `gh[pousr]_`, `AIza`, PEM blocks, Bearer JWTs, URI credentials) plus keyword-gated Shannon entropy redaction while preserving benign 64-hex BLAKE3 digests, UUIDv4 literals, and API route strings.
5. **Host-Path Sanitization Gate:** Normalizes all paths to repo-relative POSIX form and fails closed (exit code `3`) if residual Windows drive paths, Unix home paths, UNC paths, or `file://` URIs appear in emitted output.

**Scope and Limitations:**
- Zero-LSP static resolution is bounded (`d_barrel <= 8`, ambiguous call fan-out cap `<= 3`) and does not execute user code, compilers, or language servers. Dynamic reflection (`getattr`, `importlib`, proc-macros) may produce lower-bound call edges.
- Under `--llm`, grounding verification guarantees `1.000` Emitted Anchor Purity for structured file/symbol fields by pruning unverified references; prose descriptions remain model-generated summaries bounded by verified cluster UAST inputs.

## MCP Server Integration

`context-bundler mcp [PATH]` speaks newline-delimited JSON-RPC 2.0 (`protocolVersion: "2024-11-05"`) over `stdin`/`stdout` with all logs directed to `stderr`.

### Claude Code
```bash
claude mcp add context-bundler -- context-bundler mcp .
```

### Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "context-bundler": {
      "command": "context-bundler",
      "args": ["mcp", "."]
    }
  }
}
```

### Antigravity / Gemini CLI (`mcp_config.json`)
```json
{
  "mcpServers": {
    "context-bundler": {
      "command": "context-bundler",
      "args": ["mcp", "."]
    }
  }
}
```

### Exposed MCP Tools

| Tool Name | Required Args | Optional Args | Behavior |
|---|---|---|---|
| `get_repo_map` | none | `budget_tokens` (int, default `24000`), `focus` (string[]), `format` (`md`\|`xml`\|`json`, default `md`) | Returns the MCKP-packed structural context map |
| `who_calls` | `symbol_id` (string) | `depth` (int, default `2`, capped at `6`) | Bounded reverse-BFS caller lookup over the CSR Code-HIN |
| `get_symbol_contract` | `symbol_id` (string) | none | Returns symbol signature, docstrings, file invariants, and direct callers |
| `list_boundary_bridges` | none | `kind` (string filter, e.g. `ffi`, `http`, `cli`) | Lists discovered cross-boundary contract edges |
| `check_context_freshness` | none | none | Compares live repository Merkle digest against cached manifest and refreshes snapshot on drift |

## Empirical Verification Results

The measurements below were captured using the compiled release binary (`target/release/context-bundler.exe`, 18.84 MiB stripped on Windows x86_64) at `--budget 24000 --format md`. Timings reflect local hardware and network conditions in the test environment and are not universal performance guarantees.

### Deterministic Offline Mode (`--no-llm --budget 24000`)

| Target | Primary Stack | Files Admitted | Code-HIN Edges (Bridges) | Compacted Tokens | Compression | Cold Build (core / wall) | Warm Rebuild (wall) |
|---|---|---:|---:|---:|---:|---:|---:|
| `context-bundler` (self) | Rust workspace | 50 | 845 (5) | 23,931 | 4.7x | 127 ms / 326 ms* | 326 ms |
| `invar-agent` | Python + Rust/PyO3 + FastAPI + JS | 441 | 21,745 (597) | 23,961 | 77.1x | 1,256 ms / 1,753 ms | 913 ms |
| `shbt-recon` | Rust + Python/PyO3 + C | 152 | 2,471 (80) | 23,958 | 10.7x | 5,294 ms / 5,578 ms | 373 ms |
| `pmndrs/zustand` | TypeScript / React / JSX | 88 | 280 (61) | 11,671 | 8.4x | 163 ms / 339 ms | 255 ms |
| `go-chi/chi` | Go (`net/http`) | 109 | 1,672 (273) | 22,565 | 5.6x | 172 ms / 380 ms | 269 ms |
| `DaveGamble/cJSON` | C + CMake + Makefile | 160 | 1,329 (24) | 18,814 | 11.2x | 219 ms / 415 ms | 274 ms |

*\*First cold invocation includes OS Defender binary scan overhead on Windows; core analysis completed in 127 ms.*

### Live LLM Mode (`--llm --provider deepseek --budget 24000`, `deepseek-chat`)

| Target | Run Type | Production Clusters (`hit / distilled / fallback`) | `GFS_raw` | Emitted Anchor Purity | MCKP Files Included | Output Tokens | Wall Time |
|---|---|---|---:|---:|---:|---:|---:|
| `invar-agent` (441 files) | Cold build | 165 (`0 / 115 / 50`) | 0.696 | 1.000 (`55` pruned) | 116 | 23,958 / 24,000 | 215.3 s |
| `shbt-warp` (144 files) | Cold build | 59 (`0 / 33 / 26`) | 0.555 | 1.000 (`4` pruned) | 85 | 23,912 / 24,000 | 89.4 s |
| `context-bundler` (50 files) | Cold build | 31 (`0 / 26 / 5`) | 0.826 | 1.000 (`9` pruned) | 50 | 23,992 / 24,000 | 48.2 s |
| `shbt-recon` (152 files) | Body-only 1-file edit | 75 (`74 / 1 / 0` -- 98.7% hit) | 0.629 | 1.000 (`0` pruned) | 113 | 23,967 / 24,000 | 12.7 s |

## Development, Testing, and License

```bash
# Format, lint, and run all unit, CLI, wiremock, MCP, and adversarial regression tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Build stripped release binary
cargo build --release --workspace

# Dry-run crates.io packaging verification
cargo publish --dry-run --workspace --allow-dirty
```

CI and release workflow templates are stored in `docs/ci/ci.yml` and `docs/ci/release.yml` (ready to copy into `.github/workflows/`).

Licensed under the MIT License. See [LICENSE](LICENSE).
