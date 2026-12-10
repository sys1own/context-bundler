# `context-bundler`

A standalone, pure-Rust CLI, library crate (`context-bundler-core`), and stdio Model Context Protocol (MCP) server for deterministic and LLM-enriched codebase context compaction.

`context-bundler` compiles arbitrary polyglot repositories into a single, token-budgeted, grounding-verified architectural context map (`REPO_CONTEXT_MAP.md`, XML, or JSON) without polluting the target repository's `git status`.

---

## Key Features

- **Pure-Rust Polyglot Frontend (`Tree-sitter` + Manifest Scanners):** Statically links Python, Rust, TypeScript/TSX, JavaScript/JSX, C, C++, and Go grammars alongside pure-Rust TOML, JSON, YAML, SQL DDL, Dockerfile, Makefile, `justfile`, Protobuf, GraphQL, and CMake scanners, with error-tolerant `TreeCursor` recovery and linear-time lexical fallback (`> 1.5 MiB` or `> 50k` lines).
- **5-Gate Fail-Closed Security Firewall:** Enforces symlink/path-traversal confinement, a non-overridable secret denylist (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `*.sqlite*`, etc.), binary/vendor/lockfile/minified filtering, AST-scoped Tier-1 regex + Tier-2 keyword-gated Shannon entropy secret redaction, and fail-closed Windows/Unix/UNC host-path sanitization.
- **Zero-LSP Code-HIN & Graph Analytics:** Builds a Compressed Sparse Row (CSR) Hierarchical Interaction Net with 4-stage Zero-LSP resolution (`d_barrel <= 8`, fan-out cap `<= 3`), 5 universal `BoundaryLinker`s (HTTP/SSE/WS, OpenAPI/Protobuf/GraphQL/SQL, PyO3/NAPI/WASM/C FFI, Config/Env/Docker/CLI, and Test-to-Source/CI), iterative Tarjan SCC cycle diagnostics, Kahn topological layering, Multi-Signal Centrality (`0.55 PPR + 0.25 BC + 0.20 Reach`), and Directory-Aware Deterministic Leiden CPM clustering.
- **Expanding Core MCKP Token-Budget Packer:** Strictly enforces `output_tokens <= budget_tokens` (exact `cl100k_base` BPE via `tiktoken-rs`) across Markdown, XML, and JSON formats, with a `< 4,000`-token locked-spine cascade.
- **Non-Intrusive External `redb` Cache & RFC 8785 JCS:** Stores compressed UASTs and Merkle-keyed LLM cards in OS-standard XDG/AppData cache directories (`~/.cache/context-bundler/...` or `%LOCALAPPDATA%\sys1own\context-bundler\...`) using RFC 8785 UTF-16 JCS and 1-byte domain-separated BLAKE3 tags (`0x01–0x06`) for two-tier early-cutoff invalidation.
- **Dual-Mode Bundling (`--no-llm` default vs `--llm`):** Runs 100% offline by default, or enables 2-pass Bottom-Up DAG Distillation across 7 async providers (`deepseek`, `openai`, `anthropic`, `gemini`, `openrouter`, `groq`, and `custom` `--base-url` with localhost keyless bypass), protected by a 4-Tier JSON Recovery Ladder and a Grounding Verifier guaranteeing `1.000` Emitted Anchor Purity.
- **Zero-Dependency Stdio MCP Server:** Exposes `get_repo_map`, `who_calls`, `get_symbol_contract`, `list_boundary_bridges`, and `check_context_freshness` over newline-delimited JSON-RPC 2.0 with strict `stdout` isolation.

---

## Installation

### Via Cargo
```bash
cargo install context-bundler
```

### Via `cargo-binstall` (Pre-built Binaries)
```bash
cargo binstall context-bundler
```

### From Source
```bash
git clone https://github.com/sys1own/context-bundler
cd context-bundler
cargo install --path crates/context-bundler
```

---

## Quickstart

### Deterministic Offline Mode (Default)
```bash
# Bundle the current repository into a 24k-token Markdown map
context-bundler . --budget 24000 --out REPO_CONTEXT_MAP.md

# Or using the explicit `bundle` subcommand, XML format, and subsystem focus
context-bundler bundle ./path/to/repo \
  --no-llm \
  --budget 16000 \
  --format xml \
  --focus src/auth \
  --stdout

# Restrict analysis to files modified since a git ref
context-bundler bundle . --diff HEAD~1 --budget 12000

# Inspect Tarjan SCC cycles, Kahn layers, and top central files
context-bundler inspect .

# Zero-LLM Merkle freshness verification (CI / pre-planning gate)
context-bundler check . --manifest REPO_CONTEXT_MAP.md
```

### LLM-Enriched Mode (`--llm`)
```bash
# 1. Estimate token usage and USD cost offline (zero network calls)
export DEEPSEEK_API_KEY="sk-..."
context-bundler bundle . --llm --provider deepseek --dry-run

# 2. Run 2-pass Bottom-Up DAG Distillation with grounding verification
context-bundler bundle . \
  --llm \
  --provider deepseek \
  --budget 24000 \
  --out REPO_CONTEXT_MAP.md

# 3. Local Ollama / vLLM (keyless localhost bypass)
context-bundler bundle . \
  --llm \
  --provider custom \
  --base-url http://127.0.0.1:11434/v1 \
  --model qwen2.5-coder:7b \
  --budget 24000
```

---

## Supported LLM Providers & Environment Variables

| Provider (`--provider`) | Default Model | Environment Variable |
|---|---|---|
| `deepseek` | `deepseek-chat` | `DEEPSEEK_API_KEY` |
| `openai` | `gpt-4.1-mini` | `OPENAI_API_KEY` |
| `anthropic` | `claude-3-5-haiku-latest` | `ANTHROPIC_API_KEY` |
| `gemini` | `gemini-2.5-flash` | `GEMINI_API_KEY` |
| `openrouter` | `google/gemini-2.5-flash` | `OPENROUTER_API_KEY` |
| `groq` | `llama-3.3-70b-versatile` | `GROQ_API_KEY` |
| `custom` | `qwen2.5-coder:7b` | `CONTEXT_BUNDLER_API_KEY` (optional for `localhost` / `127.0.0.1`) |

`CONTEXT_BUNDLER_API_KEY` overrides provider-specific environment variables. You can also manage defaults via `context-bundler config init` (`~/.config/context-bundler/config.toml`). Project-local `.context-bundler.toml` files are strictly forbidden from storing API keys.

---

## CLI Commands & Flags

- `context-bundler [PATH]` / `context-bundler bundle [PATH]`
  - `--budget <TOKENS>` (default: `24000`)
  - `--format <md|xml|json>` (default: `md`)
  - `-o, --out <FILE>` / `--stdout`
  - `--focus <PREFIX>` (repeatable)
  - `--diff <GIT_REF>`
  - `--no-llm` (default) / `--llm`
  - `--provider <NAME>` / `--model <ID>` / `--base-url <URL>` / `--dry-run` / `--strict` / `--max-concurrency <1..16>`
  - `--cache-dir <DIR>` / `--local-cache` / `--no-incremental`
- `context-bundler check [PATH] [--manifest <FILE>]`
- `context-bundler inspect [PATH] [--json]`
- `context-bundler cache {stats,clear [--llm-only],gc [--max-age-days 30]}`
- `context-bundler config {init [--force],show,path}`
- `context-bundler mcp [PATH]`

### Deterministic Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Success (or manifest is fresh under `check`) |
| `2` | Stale manifest detected (`repo_merkle` drifted from tracked source files) |
| `3` | Hard operational refusal (Security Firewall / host-path / path-traversal / invalid config) |
| `4` | Degraded grounding under `--strict` (`GFS_raw < 0.90` or `> 20%` deterministic fallback clusters) |
| `5` | Unrecoverable runtime, network, cache, or disk I/O error |

---

## MCP Server Integration

`context-bundler mcp [PATH]` runs a newline-delimited JSON-RPC 2.0 stdio MCP server with 100% of logs isolated to `stderr`.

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

### Antigravity (`mcp_config.json`)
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
1. `get_repo_map(budget_tokens?, focus?, format?)`
2. `who_calls(symbol_id, depth?)`
3. `get_symbol_contract(symbol_id)`
4. `list_boundary_bridges(kind?)`
5. `check_context_freshness()`

---

## License

MIT License — see [LICENSE](LICENSE).
