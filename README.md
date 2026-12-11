# context-bundler and context-builder

A five-crate Rust workspace for lossless, verifiable round trips between a source repository and a compact, hash-sealed Intermediate Representation.

- **context-bundler** compacts a repository into a token-budgeted architectural map for LLM context windows, and encodes it into a sealed, compilable `cbir.v1` IR (`pack-ir`).
- **context-builder** turns a `cbir.v1` IR back into a native repository and proves the result with a five-gate verification stack (`compile`, `apply`, `verify`, `diff`).

Everything runs as a single statically linked binary per tool. Incremental caches live in OS-standard cache directories, so the target repository's `git status` is never dirtied.

## Workspace layout

| Crate | Kind | Role |
|---|---|---|
| `context-ir` | library (Layer 0) | `cbir.v1` schema, parser, emitter, validator, RFC 8785 JCS canonicalization, domain-separated BLAKE3 hashing, `BuildCertificate` |
| `context-bundler-core` | library | Firewall, tree-sitter polyglot frontend, Code-HIN graph, Tarjan/Kahn/Leiden analytics, MCKP packer, LLM providers, `pack_ir` encoder |
| `context-builder-core` | library | Staged workspace, router and cost governor, Stage 1-3 synthesis, repair loop, sandbox, gates, Mode 1 `compile`, Mode 2 `apply`, `diff`, MCP server |
| `context-bundler` | binary | `bundle`, `check`, `inspect`, `cache`, `config`, `pack-ir`, `mcp` |
| `context-builder` | binary | `compile`, `apply`, `verify`, `diff`, `mcp` |

```text
                         source repository
                                |
                                v
   +--------------------------------------------------------------+
   | context-bundler-core                                          |
   |  5-gate firewall -> tree-sitter UAST -> Code-HIN graph        |
   |  (Tarjan SCC, Kahn layers, Leiden clusters, centrality)       |
   +--------------------------------------------------------------+
            |                                        |
            | bundle                                 | pack-ir
            v                                        v
   token-budgeted map                  +-----------------------------+
   (md | xml | json)                   | context-ir                  |
                                       |  cbir.v1 (single or sharded)|
                                       |  + .cbir-base (exact bytes) |
                                       |  + .cbir.oracle (locked)    |
                                       +-----------------------------+
                                          |            |           |
                         compile (Mode 1) |   apply    |  --scaffold-only
                         clean-room LLM   |  (Mode 2)  |  (Mode 3, 0 LLM calls)
                                          v            v           v
                                  +--------------------------------------+
                                  | context-builder-core                 |
                                  |  router + cost governor              |
                                  |  Stage 1 plan -> Stage 2 skeleton    |
                                  |  Stage 3 bodies (Kahn waves)         |
                                  |  repair FSM + sandbox                |
                                  |  Gates 1-5 -> BuildCertificate       |
                                  +--------------------------------------+
                                                   |
                                                   v
                                    verified native repository
                                    (atomic staged commit)
```

## The `cbir.v1` format

`cbir.v1` is a line-anchored text format built from `@@kind ... @@end` directives with quad-tilde fenced payloads. It is designed to be diff-friendly, to be edited by humans or LLMs, and to be sealed by hashes.

- **Units.** Each function or method becomes either a BLU (behavior logic unit: signature, preconditions, postconditions, invariants, calls, constants, and a prose `logic` description) or a `@@verbatim` unit carrying its exact source.
- **Verbatim promotion.** A unit is pinned verbatim when it is trivially short (body of at most 5 lines and 120 tokens), or when it is unsafe, SIMD, a bit-twiddling or numerical kernel, a complex regex, or carries a pragma. Verbatim units are never sent to a model.
- **Layouts.** A single `.cbir.md` file, a sharded directory (`cbir-package.toml`, `index.cbir.toml`, plus `layers/*.cbir.md`), or a single deterministic portable `.cbir.zip` archive. `--layout auto` switches to sharded above 80,000 tokens and auto-infers `zip` whenever `--out` ends with `.zip` or `.cbir.zip`.
- **Sealing.** Every level carries a domain-separated BLAKE3 hash over JCS-canonical content: `0x01` exact bytes, `0x07` interface, `0x08` BLU spec or verbatim body, `0x09` module Merkle, `0x0A` boundary contract ledger, `0x0B` oracle lock, `0x0C` bundle root, `0x0D` diagnostic fingerprint. Unit identifiers are `u_` plus 10 hex characters.
- **Contracts.** A boundary ledger records HTTP, SSE and WebSocket endpoints, environment variables, CLI flags, FFI bridges and schema links, so a rebuild can be checked for boundary recall.
- **Oracle.** The repository's own tests are carried as a locked oracle (inline in the IR, in an external `.cbir.oracle` sidecar, or embedded inside a sharded directory / `.cbir.zip` via `--embed-oracle`). Any generated code is judged against it, and the model can never edit it.
- **Sidecars.** `--with-base` writes `.cbir-base`, a zstd-compressed exact-bytes snapshot used to restore lockfiles, binary assets, secret-bearing files and untouched files byte for byte. `--embed-base` places `base.cbir-base` directly inside a sharded directory or `.cbir.zip` so `context-builder apply` can auto-discover it without a manual `--base` flag.

## `cbir.v2` Dev-Mode

`cbir.v2` is a hashless, compact, human- and LLM-editable view of the same IR. It bridges losslessly to `cbir.v1`, so every v1 bundle, `.cbir.zip`, sharded directory and CLI/MCP command keeps working unchanged. `pack-ir --dev` never prunes a function: the document stays compilable.

- **Two states.** `mode=dev` is plain editable text. `mode=sealed` is the same text plus a `.cbir-state` sidecar that records every commitment (`context-builder seal`). A sealed document is verified fail-closed on load; any edit exits 3.
- **Compression** comes from stripping derived hashes, eliding `@defaults`, compact type syntax (`T?`, `T!E`, `[T]`), a compact encoding of the deterministic outline, bare call names when unambiguous, and moving the oracle and baseline out of band (`.cbir.oracle`, `.cbir-base`).
- **Fault-tolerant parsing, three tiers.** Tier 1 is the strict fast path. Tier 2 auto-heals deterministic noise: conversational prose, wrapper code fences, a missing `#!cbir v2` header, key aliases (`preconditions`/`requires` to `pre`, `postconditions`/`ensures` to `post`, `invariants` to `inv`, `deps`/`callees` to `calls`, `logic`/`body`/`steps` to `do`), stale hash keys, CRLF and indentation drift. Tier 3 skips the ambiguous block and asks for confirmation. Security findings (path traversal, secrets, undeclared crates in patch-added code, contradictory duplicate units) fail closed with exit 3 and are never healed.
- **Hashless reconciliation.** `apply` matches units to the baseline by pinned id, then module and name, then signature, call and body similarity (renames are recovered), then classifies each unit as untouched, dirty, added or removed. The locked oracle cannot change through v2 edits.
- **`@patch` overlays** (`@add`, `@edit`, `@remove`, `@rename`, `@intent`) can be appended to a document or applied from a file with `apply --patch` (strict) or `apply --patch --heal` (accepts repairs).

```bash
# Encode to a hashless dev IR (zero-LLM shown; drop --no-llm and add --encoder-provider to distill)
context-bundler pack-ir . --dev --no-llm --layout single --out project.cbir.md --with-base project.cbir-base --oracle-out project.cbir.oracle

# Repair, canonicalize, apply a (possibly damaged) LLM patch, seal
context-builder heal feature.cbir.patch --json
context-builder fmt project.cbir.md --check
context-builder apply project.cbir.md --base project.cbir-base --oracle project.cbir.oracle --patch feature.cbir.patch --heal --out out
context-builder seal project.cbir.md --out sealed.cbir.md --oracle project.cbir.oracle --base project.cbir-base

# Refresh the IR from the repository while keeping human @policy, @inv, @glossary and unit intent
context-bundler sync-ir . --ir project.cbir.md --out project.cbir.md --base project.cbir-base --no-llm
```

## Fidelity modes

| Mode | Command | LLM use | What you get | Fidelity guarantee |
|---|---|---|---|---|
| 1. Clean-room compile | `context-builder compile` | Stage 3 bodies for BLUs only | A new repository built from the IR alone | Gates 1-5 pass: interface parity, boundary recall, topology, native build, locked-oracle tests |
| 2. Differential apply | `context-builder apply --base` | Only units whose spec hash changed | The baseline with only dirty units (and their interface cone) rewritten | Untouched files and sibling functions are byte-identical to the baseline, plus Gates 1-5 |
| 3. Scaffold | `context-builder compile --scaffold-only` | None | Deterministic skeleton: exact signatures, types, verbatim units, sentinel bodies | Gates 1 and 2 only (structure), no behavior claim |

Sentinel bodies are `todo!("cbir: unimplemented")` (Rust), `raise NotImplementedError(...)` (Python), `throw new Error(...)` (TypeScript and JavaScript), `panic(...)` (Go) and `abort();` (C and C++).

## Installation

Minimum supported Rust version: `1.85.0` (edition 2024).

### From source

```bash
git clone https://github.com/sys1own/context-bundler
cd context-bundler
cargo install --path crates/context-bundler
cargo install --path crates/context-builder
```

### From crates.io

```bash
cargo install context-bundler
cargo install context-builder
```

### Pre-built archives

```bash
cargo binstall context-bundler
cargo binstall context-builder
```

Both binaries carry `[package.metadata.binstall]` metadata. Release archives are produced by the workflow template in `docs/ci/release.yml`.

## Quickstart

### Compact a repository for an LLM context window

```bash
context-bundler . --budget 24000 --out REPO_CONTEXT_MAP.md
context-bundler bundle ./path/to/repo --no-llm --budget 16000 --format xml --focus src/hin --stdout
context-bundler inspect . --json
context-bundler check . --manifest REPO_CONTEXT_MAP.md
```

`bundle --profile compilable` is an alias that delegates to `pack-ir`.

### Encode, rebuild, edit, re-apply

```bash
# 1. Encode. Zero-LLM structural IR, plus the exact-bytes baseline and locked oracle sidecars.
context-bundler pack-ir ./my-repo --no-llm --out my.cbir.md --with-base my.cbir-base --oracle-out my.cbir.oracle

# 1b. Or distill BLU logic with a Flash-tier model. Always project cost first (no network calls).
export DEEPSEEK_API_KEY="..."
context-bundler pack-ir ./my-repo --encoder-provider deepseek --dry-run
context-bundler pack-ir ./my-repo --encoder-provider deepseek --verify-encode --max-cost-usd 0.50 --out my.cbir.md

# 1c. Or emit a single self-contained portable `.cbir.zip` archive with embedded baseline and oracle.
context-bundler pack-ir ./my-repo --no-llm --out my.cbir.zip --embed-base --embed-oracle

# 2. Mode 3: deterministic scaffold, zero LLM calls, then a static audit.
#    Works identically on `.cbir.md`, a sharded directory, `index.cbir.toml`, or `.cbir.zip`.
context-builder compile my.cbir.zip --out scaffold --scaffold-only
context-builder verify my.cbir.zip --target scaffold --static-only

# 3. Mode 1: clean-room compile with Gates 1-5 and a certificate.
context-builder compile my.cbir.zip --out rebuilt --compiler-provider deepseek --dry-run
context-builder compile my.cbir.zip --out rebuilt --compiler-provider deepseek --max-cost-usd 0.75 --cert-out cert.json

# 4. Unpack a `.cbir.zip` to edit a BLU in a layer shard, diff, apply (auto-using embedded base), and repack.
context-builder unpack my.cbir.zip --out my-editable.cbir
context-builder diff my.cbir.zip my-editable.cbir
context-builder apply my-editable.cbir --out patched --max-cost-usd 0.25 --emit-patch changes.diff
context-builder pack my-editable.cbir --out my-updated.cbir.zip
```

## CLI reference

### `context-bundler`

| Command | Description |
|---|---|
| `context-bundler [OPTIONS] [PATH]` | Shorthand for `bundle` |
| `bundle` | Compile a repository into a token-budgeted architectural context map |
| `check` | Zero-LLM Merkle freshness verification (exits 0 if fresh, 2 if stale) |
| `inspect` | Code-HIN topology, Tarjan SCC cycles, Kahn layers, cross-boundary bridges |
| `cache stats \| clear \| gc` | Manage the external `redb` cache |
| `config init \| show \| path` | Manage `~/.config/context-bundler/config.toml` (API keys are redacted on display) |
| `pack-ir` | Encode a repository into a sealed, compilable `cbir.v1` IR, or with `--dev` a hashless `cbir.v2` IR |
| `sync-ir` | Re-scan a repository and 3-way merge it into an existing editable `cbir.v2` IR (human intent is preserved) |
| `mcp` | Stdio JSON-RPC 2.0 MCP server (repository map tools) |

`bundle` flags: `--budget` (default 24000), `--format md|xml|json`, `-o/--out`, `--stdout`, `--focus` (repeatable), `--diff <GIT_REF>`, `--no-incremental`, `--cache-dir`, `--local-cache`, `--no-llm` (default), `--llm`, `--provider`, `--model`, `--base-url`, `--dry-run`, `--strict`, `--max-concurrency`.

`pack-ir` flags: `--out` (default `project.cbir.md` for `single`, `project.cbir` for `sharded`, `project.cbir.zip` for `zip`), `--layout auto|single|sharded|zip`, `--with-base <FILE>`, `--embed-base`, `--oracle-out <FILE>`, `--embed-oracle`, `--no-llm`, `--encoder-provider`, `--encoder-model`, `--base-url`, `--api-key-env`, `--verify-encode`, `--dry-run`, `--max-cost-usd` (default 1), `--max-concurrency` (1..=16, default 6), `--cache-dir`.

### `context-builder`

All `context-builder` subcommands accept a single `.cbir.md` file, a sharded bundle directory, a direct path to `index.cbir.toml`, or a portable `.cbir.zip` archive.

| Command | Description |
|---|---|
| `compile <IR> --out <DIR>` | Mode 1 clean-room compilation, or Mode 3 with `--scaffold-only` (auto-loads embedded oracle) |
| `apply <IR> [--base <DIR\|.cbir-base>] --out <DIR>` | Mode 2 differential apply (auto-uses embedded `base.cbir-base` when `--base` is omitted) |
| `verify <IR> --target <DIR>` | Zero-LLM audit of an existing workspace (Gates 1-5; `--static-only` runs Gates 1, 2 and the leak scan) |
| `heal <FILE>` | Repair a damaged `cbir.v2` document or `@patch` file into canonical form (deterministic, zero LLM; `-w` writes, `--json` reports) |
| `fmt <FILE>` | Canonicalize a `cbir.v2` document (`-w` writes, `--check` exits non-zero on drift); refuses input that needs a fail-closed decision |
| `seal <IR> --out <PATH>` | Seal a `cbir.v2` dev document: record every commitment in `.cbir-state` and switch to `mode=sealed` (`--oracle`, `--base`) |
| `diff <OLD_IR> <NEW_IR>` | Two-tier Merkle diff and forward cone across any combination of file, directory, or `.cbir.zip` (`--json`) |
| `mcp <IR>` | Stdio JSON-RPC 2.0 MCP server for IR editing and incremental compile (re-seals sharded dirs and `.cbir.zip` atomically) |
| `unpack <ZIP> --out <DIR>` | Validate and extract a `.cbir.zip` archive into an editable directory with its sidecars |
| `pack <IR> --out <ZIP>` | Validate and deterministically pack an IR directory or `.cbir.md` (plus optional `--with-base` / `--oracle`) into a sealed `.cbir.zip` |

Shared `compile` and `apply` flags: `--oracle`, `--compiler-provider`, `--compiler-model`, `--repair-provider`, `--repair-model`, `--base-url`, `--api-key-env`, `--max-repairs` (default 3), `--max-concurrency` (default 4), `--max-cost-usd` (default 1), `--dry-run`, `--sandbox auto|container|apple-container|os|none`, `--allow-host-exec`, `--format-code`, `--skip-gates`, `--cert-out`, `--force`. `compile` adds `--scaffold-only`, `--resume <RUN_ID>` and `--base`. `apply` adds `--allow-lockfile-refresh`, `--emit-patch <FILE>`, `--in-place`, `--patch <FILE>` (apply a `@patch` overlay first) and `--heal` (accept deterministic repairs of a non-canonical patch).

### Exit codes (`context-builder`)

| Code | Meaning |
|---|---|
| `0` | Success, all requested gates passed |
| `2` | Drift or stale state (missing or stale baseline, stale lockfile, RTCE drift) |
| `3` | Validation or security refusal (invalid IR, oracle lock violation, outbound leak, sandbox unavailable, missing credentials) |
| `4` | Verification failed (compiler, tests or gates, repair budget exhausted). A structured failure report is printed to stderr; with `--cert-out` it is also written as `cbir.failure.v1` JSON |
| `5` | Runtime or I/O error |
| `6` | Cost cap exceeded; the stage and checkpoint are kept, resume with `--resume <RUN_ID>` |
| `7` | Interrupted; the stage and checkpoint are kept, resume with `--resume <RUN_ID>` |

### Failure report (exit 4)

On any gate failure, exhausted repair budget or circuit breaker, `compile`, `apply` and `verify` print a capped, structured report after the `error:` line instead of an opaque message:

```text
error: verification failed: repair_exhausted at Gate 3: unit u_0123456789 (crates/audit/src/gates.rs::Matrix::gate_high) wave 1: unit u_0123456789 exhausted 3 repair attempts
verification failure report
  gate:    Gate 3
  reason:  repair_exhausted
  units:
    - unit_id=u_0123456789 module_path=crates/audit/src/gates.rs symbol_name=Matrix::gate_high wave=1
  attempts:
    attempt 1 [Gate 3] fingerprint_0x0d=<64 hex> targets=1 outcome=patched, still failing
        crates/audit/src/gates.rs:11: error[E0308]: mismatched types
  final diagnostics:
    crates/audit/src/gates.rs:11: error[E0308]: mismatched types
  spend:   llm_calls=5 prompt_tokens=... completion_tokens=... cost_usd=...
  staged workspace kept at: <path>
  resume with: --resume <RUN_ID>
```

- `reason` is one of `repair_exhausted`, `circuit_breaker`, `diverging`, `gate_failed`, `oracle_incomplete`, `toolchain_failure`, `outside_repairable_set`, `unattributed`, `no_repair_model`, `repair_budget`, `outbound_leak`, `lock_violation`, `cost_cap` or `interrupted`.
- Failures that no function body controls are reported immediately and never spend repair calls: a toolchain fault (dependency resolution, linker, missing tool, interpreter, manifest, timeout) is named with its evidence and a hint, and a test run that executes fewer tests than the locked oracle declares is `oracle_incomplete`.
- Diagnostics are attributed to the unit that contains the failing line. A failure that cannot be attributed names no unit, rather than the first unit of the first module.
- With `--cert-out FILE`, a `cbir.failure.v1` JSON document (`passed: false`, gate, reason, units, attempts, top diagnostics, spend, sandbox backend, stage path, resume run ID) is written on exit 4, with a Markdown copy next to it (`FILE.md`).
- On exit 4 from a compile, the staged workspace is kept (build artifacts removed) and `--resume <RUN_ID>` continues from it.
- Repair prompts carry the failing gate, the failure locations with source excerpts, the condensed compiler output and the history of earlier attempts on the same units.

`context-bundler` uses `0` success, `2` stale manifest, `3` security or config refusal, `4` degraded grounding under `--strict`, `5` runtime error, and `6` encoder cost cap exceeded under `pack-ir`.

## Routing and the cost governor

- **Roles.** Three independently configurable model slots: encoder (`--encoder-model`, Flash tier, used by `pack-ir`), compiler (`--compiler-model`, Stage 3 bodies) and repair (`--repair-model`). Providers: `gemini`, `openai`, `anthropic`, `deepseek`, `openrouter`, `groq`, `custom` (any OpenAI-compatible endpoint; localhost needs no key).
- **Stages.** Stage 1 plans module order from the topology, Stage 2 emits the deterministic skeleton, Stage 3 asks for bodies one module at a time in Kahn waves. The model returns JSON `{module_path, extra_std_imports, units:[{uid, body_code}]}` and nothing else; signatures, types and verbatim units are always assembled from the IR, never generated.
- **Cost governor.** Every request reserves its worst-case cost before it is sent and settles with the provider's reported usage afterwards. Cached prompt tokens are billed at 10 percent. A run that would cross `--max-cost-usd` stops with exit 6 before sending, keeps its stage and checkpoints (`.cbir-run/ckpt.redb`), and `--resume <RUN_ID>` continues without re-requesting finished modules.
- **Dry run.** `--dry-run` prints module and unit counts and projected tokens and USD with zero network calls. Prices are a configured estimate per provider, not provider billing.
- **Prompt stability.** The Stage 3 system prompt (Block A) is byte-identical across requests so provider prefix caches apply.

## Verification: the five gates

| Gate | Check | Needs toolchain |
|---|---|---|
| 1. Interface parity | Every unit's signature and interface hash re-extracted from the output by tree-sitter matches the IR | no |
| 2. Boundary recall | Every contract in the ledger (endpoints, env vars, flags, FFI) is observed in the output | no |
| 3. Native build | The project's own build command runs in the sandbox | yes |
| 4. Locked-oracle tests | The IR's oracle tests run unmodified and must pass | yes |
| 5. Outbound leak scan | Generated code contains no secrets or host paths | no |

The run reports RTCE metrics: `interface_parity`, `boundary_recall`, `topology_jaccard`, `oracle_fidelity` and `untouched_byte_identity`, and writes a `BuildCertificate` (`--cert-out`).

**Commands.** `pack-ir` derives the build and test commands from the manifests. In a Cargo workspace they are workspace-wide (`cargo build --offline --workspace`, `cargo test --offline --workspace --no-fail-fast`), PyO3 `extension-module` crates are excluded from the native test run, and `python -m pytest` is only recorded when pytest can collect something. `context-builder` applies the same normalization to commands from older IRs. Before Gates 3 and 4, a one-time online prefetch (`cargo fetch`, `go mod download`, `npm ci --ignore-scripts`) populates the dependency cache so the offline gate commands can resolve it; set `CBIR_NO_PREFETCH=1` to disable it.

**Repair.** When Gate 3 or 4 fails, diagnostics are parsed (rustc, tsc, go, gcc, Python, panics), mapped to units, and a repair request is made. At most 3 attempts per unit and 6 per module. A repeated `0x0D` diagnostic fingerprint or diverging errors trip a circuit breaker (exit 4). The immutability guard allows repair patches only on BLU units, and in Mode 2 only on the dirty set; a patch to a verbatim unit is refused with exit 3, and a tampered oracle is refused with exit 3.

**Scaffold deferral.** In a scaffold, an environment variable or endpoint that is only read inside a function body cannot yet be observed. Gate 2 reports these as `deferred` and enforces them in Mode 1. Endpoints evidenced only in files the IR does not carry (for example a front-end HTML page) are reported as `outside the IR`.

**The certificate.** A `BuildCertificate` is a JCS-canonical content commitment: a BLAKE3 hash binding the IR root, oracle lock, output tree and metrics. It is not a cryptographic signature and proves nothing about who produced it.

## Security model

- **Inbound firewall (every file, before any model sees it).** Path confinement and ignore rules; a non-overridable secret denylist (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `*.sqlite*`, and more); binary, vendor and generated filters; an AST-scoped secret redactor (regex tiers plus keyword-gated entropy); and a host-path sanitizer that preserves source syntax.
- **Sandbox.** Gates 3 and 4 run in a container if available, then an OS backend (Windows Job Object), and otherwise only on the host with an explicit `--allow-host-exec`. The child environment is cleared and rebuilt from an allowlist, so API keys are never visible to generated code. Commands come from an allowlisted program set and reject shell metacharacters.
- **Oracle lock.** The oracle is hash-bound (`0x0B`). An edited oracle that does not re-seal, or a forged header lock, is refused with exit 3.
- **Outbound scan.** Freshly generated bodies are scanned for secret-shaped strings and host paths. Content that came from the IR (oracle, manifests, verbatim units, types) is exempt, because it was vetted inbound.
- **Credentials.** From environment variables or `~/.config/context-bundler/config.toml` only. A project-local `.context-bundler.toml` containing `api_key` or `secret` fails closed with exit 3. Outputs are written to a staging directory and committed atomically, so a failed run never leaves a half-built output.

### Credential precedence

1. `--api-key-env <NAME>` (the named variable)
2. `CONTEXT_BUNDLER_API_KEY`
3. The provider variable: `DEEPSEEK_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`
4. `~/.config/context-bundler/config.toml`
5. No key when `--base-url` targets `localhost`, `127.0.0.1` or `[::1]`

### Providers

| `--provider` | Default model | Variable |
|---|---|---|
| `deepseek` | `deepseek-flash` | `DEEPSEEK_API_KEY` |
| `openai` | `gpt-4.1-mini` | `OPENAI_API_KEY` |
| `anthropic` | `claude-3-5-haiku-latest` | `ANTHROPIC_API_KEY` |
| `gemini` | `gemini-2.5-flash` | `GEMINI_API_KEY` |
| `openrouter` | `google/gemini-2.5-flash` | `OPENROUTER_API_KEY` |
| `groq` | `llama-3.3-70b-versatile` | `GROQ_API_KEY` |
| `custom` | `qwen2.5-coder:7b` | `CONTEXT_BUNDLER_API_KEY` (optional on localhost) |

Model identifiers change; check your provider's model list before a paid run and override with `--encoder-model`, `--compiler-model` or `--repair-model`.

## MCP servers

Both tools expose a newline-delimited JSON-RPC 2.0 stdio server (`protocolVersion` `2024-11-05`); logs go to stderr.

### `context-bundler mcp [PATH]`

| Tool | Behavior |
|---|---|
| `get_repo_map` | The MCKP-packed structural context map (`budget_tokens`, `focus`, `format`) |
| `who_calls` | Bounded reverse-BFS caller lookup over the Code-HIN |
| `get_symbol_contract` | Signature, docstrings, invariants and direct callers of a symbol |
| `list_boundary_bridges` | Cross-boundary contract edges, filterable by kind |
| `check_context_freshness` | Compare the live repository Merkle digest to the cached manifest |

### `context-builder mcp <IR> [--base <DIR>]`

| Tool | Behavior |
|---|---|
| `read_ir_module` | Return one module of the IR with its Merkle hash |
| `patch_ir_module` | Edit BLU specs and list fields only, guarded by an optimistic `expected_merkle`; the result is validated before it is written |
| `compile_dirty_cone` | Report or run the Mode 2 cone against the baseline, subject to `--max-cost-usd` |
| `verify_roundtrip` | Run the static gates against a workspace |

With a `cbir.v2` IR the server adds the dev tools below (every input schema is JSON Schema 2020-12). Mutating tools write atomically, re-load what they wrote, and refuse sealed IRs; `expected_digest` (from `get_ir_overview`) is an optimistic lock. `patch_ir_module` refuses a v2 IR and points to these tools.

| Tool | Behavior |
|---|---|
| `get_ir_overview` | Mode, repo, defaults, policies, invariants, modules with unit counts, topology and the content digest |
| `read_ir_unit` | Canonical text of one unit plus its direct callees and callers |
| `search_ir_contracts` | Case-insensitive search over names, signatures, `pre`/`post`/`inv`/`errs` lines, intents, policies, invariants and topology |
| `apply_ir_delta` | Apply an `@patch` overlay transactionally (strict unless `heal=true`; security findings are refused) |
| `add_ir_unit` | Add units to a module (created when missing) |
| `set_ir_policy` | Add, replace or remove an `@policy` rule |
| `heal_and_validate_ir` | Repair text (or the IR on disk) and report recovery diagnostics and validator findings |
| `preview_dirty_cone` | Zero-LLM reconciliation: dirty units, forward cone, renames, projected LLM units |
| `compile_dev` | Differential compile of the dirty cone (`dry_run` defaults to true) |
| `seal_ir_package` | Seal the dev IR into `out` |

Register with Claude Code: `claude mcp add context-builder -- context-builder mcp project.cbir.md`.

## Measured results

These numbers were produced in a single session on Windows x86_64 with release binaries (`context-bundler` 20.5 MiB, `context-builder` 21.2 MiB). Wall times depend on the machine. Live LLM spend is computed by the tool from provider-reported token usage and a configured price table (`deepseek-flash`), so it is an estimate. The API balance endpoint (resolution of one cent) did not move.

### Zero-LLM at scale (`pack-ir --no-llm`, scaffold, round trip)

| Repository | Modules | Units (BLU / verbatim) | IR tokens (raw) | Encode wall | Scaffold Gates 1 / 2 |
|---|---:|---:|---:|---:|---|
| `context-bundler` (this repo) | 65 | 471 (310 / 161) | 247,935 (259,399), sharded | 1.6 s | 471/471 units; 8/8 endpoints (3 deferred) |
| `invar-agent` (Python, Rust/PyO3, FastAPI, JS; read-only) | 260 | 2,929 (1,836 / 1,093) | 1,674,222 (1,877,386), sharded | 7.3 s | 2,929/2,929 units; 135/135 endpoints (42 deferred, 1 outside the IR) |

- Zero-LLM IR is only 1.05x to 1.12x smaller than raw source: it keeps exact signatures, types, hashes and the oracle. Large compression comes only from LLM distillation of BLU logic, and was not measured at this scale because live distillation of large repositories was deliberately not run.
- `--dry-run` made 0 HTTP calls on both. The source repositories' `git status --porcelain` was identical before and after.
- Zero-edit round trip on this repository (`pack-ir --no-llm --with-base`, then `apply`): 0 dirty units, 0 LLM calls, 94 of 94 files byte-identical (`cmp`), `untouched_byte_identity=1.000`, 1.0 s. The full-workspace native build was skipped for this repository (`--skip-gates 3,4,5`).
- Secret hygiene: the API key from the local `.env` of `invar-agent` was searched for in every output byte and not found.

### Live Mode 1 and Mode 2 on a micro-project

A 7-file, 425-line Rust crate (`ledgerlite`, a money and ledger library with a verbatim kernel carrying `INVARIANT:` and `SAFETY:` annotations and 13 passing tests), model `deepseek-flash`.

| Step | LLM calls | Prompt / cached / completion tokens | Est. USD | Result |
|---|---:|---|---:|---|
| `pack-ir` dry run | 0 | projected 3,270 / - / 1,558 | 0.0026 projected | 6 BLU jobs |
| `pack-ir --verify-encode` | 7 | 4,371 / 2,432 / 4,090 | 0.0057 | 17 units (6 BLU, 11 verbatim), 0 self-check retries, 0 verbatim fallbacks |
| `compile` dry run | 0 | projected 7,529 / - / 1,020 | 0.0032 projected | 5 Kahn waves |
| `compile` (IR file copied alone to an empty directory) | 5 | 8,166 / 2,944 / 1,509 | 0.0031 | Gates 1-5 pass, 13/13 tests, 0 repairs, 27.1 s |
| `verify` | 0 | - | 0 | Gates 1-5 pass, exit 0, 13/13 tests |
| `diff` (one BLU edited) | 0 | - | 0 | 1 dirty unit, forward cone 0 |
| `apply --base` | 1 | 1,805 / 384 / 523 | 0.0010 | Gates 1-5 pass, 13/13 tests, 23.2 s |

- RTCE after `compile`: `interface_parity=1.000`, `boundary_recall=1.000`, `topology_jaccard=1.000`, `oracle_fidelity=1.000`.
- After `apply`, `diff -r` against the Mode 1 output shows one differing file (`src/money.rs`), and the emitted patch is a single hunk. The other 10 files and every sibling function are byte-identical (`untouched_byte_identity=1.000`).
- On a project this small the IR (10,521 tokens) is larger than the source (3,595 tokens), a ratio of 0.34x, because each unit carries 64-hex hashes and the oracle is stored inline. The IR is a verification vehicle, not a size optimization, at this scale.
- Compile spent 0.0031 USD against a 0.0032 projection.

### `cbir.v2` Dev-Mode

Measured with release binaries on Windows x86_64. Tokens are `cl100k_base`. "Semantic units" are the `@fn` units (v1 `@@unit` records); the whole document also carries verbatim types, imports, verbatim units and manifests, which must stay byte-exact for the compile to reproduce the source, so it compresses less. Both IRs are zero-LLM and the v2 oracle is stored out of band.

| Repository | Section | v1 | v2 | Ratio (bytes / tokens) |
|---|---|---|---|---|
| `context-bundler` (this repo) | whole document | 975,773 B / 289,830 tok | 496,061 B / 132,832 tok | 1.97x / 2.18x |
| `context-bundler` (this repo) | semantic units | 317,151 B / 104,676 tok | 138,319 B / 41,429 tok | 2.29x / 2.53x |
| `sys1own/shbt-power` (shallow clone; Rust, C, Python) | whole document | 528,023 B / 192,162 tok | 290,919 B / 100,696 tok | 1.82x / 1.91x |
| `sys1own/shbt-power` | semantic units | 155,252 B / 57,655 tok | 54,287 B / 22,712 tok | 2.86x / 2.54x |

- The semantic-unit target of 2.5x in tokens is met on both repositories. The whole document is not under 90k tokens on `shbt-power` (100.7k): about 160k bytes of it is verbatim source and a 39 KB JSON manifest that are kept byte-exact.
- `shbt-power` v2 `compile --scaffold-only` passes Gates 1 and 2 (`interface_parity=1.000`, `boundary_recall=1.000`, `untouched_byte_identity=1.000`) and `verify --static-only` exits 0. This run found and fixed a bug where the C/C++ visibility value `priv` was folded into the empty Rust private visibility, changing the interface hash.
- Mutation corpus: 34 damaged variants of one document (prose, fences, CRLF, BOM, missing header, key aliases, stale hashes, tabs, duplicates and more) recover to the same semantics in 34 of 34 cases (100%), healing is idempotent, and 400 randomly corrupted inputs cause no panic. Adversarial corpus (path traversal, secrets, undeclared crates, contradictory duplicates): 15 of 15 fail closed with exit 3.
- The recoverable tier only repairs formatting. Text that changes content (for example smart quotes inside a rule) is kept as written, not "healed".

Live run (`deepseek-flash`, 244-line three-module Rust crate `calcflow`, estimated spend about 0.02 USD against a 0.75 USD budget; every call preceded by `--dry-run`):

| Step | LLM calls | Prompt / cached / completion tokens | Est. USD | Result |
|---|---:|---|---:|---|
| `pack-ir --dev` | 9 | 4,376 / 1,152 / 4,535 | 0.0062 | 14 units (9 BLU, 5 verbatim), 0 self-check retries; IR 5,506 tokens vs 1,645 raw (0.30x) |
| `compile` (Mode 1) | 3 | 7,787 / 768 / 1,241 | 0.0033 | Gates 1-5 pass, 3/3 tests, 0 repairs |
| `apply --patch --heal` (damaged patch) | 1 | 1,115 / 512 / 223 | 0.0004 | Gates 1-5 pass, 3/3 tests; the 4 untouched files compared are byte-identical to the original (`untouched_byte_identity=1.000`) |
| `sync-ir` (new function in the repository; live, spend line not captured) | 9 projected | projected 3,855 / - / 1,918 | at most 0.0032 projected (cap 0.10) | `@policy` and `@inv` preserved; the new unit added |
| `seal` then `verify --static-only` | 0 | - | 0 | exit 0; a 1-byte flip in the oracle sidecar gives exit 3 (`oracle/lock violation`) |

- The damaged patch combined prose, a wrapper `cbir` fence, a missing `@end`, the `preconditions:`/`postconditions:`/`logic:` aliases and no unit ids. Strict `apply --patch` refused it with exit 3; `heal` rewrote it to canonical form; `apply --patch --heal` applied it.
- A first patch that also changed `summarize` to print a median was undone by the repair round, because the locked oracle test asserts the exact summary string. That attempt cost 0.0015 USD and is not counted in the table.
- On a project this small the distilled IR is larger than the source (0.30x); the format pays off on larger repositories.
- Sandbox backend: `os:job-object` (host execution with `--allow-host-exec`; no container runtime was used).

## Limitations

- A BuildCertificate is a content commitment, not a digital signature.
- Escaped UNC paths inside source string literals (`"\\\\server\\share"`) are not redacted by the host-path sanitizer.
- C and C++ scaffolds use a `__builtin_trap();` sentinel (it needs no header), which assumes GCC or Clang.
- Gate 2 can only observe what the IR carries; endpoints evidenced only in out-of-IR files are reported, not enforced.
- Gates 3 and 4 run the repository's own toolchain. Without a container or OS isolation backend they need `--allow-host-exec`.
- Live Mode 1 on very large repositories has not been exercised; use `--dry-run` and `--max-cost-usd` first.
- Zero-LLM static resolution is bounded and does not execute user code; dynamic reflection yields lower-bound call edges.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
cargo publish --dry-run -p context-ir      # then context-bundler-core, context-builder-core, context-bundler, context-builder
```

Publish in that order: `cargo publish --dry-run` for a dependent crate resolves its path dependencies from crates.io, so it can only pass after the crate before it has been published.

The workspace test suite (more than 120 tests) runs entirely offline: provider traffic is simulated with a local wiremock server, and the live-model protocol above is a separate manual campaign. CI and release workflow templates are in `docs/ci/ci.yml` and `docs/ci/release.yml`.

Licensed under the MIT License. See [LICENSE](LICENSE).
