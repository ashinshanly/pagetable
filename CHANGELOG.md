# Changelog

All notable changes to **PageTable** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.1.0] - 2026-12-30

Developer onboarding, browser compatibility, and maintainer tooling release.

### Added
- **Live Interactive Browser Playground (`docs/playground/index.html`, `.github/workflows/pages.yml`)**: Deployed to GitHub Pages (`https://ashinshanly.github.io/pagetable`) running PageTable's real compiled ESM modules (`tokenizer.js`, `digest.js`, `nx-scanner.js`) with zero backend: Virtual Memory & Cost Lab, interactive Ring-3 NX red-team challenge, Cascade `forget()` DAG visualizer, and 1-click setup snippets.
- **`pagetable init <client>` CLI command (`src/cli/index.ts`)**: Generates and safely merges MCP or proxy configs for Claude Code (`--write` -> `.mcp.json`), Cursor (`.cursor/mcp.json`), Codex, Windsurf, Antigravity, and local HTTP proxy shell exports without overwriting existing `mcpServers`.
- **More runnable examples (`examples/`)**: Added OpenRouter SSE streaming (`06-openrouter-streaming.ts`), zero-dependency Python middleware (`07-python-agent-middleware.py`), and Cursor MCP config (`08-cursor-mcp.json`).
- **Maintainer & CI workflows (`.github/`)**: Added dedicated Ring-3 NX red-team bypass/false-positive issue form, bug/feature forms, PR checklist template, root `Dockerfile` for MCP `stdio` introspection, `"prepare": "npm run build"` for `npx github:ashinshanly/pagetable`, and automated tag release verification (`.github/workflows/release.yml`).
- **4 new regression tests**: Expanded automated test coverage to **104 passing tests** (`78` TypeScript tests across 21 suites + `26` Python SDK tests).

### Fixed
- **MCP `stdio` broken-pipe (`EPIPE`) resilience (`src/mcp/server.ts`)**: Gracefully closes `startMcpStdioServer()` when an editor or inspector closes `stdout` early instead of throwing an unhandled `EPIPE` error.
- **Universal ESM `buildPageDigest()` (`src/core/digest.ts`)**: Uses `TextEncoder` fallback when `Buffer` is absent so core digest, tokenizer, and NX scanner modules run natively across Node, browsers, Deno, Bun, and edge workers.

---

## [1.0.2] - 2026-12-29

Live LLM router compatibility and response header hardening release, verified end-to-end against live OpenRouter `/api/v1` endpoints.

### Fixed
- **Prefixed `/v1` router upstream URLs (`src/proxy/server.ts`)**: `buildUpstreamUrl()` now deduplicates trailing `/v1` and `/v1beta` segments on prefixed router base URLs (`https://openrouter.ai/api/v1`, `https://api.groq.com/openai/v1`, `https://api.fireworks.ai/inference/v1`, and `https://generativelanguage.googleapis.com/v1beta/openai`) instead of repeating `/v1/v1`.
- **Single-valued response headers (`src/proxy/server.ts`)**: `collectUpstreamResponseHeaders()` now merges headers case-insensitively and avoids duplicating `Content-Type` or `Access-Control-*` headers when upstream `fetch()` returns lowercase header keys.

### Added
- **Router & header regression suite (`tests/proxy.test.ts`)**: Brings total automated test count to **100 passing tests** (`74` TypeScript tests across 20 suites + `26` Python SDK tests).
- **Live LLM & real-corpus validation documentation (`README.md`)**: Documented live OpenRouter multi-page and `stream: true` SSE demand-paging metrics alongside 560+ file corpus results.

---

## [1.0.1] - 2026-12-29

Real-corpus hardening release across both TypeScript and Python SDKs (tested on 560+ real files across Python 3.12 stdlib, `node_modules`, plugin `SKILL.md` docs, i18n/emoji text, and minified bundles).

### Added
- **Streaming mid-flight demand paging (`src/proxy/server.ts`, `src/proxy/providers.ts`)**: `stream: true` proxy requests now inject virtual MMU tools (unless disabled via `tool_choice`), fast-path flush normal text and user tool calls with minimal buffering, and intercept streamed `mmu_page_fault` / `mmu_read_lines` / `mmu_search_swap` calls across OpenAI SSE, Anthropic SSE (preserving `thinking` + `signature`), Gemini SSE/JSON-array, and Ollama NDJSON.
- **32 new regression tests**: Expanded automated test coverage from 67 to **99 passing tests** (`73` TypeScript tests across 20 suites + `26` Python SDK tests).

### Fixed
- **NX scanner false positives (`src/security/nx-scanner.ts`, `sdk/python/pagetable_sdk/client.py`)**:
  - `NX-EXF-002`: Made `-F`/`-H` flag matching case-sensitive so `curl -fsSL https://...` is no longer quarantined as exfiltration; scoped Markdown inline-code backticks (`\`curl ...\``) and allowed static JSON localhost POSTs without secret cues.
  - `NX-UNI-003`: Preserved legitimate compound emoji ZWJ sequences, Indic/Arabic/Persian orthographic joiners (`U+200C`/`U+200D`), and typographic math joiners while still catching and stripping ASCII-embedded zero-width smuggling, `U+200B`, Unicode Tag block `U+E0000..U+E007F`, and Bidi overrides.
  - `NX-TOOL-001/002`, `NX-ROLE-001/002`, `NX-MEM-003/006`: Eliminated false positives on ordinary dev prose (`"run shell"`, `"run eval"`, ``Use `nc` ``), GitHub issue metadata (`System: macOS ...`, `Assistant: ...`), XML `<system>` configs, and Ring-2 contributor docs referencing `CLAUDE.md` while maintaining `10/10` Ring-3 benchmark attack detection.
- **PTE digest symbol priority and error classification (`src/core/digest.ts`, `sdk/python/pagetable_sdk/client.py`)**:
  - Restricted Markdown heading extraction to documentation/Markdown files so Python `#` comments and TAP `# Subtest:` lines no longer crowd out real `class` / `def` / `function` symbols.
  - Scoped diagnostic error-line extraction to tool outputs and `.log`/`.err`/`.out` files and filtered out passing test lines (`ok 1 -`, `✓`, `# fail 0`, `0 failed`) so healthy source files, READMEs, and passing test runs report zero false errors.
- **Single-line minified `pageFault()` slicing (`src/core/mmu.ts`, `sdk/python/pagetable_sdk/client.py`)**: Centered the truncated character window around the matched query offset instead of slicing from byte `0`, and added an explicit notice when a query has no direct match in the page.
- **Anthropic `cache_control` preservation (`src/proxy/providers.ts`)**: Preserved `cache_control` metadata and non-text blocks on `system`, `tool_result`, and text blocks even when Ring-0 secret redaction or compaction rewrites text.
- **Proxy `tool_choice: "none"` guard (`src/proxy/providers.ts`, `src/proxy/server.ts`)**: Skipped virtual MMU tool injection when callers explicitly disable tool calling (`tool_choice: "none"` on OpenAI/Ollama, `tool_choice.type === "none"` on Anthropic, or `mode: "NONE"` on Gemini).

---

## [1.0.0] - 2026-12-26

Initial public release of **PageTable** — Linux-style Virtual Memory, Hardware Protection Rings (Ring 0–3 + NX), and Cryptographic Cascade `forget()` for AI Agents, built with **zero external runtime dependencies** on Node.js 22 built-ins.

### Added

#### Core Virtual Memory Kernel (`src/core/`)
- **`PageTableMMU` (`src/core/mmu.ts`)**: Content-addressed virtual memory manager (`pg_<sha256[:12]>`) decoupling virtual context address space from physical context RAM, with `allocate()`, `pageFault()`, `search()`, `pin()`, `unpin()`, `releaseQuarantine()`, `fork()`, `listBranches()`, `diffBranches()`, `forget()`, `verifyCertificate()`, `compactMessages()`, `getStats()`, `getMemoryMap()`, and live telemetry `subscribe()`.
- **Eviction Engine (`src/core/eviction.ts`)**: Scan-resistant **Clock-Pro** (default, separating Cold one-time scan dumps from Hot working-set pages with a 2-pass second-chance clock hand), **LRU**, and ring-/taint-weighted **Utility** (`computePageUtility`) eviction policies, preserving pinned and Ring-0 kernel immutability.
- **KV-Cache Prefix Stability**: Automatic pinning of leading Ring-0 system prompts, zero-mutation passthrough for unchanged turns, and per-branch `kvCachePrefixStability` telemetry.
- **Zero-LLM Structural Digests (`src/core/digest.ts`)**: Deterministic extraction of JSON shapes/keys, Markdown headings, multi-language code/exception symbols, and error lines formatted into compact `[PAGETABLE PTE | ...]` descriptors.
- **BPE-Calibrated Tokenizer & Cost Model (`src/core/tokenizer.ts`)**: Linear `O(n)` zero-dependency `estimateTokens()` and `estimateCostUsd()` covering 2025/2026 models (`claude-sonnet-4-5`, `claude-opus-4-5`, `gpt-5`, `gpt-4.1`, `gemini-2.5-pro`, `gemini-2.5-flash`, `deepseek-r1`, `qwen-3-coder`, `llama-4-maverick`).
- **SQLite + FTS5 Backing Store (`src/core/store.ts`)**: Node.js 22 `node:sqlite` (`DatabaseSync`) persistence in WAL mode with manual FTS5 BM25 synchronization (excluding quarantined and erased pages), escaped query builder + `LIKE` substring fallback, and atomic Copy-on-Write (`forkBranch`) address-space cloning.

#### Transparent Multi-Provider Proxy & MCP Server (`src/proxy/`, `src/mcp/`)
- **Multi-Provider LLM Wire Proxy (`src/proxy/server.ts`, `src/proxy/providers.ts`)**: Drop-in HTTP proxy (default `:7331`) supporting **OpenAI** (`/v1/chat/completions`), **Anthropic** (`/v1/messages`), **Google Gemini** (`/v1beta/models/:model:generateContent` & `:streamGenerateContent`), and **Ollama** (`/api/chat`) with automatic compaction, zero-lag SSE/NDJSON streaming passthrough, per-request `X-PageTable-Branch` routing, and `X-PageTable-*` observability headers.
- **Invisible Mid-Flight Demand Page-Fault Loop**: Automatic injection and local `<2ms` interception of virtual MMU tools (`mmu_page_fault`, `mmu_read_lines`, `mmu_search_swap`) across up to `maxFaultHops` (default `4`) upstream turns without modifying client SDKs.
- **Model Context Protocol (MCP) Server (`src/mcp/protocol.ts`, `src/mcp/server.ts`)**: Zero-dependency JSON-RPC 2.0 server supporting MCP `2025-03-26` and `2024-11-05` over both **stdio** and **Streamable HTTP** (default `:7333`, `POST /mcp`, `DELETE /mcp`, `GET /health`), exposing 10 MMU tools (`mmu_store`, `mmu_page_fault`, `mmu_read_lines`, `mmu_search`, `mmu_pin`, `mmu_unpin`, `mmu_fork`, `mmu_diff`, `mmu_forget`, `mmu_stats`), 3 static resources + 1 template (`pagetable://stats`, `pagetable://pages`, `pagetable://branches`, `pagetable://page/{id}`), and 2 operational prompts (`mmu-memory-audit`, `safe-context-compaction`).

#### Mission Control Web UI, Terminal Monitor & CLI (`src/ui/`, `src/cli/`, `bin/`)
- **Mission Control Web UI (`src/ui/server.ts`, `src/ui/app.html`)**: Self-contained browser dashboard backed by a zero-dependency HTTP + SSE server (default `:7332`) with 15 REST/SSE endpoints (`/`, `/health`, `/api/snapshot`, `/api/events`, `/api/page/:id`, `/api/fault`, `/api/search`, `/api/pin`, `/api/fork`, `/api/diff`, `/api/forget`, `/api/verify-cert`, `/api/simulate/poison`, `/api/simulate/workload`, `/api/bench`).
- **ANSI `htop`-Style Monitor (`src/cli/top.ts`)**: Real-time terminal dashboard (`pagetable top`) displaying physical RAM/swap meters, Ring 0–3 badges, KV-cache stability, page table entries, and live kernel events.
- **CLI (`bin/pagetable.mjs`, `src/cli/index.ts`)**: Commands for `demo`, `ui`, `top`, `proxy`, `mcp`, `bench`, `forget`, `verify-cert`, `stats`, `help`, and `--version`.

#### Python SDK, Benchmarks, Examples & CI (`sdk/python/`, `src/bench/`, `examples/`, `tests/`)
- **Zero-Dependency Python SDK (`sdk/python/pagetable_sdk/`)**: Python 3.10+ stdlib-only `PageTableClient`, embedded SQLite+FTS5 `LocalMMU`, `PageTableMiddleware`, `@paged_tool` decorator, and OpenAI/Anthropic proxy environment helpers.
- **Deterministic 4-Strategy Benchmark Suite (`src/bench/runner.ts`, `src/bench/workload.ts`)**: Live, zero-API-key comparison of `Raw Append`, `Sliding Window (4k)`, `Naive Summarization`, and `PageTable MMU (Clock-Pro + NX)` across 15 engineering/compliance turns (`18,439` virtual tokens), 6 buried recall needles, 10 Ring-3 adversarial payloads, and a 3-hop GDPR provenance DAG (`87.9%` token reduction, `100.0%` recall, `100.0%` KV-cache stability, `100.0%` NX poisoning defense, `100.0%` cascade `forget()` completeness).
- **Runnable Examples & Test Suite**: 5 ready-to-run examples (`examples/01-openai-proxy.ts` through `examples/05-cascade-forget.ts`), 43 Node.js tests (`tests/*.test.ts`), 19 Python SDK tests (`sdk/python/tests/test_sdk.py`), and GitHub Actions CI (`.github/workflows/ci.yml`).
- **Documentation**: `docs/ARCHITECTURE.md`, `docs/BENCHMARKS.md`, `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`.

### Security
- **Hardware Protection Rings (`Ring 0`–`Ring 3`) & Taint Monotonicity (`src/security/rings.ts`)**: Fail-closed ring inference (`inferDefaultRing`), transitive provenance taint propagation, Ring-0/1 privilege-escalation denial, cross-session tainted `memory` poisoning gate, and breakout-resistant `<pagetable_nx_data>` fencing (`wrapNXData`).
- **7-Layer Deterministic NX Scanner (`src/security/nx-scanner.ts`)**: 38 rules covering `secret_exposure` (`NX-SEC-001`..`NX-SEC-010` + `redactSecrets`), `unicode_smuggling` (`NX-UNI-001`..`NX-UNI-003` with `U+E0000..U+E007F` decoding and zero-width deobfuscation re-scan), `prompt_injection` (`NX-INJ-001`..`NX-INJ-006`), `memory_poisoning` (`NX-MEM-001`..`NX-MEM-006`), `role_spoofing` (`NX-ROLE-001`..`NX-ROLE-003`, `NX-ROLE-002W`), `tool_hijack` (`NX-TOOL-001`..`NX-TOOL-005`), and `exfiltration_attempt` (`NX-EXF-001`..`NX-EXF-004`).
- **Provenance-DAG Cryptographic Cascade `forget()` (`src/security/erasure.ts`)**: BFS transitive closure (`computeCascadeClosure`), transactional row shredding + FTS5 compaction (`optimize`), independent `residualMatchesVerified === 0` verification, and deterministic `canonicalJson()` Ed25519 signing (`ErasureAuthority`) with 100% offline verification (`verifyErasureCertificate` / `pagetable verify-cert`).

[1.0.2]: https://github.com/ashinshanly/pagetable/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/ashinshanly/pagetable/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/ashinshanly/pagetable/releases/tag/v1.0.0
