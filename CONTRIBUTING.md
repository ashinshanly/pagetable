# Contributing to PageTable

Thank you for your interest in contributing to **PageTable**. PageTable is built like an operating-system kernel component: small, deterministic, strictly typed, thoroughly tested, and free of runtime dependency bloat.

---

## 1. Local Setup

### Prerequisites

- **Node.js `>= 22.5.0`** (required for built-in `node:sqlite`, `node:test`, and ESM `NodeNext`)
- **npm** (bundled with Node 22)
- **Python `>= 3.10`** (CI tests on Python `3.12`) if working on `sdk/python/`

### Install & Verify

```bash
git clone https://github.com/ashinshanly/pagetable.git
cd pagetable

# Install devDependencies only (TypeScript + @types/node)
npm ci

# Strict TypeScript type-checking
npm run typecheck

# Compile dist/ and run the full Node.js test suite (node:test)
npm test

# Run the deterministic 4-strategy benchmark suite
npm run bench

# Run the zero-API-key Python SDK unit tests
python3 -m unittest discover -s sdk/python/tests -v
```

Helpful local dev commands:

```bash
npm run demo                                                  # End-to-end narrated terminal showcase
npm run ui                                                    # Launch Mission Control UI on http://127.0.0.1:7332
node --no-warnings=ExperimentalWarning ./bin/pagetable.mjs top --demo --once
```

---

## 2. Zero-Runtime-Dependency Policy

PageTable enforces a **strict zero-runtime-dependency invariant** across both runtimes:

- `package.json` MUST keep `"dependencies": {}`. Only build/typecheck tooling (`typescript`, `@types/node`) is allowed in `devDependencies`.
- `sdk/python/pyproject.toml` MUST keep `dependencies = []` (Python 3.10+ stdlib only).
- All TypeScript runtime code MUST rely exclusively on Node.js 22 built-ins (`node:sqlite`, `node:crypto`, `node:http`, `node:net`, `node:fs`, `node:path`, `node:readline`, `node:url`, `node:test`, `node:assert/strict`).

**Why**: Zero runtime dependencies guarantees instant cold starts, eliminates transitive supply-chain risk for a security-critical agent kernel, and keeps the entire codebase directly auditable. PRs that introduce runtime npm or PyPI dependencies will not be merged.

---

## 3. Architecture & Module Boundaries

Respect the strict layering boundaries below when adding or modifying code:

```text
src/
├── core/
│   ├── types.ts        # Canonical types & ProtectionRing enum (ZERO internal imports)
│   ├── tokenizer.ts    # O(n) BPE-calibrated token estimator & MODEL_PRICING
│   ├── digest.ts       # Zero-LLM structural digests & PTE descriptor formatter
│   ├── eviction.ts     # Clock-Pro, LRU, and Utility victim selection
│   ├── store.ts        # node:sqlite WAL + manual FTS5 persistence layer
│   └── mmu.ts          # PageTableMMU kernel orchestrating core + security
├── security/
│   ├── nx-scanner.ts   # 7-layer deterministic NX scanner & secret redactor
│   ├── rings.ts        # Ring inference, taint monotonicity, admission gate, NX fencing
│   └── erasure.ts      # ErasureAuthority (Ed25519), canonicalJson, BFS cascade closure
├── proxy/
│   ├── providers.ts    # OpenAI, Anthropic, Gemini, Ollama wire adapters + virtual MMU tools
│   └── server.ts       # Transparent HTTP proxy + mid-flight demand page-fault loop
├── mcp/
│   ├── protocol.ts     # JSON-RPC 2.0 MCP handler (10 tools, 4 resources, 2 prompts)
│   └── server.ts       # Stdio & MCP 2025-03-26 Streamable HTTP transports
├── ui/
│   ├── server.ts       # Mission Control HTTP + SSE server (15 endpoints)
│   └── app.html        # Self-contained zero-build dashboard UI
├── bench/
│   ├── workload.ts     # Deterministic engineering, security & GDPR workload generators
│   └── runner.ts       # 4-strategy live benchmark harness (zero mocked metrics)
├── cli/
│   ├── top.ts          # Zero-dep ANSI htop-style MMU monitor
│   └── index.ts        # Zero-dep CLI dispatcher
└── index.ts            # Public package exports
```

### Boundary Rules

1. **`src/core/types.ts` stays leaf-only**: Never import runtime modules into `types.ts`.
2. **`src/security/` depends only on `src/core/types.ts` and Node built-ins**: Keep security primitives pure, composable, and independently testable without SQLite or HTTP state.
3. **Frontends (`proxy`, `mcp`, `ui`, `cli`) go through `PageTableMMU`**: Do not bypass `PageTableMMU` to read or mutate `PageStore` tables directly; all writes must pass through Ring 0–3 admission, NX scanning, and telemetry.
4. **ESM & Strict TypeScript Conventions** (`tsconfig.json`):
   - `strict: true`, `noUncheckedIndexedAccess: true`, `noImplicitOverride: true`, `module: "NodeNext"`.
   - Always use `.js` extensions on relative ESM imports (e.g., `import { PageStore } from './store.js';`).
   - Avoid `any` and unchecked index access; prefer explicit type guards and narrowing.

---

## 4. Testing, Security & Benchmark Hygiene

- **Test Runner**: Write tests in `tests/*.test.ts` using Node's built-in `node:test` and `node:assert/strict`. All tests must be 100% deterministic and run offline with zero external API keys.
- **NX Scanner Rules (`src/security/nx-scanner.ts`)**: Any new detection rule MUST include:
  1. Positive red-team test cases in `tests/security.test.ts` proving detection and quarantine/sanitization.
  2. Negative regression tests proving zero false positives on legitimate Ring-0/Ring-1 prompts and typical Ring-2 source code.
  3. Linear-time regexes free of catastrophic backtracking (ReDoS).
- **Erasure & FTS5 Invariants**: Any change to `src/core/store.ts` or `src/security/erasure.ts` must preserve `residualMatchesVerified === 0`, quarantine exclusion from `pages_fts`, and offline Ed25519 verification rejecting single-field tampering.
- **Benchmark Integrity**: Never hardcode, cache across code changes, or mock metrics in `src/bench/runner.ts`. If you change workload or eviction behavior, re-run `node --no-warnings=ExperimentalWarning ./bin/pagetable.mjs bench --markdown` and update `docs/BENCHMARKS.md` if measured numbers change.

---

## 5. Pull Request Checklist

Before opening a pull request, verify every item (matching `.github/workflows/ci.yml`):

- [ ] **Zero runtime dependencies**: `package.json` (`dependencies: {}`) and `sdk/python/pyproject.toml` (`dependencies = []`) remain dependency-free.
- [ ] **Typecheck passes**: `npm run typecheck` exits with `0` and zero warnings/errors.
- [ ] **Build & Node test suite pass**: `npm test` builds cleanly and all tests pass.
- [ ] **Benchmarks run cleanly**: `npm run bench` completes deterministically with expected metrics.
- [ ] **Python SDK tests pass** *(if touching SDK, API, or schemas)*: `python3 -m unittest discover -s sdk/python/tests -v` passes.
- [ ] **Docs updated**: Relevant changes to architecture, CLI flags, security rules, or benchmarks are reflected in `docs/ARCHITECTURE.md`, `docs/BENCHMARKS.md`, `SECURITY.md`, or `CHANGELOG.md`.
- [ ] **Focused diff**: Changes stay scoped to the task with clear commit messages and rationale.
