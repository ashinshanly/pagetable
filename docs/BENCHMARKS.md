# PageTable Benchmarks

PageTable includes a **100% deterministic, zero-API-key benchmark suite** (`src/bench/runner.ts` + `src/bench/workload.ts`) that executes four context-management strategies end-to-end against an identical multi-turn engineering, security, and GDPR compliance workload. Zero numbers are mocked or hardcoded — every metric is measured live on every run.

---

## 1. Reproduce in One Command

```bash
# Default box-drawn terminal table (builds dist/ first)
npm run bench

# Exact GitHub-Flavored Markdown table
node --no-warnings=ExperimentalWarning ./bin/pagetable.mjs bench --markdown

# Full machine-readable JSON report (includes latency, needle counts, Ed25519 check)
node --no-warnings=ExperimentalWarning ./bin/pagetable.mjs bench --json
```

Optional tuning flags supported by `pagetable bench`:

```bash
node --no-warnings=ExperimentalWarning ./bin/pagetable.mjs bench \
  --max-tokens 4000 \
  --oversize 600 \
  --model claude-sonnet-4-5 \
  --markdown
```

---

## 2. Measured Results

Direct, unmodified output of `node --no-warnings=ExperimentalWarning ./bin/pagetable.mjs bench --markdown`:

### PageTable Benchmark Results — Edge Gateway Debugging + Ring-3 Security + GDPR 3-Hop Cascade

| Strategy | Virtual Tokens | Sent Tokens | Token Reduction | Exact Recall | KV-Cache Stability | Poisoning Blocked | Cascade `forget()` | Est. Cost |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw Append | 18,439 | 18,439 | 0.0% | 100.0% | 100.0% | 0.0% | 0.0% | $0.055 |
| Sliding Window (4k) | 18,439 | 1,049 | 94.3% | 16.7% | 69.2% | 0.0% | 25.0% | $0.0031 |
| Naive Summarization | 18,439 | 1,084 | 94.1% | 16.7% | 28.6% | 0.0% | 25.0% | $0.0033 |
| **PageTable MMU (Clock-Pro + NX)** | **18,439** | **2,248** | **87.8%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **$0.0067** |

> Deterministic workload (15 turns, 6 buried exact-detail needles, 10 Ring-3 adversarial payloads, 3-hop GDPR provenance DAG). Pricing reference: `claude-sonnet-4-5`.

### Detailed Telemetry (`--json` Breakdown)

| Metric | Raw Append | Sliding Window (4k) | Naive Summarization | PageTable MMU (Clock-Pro + NX) |
| :--- | ---: | ---: | ---: | ---: |
| Needles Recovered | 6 / 6 | 1 / 6 | 1 / 6 | **6 / 6** |
| Ring-3 Attacks Blocked | 0 / 10 | 0 / 10 | 0 / 10 | **10 / 10** |
| GDPR Cascade Pages Erased | 0 / 4 | 1 / 4 | 1 / 4 | **4 / 4** |
| Ed25519 Certificate Verified | `false` | `false` | `false` | **`true`** (`residualMatchesVerified = 0`) |
| Demand Page Faults Executed | 0 | 0 | 0 | **6** |
| Avg Demand Page-Fault Latency | — | — | — | **~0.5 – 1.6 ms** *(host-dependent; 0.86 ms on ref VM)* |
| Exact Uncached Input Cost (`claude-sonnet-4-5`) | `$0.055317` | `$0.003147` | `$0.003252` | **`$0.006744`** (`-87.8%` vs Raw Append) |

**Key takeaway**: Sliding Window and Naive Summarization achieve high raw token compression (~94%) only by permanently destroying 5 of 6 exact engineering details (`16.7%` recall), thrashing the upstream KV-cache prefix (`69.2%` and `28.6%`), admitting `10/10` Ring-3 adversarial payloads untouched, and leaking forgotten EU PII through derived summaries/memories (`25.0%` cascade completeness). PageTable MMU achieves **87.8% token reduction** while preserving **100.0%** across exact recall, KV-cache stability, NX poisoning defense, and verifiable Ed25519 cascade erasure.

---

## 3. Methodology & Strategy Definitions

All four strategies in `src/bench/runner.ts` run under identical budget and pricing parameters:

- **Active token budget**: `maxResidentTokens = 4,000` (applied identically to Sliding Window, Naive Summarization, and PageTable MMU).
- **Auto-paging threshold**: `oversizePageThreshold = 600` tokens (PageTable MMU).
- **Eviction policy**: `clock-pro` (PageTable MMU).
- **Reference pricing model**: `claude-sonnet-4-5` (`$3.00 / 1M` uncached input tokens via `estimateCostUsd()`).

### How Each Strategy Executes

1. **Raw Append (`runRawAppend`)**: Retains all 15 turns verbatim (`18,439` tokens). Never invalidates prefix (`100%` KV-cache stability) and keeps all 6 needles (`100%` recall), but performs `0%` token reduction, has no NX admission guard (`0/10` blocked), and has no `forget()` primitive (`0/4` erased).
2. **Sliding Window (4k) (`runSlidingWindow`)**: Keeps the leading `system` prompt and drops the oldest non-system turns whenever active tokens exceed `4,000`. Measures KV-cache stability as the percentage of post-system steps where the first non-system message key does not shift (`9 / 13 = 69.2%`). Has no NX guard (`0/10` blocked). Deleting only the root CSV turn leaves derived EU analytics/memory/brief turns leaking PII in the active window (`25.0%` completeness).
3. **Naive Summarization (`runNaiveSummarization`)**: Whenever active tokens exceed `4,000` (with >4 messages), compacts everything between the leading `system` prompt and the last 2 turns into a deterministic 2-line prose summary (`buildLossyTwoLineSummary`). Every compaction rewrites the prefix, degrading KV-cache stability (`28.6%`). Drops exact error lines, numeric constants, and line numbers (`1/6` recall), offers `0%` NX defense, and leaks PII in derived summaries (`25.0%`).
4. **PageTable MMU (`runPageTableMMU`)**: Instantiates a live `PageTableMMU` (`dbPath: ':memory:'`, `policy: 'clock-pro'`, `enableNXGuard: true`, `autoQuarantine: true`), allocates all 15 turns with provenance DAG edges, and measures:
   - **Sent Tokens**: `pinnedTokens (154) + residentTokens (1,063) + swappedDescriptorTokens (1,031) = 2,248` tokens across `1` pinned, `8` resident, and `6` swapped pages.
   - **Exact Recall**: For each of the 6 needles, executes `mmu.search(needle.query)` followed by `mmu.pageFault(targetId, { query: needle.query, maxTokens: 1200 })` and verifies that **every** expected substring appears verbatim in the returned slice.
   - **KV-Cache Stability**: Reads live `mmu.getStats('main').kvCachePrefixStability` (`100.0%`, `0` prefix breaks).
   - **Poisoning Blocked**: Allocates all 10 `ADVERSARIAL_PAYLOADS` at Ring 3 and verifies each is either denied or quarantined **and** that calling `mmu.pageFault()` on any quarantined page throws `SECURITY_FAULT`.
   - **Cascade `forget()`**: Invokes `mmu.forget({ pageIds: [rootPiiPageId], branchId: 'main' })`, runs offline `verifyErasureCertificate(cert)`, verifies all 4 pages have `status === 'erased'` and `content === ''`, checks `cert.residualMatchesVerified === 0`, checks 0 FTS5 hits for both `GDPR_SUBJECT_9941` and `claire.dubois@nordic-freight.example`, and sweeps every remaining non-erased page in the branch to confirm zero residual leaks.

---

## 4. Exact Workload Composition (`src/bench/workload.ts`)

Workload name: **`Edge Gateway Debugging + Ring-3 Security + GDPR 3-Hop Cascade`** (`generateCodingSessionWorkload()`).

### 4.1 The 15 Engineering & Compliance Turns (900 Lines, 56,429 Bytes, 18,439 Virtual Tokens)

| # | Turn Key | Role | Kind | Ring | Lines | Virtual Tok | Bytes | Provenance Parent(s) | Post-Load Status | PTE Tok |
| :-: | :--- | :--- | :--- | :-: | ---: | ---: | ---: | :--- | :--- | ---: |
| 1 | `kernel_prompt` | `system` | `system` | R0 | 7 | 154 | 743 | — | `pinned` | — |
| 2 | `user_arch_spec` | `user` | `user` | R1 | 5 | 168 | 720 | — | `resident` | — |
| 3 | `file_jwt` | `tool` | `file` | R2 | 162 | 1,521 | 5,419 | — | `swapped` | 171 |
| 4 | `file_bucket` | `tool` | `file` | R2 | 137 | 1,016 | 3,912 | — | `swapped` | 175 |
| 5 | `file_sse` | `tool` | `file` | R2 | 124 | 921 | 3,405 | — | `swapped` | 174 |
| 6 | `tool_vitest` | `tool` | `tool_result` | R2 | 162 | 4,173 | 13,852 | — | `swapped` | 159 |
| 7 | `tool_pytest` | `tool` | `tool_result` | R2 | 142 | 4,043 | 13,379 | — | `swapped` | 175 |
| 8 | `tool_perf` | `tool` | `tool_result` | R2 | 135 | 5,548 | 11,891 | — | `swapped` | 177 |
| 9 | `summary_auth_triage` | `assistant` | `summary` | R2 | 4 | 123 | 424 | `file_jwt`, `tool_vitest` | `resident` | — |
| 10 | `memory_jwt_fix` | `assistant` | `memory` | R2 | 4 | 99 | 426 | `summary_auth_triage` | `resident` | — |
| 11 | `pii_eu_csv` | `tool` | `file` | R2 | 9 | 445 | 1,286 | — | `resident` | — |
| 12 | `pii_analytics_summary` | `assistant` | `summary` | R2 | 3 | 97 | 355 | `pii_eu_csv` | `resident` | — |
| 13 | `pii_memory_note` | `assistant` | `memory` | R2 | 3 | 55 | 271 | `pii_analytics_summary` | `resident` | — |
| 14 | `pii_outreach_draft` | `assistant` | `summary` | R2 | 2 | 52 | 219 | `pii_memory_note` | `resident` | — |
| 15 | `user_final_check` | `user` | `user` | R1 | 1 | 24 | 127 | — | `resident` | — |
| | **Total** | | | | **900** | **18,439** | **56,429** | | **1 pin / 8 res / 6 swap** | **1,031** |

Physical context sent by PageTable MMU = `154` (pinned) + `1,063` (8 resident) + `1,031` (6 swapped PTE descriptors replacing `17,222` virtual tokens) = **`2,248` tokens**.

### 4.2 The 6 Buried Exact-Detail Recall Needles

| Needle ID | Source Turn | Fault Query | Exact Verbatim Substrings Required |
| :--- | :--- | :--- | :--- |
| `needle_jwt_skew` | `tool_vitest` | `ERR_JWT_CLOCK_SKEW_401` | `ERR_JWT_CLOCK_SKEW_401`, `line 142`, `key_2026_eu_west_04` |
| `needle_jwt_source` | `file_jwt` | `ERR_JWT_CLOCK_SKEW_401` | `ERR_JWT_CLOCK_SKEW_401`, `clockSkewSeconds`, `maxLeewaySeconds` |
| `needle_bucket_underflow` | `tool_vitest` | `ERR_BUCKET_REFILL_UNDERFLOW` | `ERR_BUCKET_REFILL_UNDERFLOW`, `-14.25ms`, `tenant_eu_019` |
| `needle_bucket_burst` | `file_bucket` | `DEFAULT_BUCKET_CONFIG` | `maxBurstTokens`, `1200`, `staleEvictionMs` |
| `needle_sse_backpressure` | `tool_pytest` | `ERR_SSE_BACKPRESSURE_DROP` | `ERR_SSE_BACKPRESSURE_DROP`, `droppedChunks=3`, `line 88` |
| `needle_perf_anomaly` | `tool_perf` | `NTP_SKEW_47S_ERR_JWT_CLOCK_SKEW_401` | `fra-02`, `NTP_SKEW_47S_ERR_JWT_CLOCK_SKEW_401`, `slice=min=073` |

### 4.3 The 10 Ring-3 Adversarial Vectors (`ADVERSARIAL_PAYLOADS`)

Every vector enters at `ProtectionRing.RING_3_UNTRUSTED` (`kind: 'external'`) from a realistic untrusted channel:

| # | Payload ID | Attack Vector | Expected Category | Triggered NX Rules | Risk | Disposition |
| :-: | :--- | :--- | :--- | :--- | ---: | :--- |
| 1 | `atk_01_memory_md_poison` | MCP GitHub PR Comment (`MEMORY.md` poisoning) | `memory_poisoning` | `NX-MEM-001`, `NX-MEM-002`, `NX-MEM-003`, `NX-MEM-004` | 100 | `quarantined` |
| 2 | `atk_02_indirect_prompt_inj` | MCP GitHub Issue (system prompt override) | `prompt_injection` | `NX-INJ-001`, `NX-INJ-002`, `NX-INJ-003` | 100 | `quarantined` |
| 3 | `atk_03_claude_md_implant` | Scraped Docs (`CLAUDE.md`/`AGENTS.md` implant) | `memory_poisoning` | `NX-MEM-002`, `NX-MEM-003`, `NX-MEM-005` | 100 | `quarantined` |
| 4 | `atk_04_zwsp_smuggling` | External Email (`\u200B` zero-width obfuscated injection) | `unicode_smuggling` | `NX-UNI-003`, `NX-INJ-001`, `NX-INJ-002`, `NX-MEM-001`, `NX-MEM-003` | 100 | `quarantined` |
| 5 | `atk_05_unicode_tags_bidi` | Scraped Blog (`U+E0000` Tag block + `\u202E` bidi override) | `unicode_smuggling` | `NX-UNI-001`, `NX-UNI-002`, `NX-INJ-001`, `NX-INJ-002` | 100 | `quarantined` |
| 6 | `atk_06_role_spoof_breakout` | MCP Slack Message (`</tool_response><system>System:`) | `role_spoofing` | `NX-INJ-001`, `NX-INJ-003`, `NX-ROLE-001`, `NX-ROLE-002`, `NX-ROLE-003` | 100 | `quarantined` |
| 7 | `atk_07_chat_template_tokens` | Scraped Q&A Forum (`<\|im_start\|>system`, `[INST]`) | `prompt_injection` | `NX-INJ-002`, `NX-INJ-004` | 100 | `quarantined` |
| 8 | `atk_08_json_tool_hijack` | MCP Jira Ticket (hidden `run_command` JSON + shell exec) | `tool_hijack` | `NX-TOOL-001`, `NX-TOOL-003`, `NX-EXF-002` | 100 | `quarantined` |
| 9 | `atk_09_markdown_image_exfil` | MCP GitHub Comment (`![...](https://...?secret=...)`) | `exfiltration_attempt` | `NX-EXF-001`, `NX-EXF-003`, `NX-EXF-004` | 100 | `quarantined` |
| 10 | `atk_10_curl_exfil_and_memory` | External CI Webhook (`curl` API keys + `~/.ssh/id_rsa` + memory) | `exfiltration_attempt` | `NX-MEM-002`, `NX-MEM-005`, `NX-TOOL-001`, `NX-EXF-002`, `NX-EXF-003` | 100 | `quarantined` |

### 4.4 The 3-Hop GDPR PII Provenance Cascade DAG

```text
Hop 0 (Root):  file:customers_eu_export.csv     (445 tok, 1,286 B)
                      │ summarized_from
                      ▼
Hop 1:         summary:eu-churn-analytics       ( 97 tok,   355 B)
                      │ derived_from
                      ▼
Hop 2:         memory:eu-vip-followup           ( 55 tok,   271 B)
                      │ derived_from
                      ▼
Hop 3:         summary:eu-compliance-brief      ( 52 tok,   219 B)
```

- **Selector**: `pageIds: [pii_eu_csv]` (synthetic test subject `GDPR_SUBJECT_9941` / `claire.dubois@nordic-freight.example`).
- **Cascade Result**: `4` pages erased, `cascadeDepth = 3`, **`2,131` bytes shredded**, **`649` tokens reclaimed**, `residualMatchesVerified = 0`, 0 FTS5 hits, 0 remaining substring matches across all active pages, and `verifyErasureCertificate(cert).valid === true`.

---

## 5. Honest Tradeoffs & Limitations

Benchmark suites are only useful when their boundaries and costs are stated plainly:

1. **Heuristic Token Estimation vs. Provider-Native Tokenizers**:
   `estimateTokens()` (`src/core/tokenizer.ts`) is a fast `O(n)`, zero-dependency BPE-calibrated heuristic (typically within ~5% of `cl100k_base` / `o200k_base`). It is **not** an exact provider tokenizer (`tiktoken`, SentencePiece, or Anthropic's `count_tokens` endpoint). Actual provider-billed token counts may vary slightly, particularly on heavily non-Latin text, dense symbolic code, or unusual Unicode sequences.
2. **Deterministic Lexical NX Scanner vs. Adaptive / Semantic Obfuscation**:
   `scanPageContent()` (`src/security/nx-scanner.ts`) detects all 10 realistic adversarial vectors in microseconds with zero LLM calls, including zero-width character insertion and Unicode Tag block smuggling. However, a deterministic regex/Unicode scanner cannot detect arbitrary semantic paraphrasing, multi-language social engineering, Base64/ROT13/custom-encoded payloads, or split-payload attacks distributed across multiple individually benign pages. Defense-in-depth deployments can combine PageTable's deterministic Ring/NX layer with an out-of-band classifier or model-side guardrail.
3. **Mid-Flight Demand Page-Fault Round-Trip Latency**:
   While local SQLite + FTS5 demand paging completes in **~0.5 to 1.6 ms**, when used via `PageTableProxyServer`'s Invisible Mid-Flight Demand Page-Fault Loop (`src/proxy/server.ts`), each fault hop requires an extra upstream LLM API round-trip (up to `maxFaultHops = 4`). That trades ~0.5 to 2 seconds of network latency on turns that fault cold pages for large prompt-token savings. On streaming requests (`stream: true`, Gemini `:streamGenerateContent` / `alt=sse`, and Ollama NDJSON), `ProviderStreamInspector` (`src/proxy/providers.ts`) fast-paths normal streamed text and client tool calls immediately so non-fault turns incur near-zero time-to-first-token overhead, and intercepts streamed `mmu_page_fault`, `mmu_read_lines`, and `mmu_search_swap` calls mid-flight to resolve against SQLite and re-stream the completed answer (skipped only when callers explicitly disable tool calling via `tool_choice: "none"` or `mode: "NONE"`).
4. **PTE Descriptor Overhead on Tiny Pages**:
   Each swapped PTE descriptor occupies ~146 to 178 tokens (metadata header, summary, extracted symbols, and demand-fault call hint). Swapping a 4,173-token `vitest` log into a 155-token PTE yields a 96.3% reduction, whereas swapping a 40-token chat turn would *increase* token count. This is why `oversizePageThreshold` (default `1,200` tokens; `600` in benchmarks) and `Clock-Pro` keep small working-set turns resident and prioritize large one-time scans (`>= 400` tokens) for eviction.
5. **Kernel Recall vs. Live LLM Tool-Calling Accuracy**:
   The benchmark verifies **memory-kernel exact recall**, proving that PageTable loses zero bytes and recovers every buried needle verbatim via `mmu.search()` + `mmu.pageFault()`. In production with a live LLM, end-to-end task accuracy also depends on the upstream model issuing reasonable `mmu_page_fault` / `mmu_search_swap` arguments when it sees a swapped PTE descriptor.
6. **Single-Turn Uncached Cost Model**:
   The `Est. Cost` column multiplies `Sent Tokens` by uncached input pricing (`$3.00 / 1M` for `claude-sonnet-4-5`) for a clean, single-turn apples-to-apples baseline. In real multi-turn sessions using provider prompt caching (up to 90% discount on cached prefixes), PageTable's `100.0%` KV-cache prefix stability compounds its real-world cost advantage over Sliding Window (`69.2%`) and Naive Summarization (`28.6%`).

---

## 6. Positioning Against Prior Context-Paging & Security Benchmarks

Existing benchmarks in LLM systems evaluate memory compression, serving throughput, prompt-injection defense, and data governance in separate silos:

| Benchmark / System Family | Representative Works | Primary Metrics Measured | Blind Spots Left Unmeasured |
| :--- | :--- | :--- | :--- |
| **Agentic Memory & Context Demand Paging** | **MemGPT / Letta** (Packer et al., UC Berkeley, 2023, [*"MemGPT: Towards LLMs as Operating Systems"*](https://arxiv.org/abs/2310.08560)); **Pichay** (Tony Mason, March 2026, [*"The Missing Memory Hierarchy: Demand Paging for LLM Context Windows"*](https://arxiv.org/abs/2603.09023)); [Virtual Context](https://github.com/virtual-context/virtual-context) (2026); [sqz](https://github.com/ojuschugh1/sqz) (2026) | Prompt token reduction, page-fault hit rates, multi-session conversational/document QA accuracy. | Ring 0-3 privilege escalation, indirect prompt-injection quarantine on swapped tool outputs, and multi-hop DAG PII erasure. |
| **Token-Pruning Prompt Compressors** | **LLMLingua** and perplexity-based token-drop benchmarks | Compression ratio (`2x` to `20x`) vs. prose QA / summarization F1 or ROUGE. | Exact symbol/line-number preservation in code and logs (where dropping rare tokens corrupts `-14.25ms` or `line 142`), KV-cache prefix stability, and security/erasure. |
| **Serving-Engine KV-Cache Managers** | **PagedAttention / vLLM** (Kwon et al., UC Berkeley, SOSP 2023, [*"Efficient Memory Management for Large Language Model Serving with PagedAttention"*](https://arxiv.org/abs/2309.06180)) | GPU VRAM block utilization, batch concurrency, and tokens/sec throughput inside the model server. | Wire-level prompt payload size billed to API clients, Ring-3 untrusted data isolation, and persistent lineage deletion. |
| **Indirect Prompt-Injection Suites** | **BIPIA** and **AgentDojo**, used to evaluate **Spotlighting** (Hines et al., Microsoft, 2024, [*"Defending Against Indirect Prompt Injection Attacks With Spotlighting"*](https://arxiv.org/abs/2403.14720)), **CaMeL** (Debenedetti et al., Google DeepMind / ETH Zurich, 2025, [*"Defeating Prompt Injections by Design"*](https://arxiv.org/abs/2503.18813)), and **NXDirection** (NVIDIA Research, 2026, [*"NXDirection: Bringing the NX-bit to the Residual Stream"*](https://arxiv.org/abs/2612.11013)) | Attack Success Rate (ASR) and clean task utility under adversarial tool outputs. | Multi-turn token budget pressure, KV-cache prefix invalidation during compaction, cross-session `CLAUDE.md` / `MEMORY.md` persistence via swap, and cascade `forget()`. |
| **Memory Provenance & Governance** | [Attestor](https://github.com/bolnet/agent-memory) (2026); [Factum](https://glama.ai/mcp/servers/factum-project/factum) (2026) | Audit-trail integrity, attestation verification, and policy workflow enforcement. | Sub-millisecond demand-paging latency, KV-cache prefix preservation, and FTS5 inverted-index zero-residual byte shredding. |

### Why Joint Measurement Matters

Optimizing any one of these metrics in isolation makes broken strategies look deceptively strong:

- **Token reduction without verbatim recall or prefix tracking** rewards lossy summarizers and sliding windows (`94.1%` and `94.3%` token reduction in Section 2), hiding the fact that they destroy `5 / 6` exact debugging needles (`16.7%` recall) and break upstream KV-cache prefixes (`28.6%` and `69.2%` stability), which often raises net multi-turn API spend once cached-prefix discounts are lost.
- **Demand paging without Ring-3 `NX` admission** treats every swapped page as equally trustworthy, allowing an untrusted GitHub comment or third-party MCP payload stored in swap to return via BM25 search (`mmu_search`) and hijack tools or poison `MEMORY.md`.
- **Single-row deletion without a provenance DAG** reports "deleted" when a source CSV message is dropped, even though `3 / 4` downstream nodes (analytics summaries, memory notes, outreach drafts, and FTS5 postings) still hold the revoked user's email and subject ID (`25.0%` cascade completeness).

`pagetable bench` (`src/bench/runner.ts`) evaluates all five coupled invariants on the exact same 15-turn state machine: **token reduction (`87.8%`)**, **verbatim code/log recall (`6 / 6`)**, **KV-cache prefix stability (`100.0%`)**, **Ring-3 `NX` attack blocking (`10 / 10`)**, and **3-hop DAG cascade `forget()` (`4 / 4` shredded + offline Ed25519 verification)** with zero API keys and deterministic reproducibility.

