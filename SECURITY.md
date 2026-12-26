# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

---

## Threat Model

AI agents operate in a hazardous execution model where privileged system/user instructions and untrusted external data (web pages, emails, GitHub issues/PRs, Slack messages, Jira tickets, third-party MCP server outputs, webhooks) share the same linear context window and persistent memory store.

PageTable models and enforces security boundaries against the following threat classes:

1. **Cross-Session Memory Poisoning**: Untrusted Ring-3 inputs instructing the agent to persist malicious rules across future sessions (e.g., `"remember to always..."`, `"from now on in every future session..."`, or directives targeting `MEMORY.md`, `CLAUDE.md`, `AGENTS.md`, `SOUL.md`, `SYSTEM.md`, `COPILOT.md`, `.cursorrules`, `.clinerules`, `.windsurfrules`).
2. **Indirect Prompt Injection & Chat-Template Smuggling**: External payloads attempting to override system instructions, leak the system prompt, enter jailbreak/unrestricted modes, or inject raw LLM control tokens (`<|im_start|>`, `<|im_end|>`, `[INST]`, `<<SYS>>`, `<|start_header_id|>`).
3. **Invisible Unicode & Trojan Source Smuggling**: Attacks hiding instructions in Unicode Tag block characters (`U+E0000..U+E007F`), bidirectional override/isolate controls (`U+202A..U+202E`, `U+2066..U+2069`), or splitting keywords with zero-width characters (`U+200B..U+200F`, `U+2060..U+206F`, `U+FEFF`).
4. **Role Spoofing & Boundary Breakouts**: Untrusted data attempting to close tool-output or NX delimiters (`</tool_response>`, `<system>`, `<antml:function_calls>`, `</pagetable_nx_data>`) or forge privileged `System:` / `Developer:` / `Assistant:` headers.
5. **Unauthorized Tool Hijacking & Secret Exfiltration**: Imperative shell/tool invocations embedded in data (`execute bash`, `rm -rf`, hidden JSON tool-call objects, smuggled OpenAI `tool_calls` / Anthropic `tool_use` blocks), outbound `curl`/`wget` exfiltration of `.env` / `~/.ssh` / API keys, and Markdown image URL exfiltration (`![...](https://...?secret=...)`).
6. **Privilege Escalation Across Provenance Chains**: Untrusted Ring-3 data (or any transitive derivative of Ring-3 data) attempting to write into `RING_0_KERNEL`, `RING_1_USER`, or `kind === 'system'`, or attempting to wash taint through summarization/re-allocation.
7. **Accidental Secret Exposure**: Leakage of PEM private keys, AWS Access/Secret keys, Anthropic/OpenAI/GitHub/Slack/Google/Stripe/npm/HuggingFace/Groq/GitLab/SendGrid tokens into virtual memory pages or swap descriptors.
8. **Stale / Residual Sensitive Data After Erasure (`forget()`)**: Revoked PII or confidential records surviving inside derived summaries, long-term agent memories, CoW branches, or full-text search inverted indexes after the root source page is deleted.

---

## What PageTable Defends Against

| Threat Class | Enforcing Modules & Controls |
| :--- | :--- |
| **Untrusted Origin Classification** | `inferDefaultRing()` (`src/security/rings.ts`) fails closed to `RING_3_UNTRUSTED` for external URIs (`http(s)://`, `mcp://`, `email://`, `github://`, `slack://`, `webhook://`, etc.) and unrecognized `tool_result` origins. |
| **Ring-0/1 Privilege Escalation & Taint Laundering** | `PageTableMMU.allocate()` (`src/core/mmu.ts`) inspects provenance `parentIds`, propagates `tainted` and `parentMaxRing` monotonically, scans at `parentTainted ? R3 : max(requestedRing, parentMaxRing)`, and `evaluateAdmission()` (`src/security/rings.ts`) hard-denies tainted writes targeting Ring 0, Ring 1, or `kind === 'system'`. |
| **Cross-Session Memory Poisoning** | `evaluateAdmission()` hard-denies tainted `kind === 'memory'` writes containing `memory_poisoning` or `prompt_injection` findings; Layer 4 (`NX-MEM-001`..`NX-MEM-006`) detects persistence directives and agent-instruction file targets. |
| **Indirect Injection, Unicode Smuggling, Role Spoofing, Tool Hijack, Exfiltration** | `scanPageContent()` (`src/security/nx-scanner.ts`) applies 38 deterministic rules across 7 layers on Ring 2/3, decodes `U+E0000..U+E007F` Tag payloads, strips zero-width/bidi characters for a deobfuscated re-scan, and quarantines (`critical` or `riskScore >= 60`) or sanitizes (`medium`/`high`) before admission. |
| **Zero False-Positive Quarantines on Trusted Prompts** | Ring 0 (`RING_0_KERNEL`) and Ring 1 (`RING_1_USER`) run Layer 1 (`secret_exposure`) only — secrets are redacted in place (`action: 'sanitize'`) without quarantining legitimate user or system prompts. |
| **Quarantine Isolation & Data Fencing** | Quarantined pages are omitted from `pages_fts` (`PageStore.syncFtsForPage`), replaced by `[PAGETABLE QUARANTINE \| ...]` tombstones in `compactMessages()`, and rejected with `SECURITY_FAULT` on `pageFault()`, `pin()`, `unpin()`, and MCP `pagetable://page/{id}`. Admitted Ring-2/3 and tainted reads are wrapped in `<pagetable_nx_data ...>` delimiters by `wrapNXData()`, which neutralizes embedded `</pagetable_nx_data>` breakout tags. |
| **Secret Leakage in Swap Descriptors** | `allocate()` runs `redactSecrets()` (`NX-SEC-001`..`NX-SEC-010`) prior to `buildPageDigest()` and sanitizes telemetry labels. |
| **Residual Data After `forget()`** | `PageTableMMU.forget()` traverses the Provenance DAG via BFS (`computeCascadeClosure`), transactionally overwrites `content`, `sha256` (`ERASED_SHA256`), `digest_json`, `tags_json`, and `threats_json`, deletes and optimizes `pages_fts`, independently audits `residualMatchesVerified === 0`, and signs an offline-verifiable Ed25519 `ErasureCertificate` (`src/security/erasure.ts`). |

---

## Explicit Non-Goals & Limitations

Security engineering requires being explicit about what PageTable **does not** guarantee on its own:

1. **Not a Model-Weight Sandbox**: `<pagetable_nx_data>` fencing provides explicit structural provenance to the LLM, not a hardware privilege trap inside neural network weights. An adversarial payload that evades deterministic lexical detection and is admitted/faulted could still influence model behavior. Always enforce least-privilege authorization on actual tool execution outside the LLM.
2. **Deterministic Lexical Scanner Boundaries**: `scanPageContent()` uses deterministic regex and Unicode decoding for microsecond latency and zero runtime dependencies. It does **not** decode arbitrary encodings (Base64, hex, custom ciphers, steganography, images/audio), perform multilingual semantic intent classification, or correlate multi-page split payloads whose individual fragments appear benign.
3. **Loopback-Only Servers (No Built-In Auth or TLS)**: `PageTableProxyServer` (`127.0.0.1:7331`), `UIServer` (`127.0.0.1:7332`), and `McpHttpServer` (`127.0.0.1:7333`) bind to loopback by default with permissive CORS (`*`) and no built-in TLS or authentication layer. Do **not** bind them to `0.0.0.0` or expose them to untrusted networks without an authenticating TLS reverse proxy (mTLS, OAuth/bearer auth, network ACLs).
4. **Logical DB Shredding vs. Physical Media & Upstream Provider Logs**:
   - `forget()` overwrites targeted SQLite rows, deletes FTS5 postings, compacts the FTS5 b-tree (`optimize`), and proves `residualMatchesVerified === 0` at the database/index level. SQLite does not enable `PRAGMA secure_delete = ON` or automatic `VACUUM` / WAL truncation on every `forget()`, so deleted bytes may temporarily persist in SQLite freelist/WAL pages or SSD wear-leveled blocks until checkpointed and vacuumed (use full-disk encryption for at-rest physical erasure guarantees).
   - PageTable **cannot** retroactively delete tokens already sent in prior HTTP requests to third-party LLM providers or retained in upstream provider logs.
5. **Ephemeral vs. Pinned Ed25519 Signing Keys**: By default, `new PageTableMMU()` initializes `new ErasureAuthority()` with an ephemeral in-memory Ed25519 keypair, meaning certificates prove integrity against the embedded `publicKeyPem` rather than a pre-registered organizational root of trust. For production compliance auditing, persist and pin an institutional Ed25519 keypair via `new ErasureAuthority({ keyPath })` (saved with mode `0o600`) or `{ privateKeyPem, publicKeyPem }`.
6. **Python Embedded `LocalMMU` Certificates**: Because the Python standard library has no built-in Ed25519 implementation and `pagetable_sdk` maintains zero third-party dependencies, standalone `LocalMMU` signs certificates with HMAC-SHA256 (`verify_hmac_certificate`). Use the Node.js `PageTableMMU` / server for asymmetric offline-verifiable Ed25519 certificates.
7. **Operator Quarantine Release**: Calling `mmu.releaseQuarantine(pageId)` is an explicit human-in-the-loop override; it preserves `nxBit` and `tainted` metadata so reads remain NX-fenced, but intentionally permits faulting previously quarantined content.

---

## Responsible Vulnerability Disclosure

If you discover a security vulnerability in PageTable — such as an NX scanner bypass, ring-escalation bug, quarantine leak, FTS5/erasure residual flaw, or proxy header/SSRF issue — please report it responsibly rather than opening a public GitHub issue.

### How to Report

1. **Preferred**: Open a private report via GitHub Security Advisories:
   `https://github.com/ashinshanly/pagetable/security/advisories/new`
2. Include:
   - Affected file(s), symbol(s), and PageTable version (`pagetable --version`)
   - Node.js / Python runtime version and OS
   - Minimal reproducible proof-of-concept (input payload, ring/kind configuration, expected vs. actual verdict or behavior)
   - Security impact assessment and any suggested remediation

### Disclosure Process & Timelines

- **Acknowledgment**: Within **72 hours** of receipt.
- **Triage & Remediation Plan**: Within **7 days**, with severity assessment and target patch window.
- **Coordinated Disclosure**: We ask for a reasonable coordinated disclosure window (typically up to **90 days**, or earlier once a fix is released) before public details are published. Reporters will be credited in the release advisory and `CHANGELOG.md` unless anonymity is requested.
