/**
 * PageTable — Linux-style Virtual Memory, Hardware Protection Rings (Ring 0–3 + NX),
 * and Cryptographic Cascade `forget()` for AI Agents.
 *
 * Public library entry point. Zero external npm runtime dependencies.
 */

// Core types & enums
export {
  ProtectionRing,
  type AllocateOptions,
  type AllocateResult,
  type BranchDiff,
  type BranchInfo,
  type ChatMessage,
  type CompactedContext,
  type ErasureCertificate,
  type EvictionPolicyName,
  type MemoryMapSnapshot,
  type MemoryPage,
  type MMUConfig,
  type MMUStats,
  type NXScanResult,
  type PageDigest,
  type PageFaultResult,
  type PageKind,
  type PageStatus,
  type PageTableEntry,
  type ProvenanceEdge,
  type SearchHit,
  type TelemetryEvent,
  type TelemetryEventType,
  type ThreatCategory,
  type ThreatFinding,
  type ThreatSeverity,
} from './core/types.js';

// Core MMU kernel, tokenizer, digest, eviction & SQLite store
export {
  PageTableMMU,
  createMMU,
  type ForgetSelector,
  type PageFaultOptions,
  type ResolvedMMUConfig,
} from './core/mmu.js';

export {
  MODEL_PRICING,
  estimateCostUsd,
  estimateTokens,
  resolveModelPricing,
  type ModelPricing,
} from './core/tokenizer.js';

export { buildPageDigest, formatPageDescriptor } from './core/digest.js';
export { computePageUtility, selectEvictionVictims } from './core/eviction.js';
export {
  ERASED_DIGEST,
  ERASED_SHA256,
  PageStore,
  type ErasedPageRecord,
} from './core/store.js';

// Hardware Protection Rings, 7-layer NX Guard & Cryptographic Ed25519 Erasure
export { redactSecrets, scanPageContent } from './security/nx-scanner.js';
export {
  evaluateAdmission,
  inferDefaultRing,
  isNXProtected,
  wrapNXData,
  type AdmissionDecision,
  type AdmissionOptions,
} from './security/rings.js';
export {
  ErasureAuthority,
  canonicalJson,
  computeCascadeClosure,
  verifyErasureCertificate,
  type ErasureAuthorityOptions,
} from './security/erasure.js';

// Transparent Drop-In LLM Wire Proxy (OpenAI, Anthropic, Gemini, Ollama)
export {
  PageTableProxyServer,
  VIRTUAL_MMU_TOOLS,
  VIRTUAL_MMU_TOOL_NAMES,
  appendVirtualToolResults,
  applyCompactedMessages,
  detectProvider,
  extractGeminiModelFromPath,
  extractMessages,
  extractVirtualMmuToolCalls,
  isVirtualMmuToolName,
  stripProviderPrefix,
  type ExtractedMessages,
  type ProviderKind,
  type ProxyConfig,
  type ProxyMetrics,
  type ProxyUpstreams,
  type VirtualMmuToolCall,
  type VirtualMmuToolName,
  type VirtualToolResult,
} from './proxy/server.js';

// Model Context Protocol (MCP) Stdio + Streamable HTTP Server
export {
  JSON_RPC_ERROR_CODES,
  MCP_LATEST_PROTOCOL_VERSION,
  MCP_PROMPT_DEFINITIONS,
  MCP_RESOURCE_TEMPLATES,
  MCP_STATIC_RESOURCES,
  MCP_SUPPORTED_PROTOCOL_VERSIONS,
  MCP_TOOL_DEFINITIONS,
  MCPProtocolHandler,
  McpHttpServer,
  SERVER_INFO,
  startMcpStdioServer,
  type JsonRpcError,
  type JsonRpcId,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type MCPProtocolHandlerOptions,
  type McpHttpServerOptions,
  type McpPromptArgument,
  type McpPromptDefinition,
  type McpResourceDefinition,
  type McpResourceTemplate,
  type McpStdioHandle,
  type McpStdioOptions,
  type McpTextContent,
  type McpToolCallResult,
  type McpToolDefinition,
} from './mcp/server.js';

// Mission Control Web UI & Live SSE Server
export { UIServer, type UIServerOptions } from './ui/server.js';

// Deterministic Workloads & 4-Strategy Benchmark Suite
export {
  ADVERSARIAL_PAYLOADS,
  generateCodingSessionWorkload,
  injectDemoPoisonAttack,
  runInteractiveDemoStep,
  seedDemoMMU,
  type AdversarialPayload,
  type BenchmarkWorkload,
  type CascadeForgetTarget,
  type DemoSeedResult,
  type RecallNeedle,
  type WorkloadTurn,
} from './bench/workload.js';

export {
  formatBenchmarkMarkdown,
  formatBenchmarkTable,
  runBenchmarks,
  type BenchmarkReport,
  type BenchmarkScenarioResult,
  type RunBenchmarkOptions,
} from './bench/runner.js';

// Terminal Monitor & Programmatic CLI
export { renderTopFrame, runTop, type TopOptions } from './cli/top.js';
export {
  CLI_VERSION,
  parseCliArgs,
  runCli,
  type ParsedCliArgs,
} from './cli/index.js';
