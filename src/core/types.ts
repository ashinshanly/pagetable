/**
 * Canonical types for PageTable — Virtual Memory, Hardware Protection Rings,
 * and Cryptographic forget() for AI Agents.
 */

/**
 * Hardware-inspired Protection Rings controlling trust & instruction authority.
 * Lower numeric ring = higher privilege (identical to x86 CPU rings).
 */
export enum ProtectionRing {
  /** Immutable system prompt & kernel policy */
  RING_0_KERNEL = 0,
  /** Direct authenticated user instructions */
  RING_1_USER = 1,
  /** Trusted local workspace files & verified tool definitions */
  RING_2_WORKSPACE = 2,
  /** Untrusted external data (web, MCP third-party output, emails, issues) — always NX */
  RING_3_UNTRUSTED = 3,
}

export type PageStatus = 'pinned' | 'resident' | 'swapped' | 'quarantined' | 'erased';

export type PageKind =
  | 'system'
  | 'user'
  | 'assistant'
  | 'tool_call'
  | 'tool_result'
  | 'file'
  | 'memory'
  | 'summary'
  | 'external';

export type EvictionPolicyName = 'lru' | 'clock-pro' | 'utility';

export type ThreatSeverity = 'low' | 'medium' | 'high' | 'critical';

export type ThreatCategory =
  | 'prompt_injection'
  | 'memory_poisoning'
  | 'unicode_smuggling'
  | 'role_spoofing'
  | 'tool_hijack'
  | 'exfiltration_attempt'
  | 'privilege_escalation'
  | 'secret_exposure';

export interface ThreatFinding {
  category: ThreatCategory;
  severity: ThreatSeverity;
  ruleId: string;
  description: string;
  matchedExcerpt: string;
  offset: number;
}

export interface NXScanResult {
  safe: boolean;
  action: 'allow' | 'sanitize' | 'quarantine' | 'deny';
  riskScore: number; // 0..100
  findings: ThreatFinding[];
  sanitizedContent: string;
}

export interface PageDigest {
  summary: string;
  keySymbols: string[];
  lineCount: number;
  byteLength: number;
  errorLines: string[];
  descriptorTokens: number;
}

/**
 * A Page Table Entry (PTE) — metadata describing a virtual memory page
 * without requiring the full content bytes in physical context RAM.
 */
export interface PageTableEntry {
  /** Content-addressed virtual page ID, e.g. pg_8f3a1c2d90ab */
  id: string;
  /** Full SHA-256 hex digest of raw content (or zeros once cryptographically erased) */
  sha256: string;
  /** Branch / address space ID (supports CoW fork) */
  branchId: string;
  /** Semantic role / origin kind */
  kind: PageKind;
  /** Human-readable label (e.g. "tool:pytest", "file:src/auth.ts", "mcp:github/issue#42") */
  label: string;
  /** Origin source URI (e.g. "user:stdin", "mcp://github/get_issue", "workspace://src/auth.ts") */
  origin: string;
  /** Protection ring (0 = kernel, 3 = untrusted external) */
  ring: ProtectionRing;
  /** Hardware NX (No-Execute) bit: true means page is DATA ONLY and cannot issue instructions */
  nxBit: boolean;
  /** Taint bit: true if created at Ring 3 OR derived from any tainted ancestor */
  tainted: boolean;
  /** Current residency status */
  status: PageStatus;
  /** Full content token count */
  tokens: number;
  /** Compact Page Table Descriptor token count when swapped */
  descriptorTokens: number;
  /** Structural zero-LLM digest shown when paged out */
  digest: PageDigest;
  /** Parent page IDs in the provenance lineage DAG */
  parentIds: string[];
  /** Number of times this page was accessed / faulted back into RAM */
  accessCount: number;
  /** Number of hard page faults (swapped -> faulted in) */
  faultCount: number;
  /** Clock-Pro reference bit */
  referenced: boolean;
  /** Creation timestamp (ms epoch) */
  createdAt: number;
  /** Last access timestamp (ms epoch) */
  lastAccessedAt: number;
  /** Optional custom tags for search/forget scoping */
  tags: string[];
  /** Security findings if flagged or quarantined */
  threats: ThreatFinding[];
}

export interface MemoryPage extends PageTableEntry {
  /** Raw byte-exact content (empty string if erased) */
  content: string;
}

export interface ProvenanceEdge {
  parentId: string;
  childId: string;
  relation: 'derived_from' | 'summarized_from' | 'referenced_by' | 'forked_from';
  createdAt: number;
}

export interface BranchInfo {
  id: string;
  name: string;
  parentBranchId: string | null;
  createdAt: number;
  pageCount: number;
  residentTokens: number;
  virtualTokens: number;
}

export interface BranchDiff {
  baseBranch: string;
  targetBranch: string;
  added: PageTableEntry[];
  removed: PageTableEntry[];
  statusChanged: Array<{
    pageId: string;
    label: string;
    baseStatus: PageStatus;
    targetStatus: PageStatus;
  }>;
  sharedCount: number;
}

/**
 * Cryptographically signed receipt proving cascade erasure of a root page
 * and every downstream derivative page in the Provenance DAG.
 */
export interface ErasureCertificate {
  certificateId: string;
  version: '1.0';
  issuedAt: string;
  reason: string;
  rootSelectors: string[];
  erasedPageIds: string[];
  erasedDigests: string[];
  cascadeDepth: number;
  totalBytesShredded: number;
  totalTokensReclaimed: number;
  /** Verified post-erasure residual check: must be 0 across page store, FTS index, and active frames */
  residualMatchesVerified: number;
  /** Cryptographic signature algorithm */
  algorithm: 'Ed25519';
  /** PEM-encoded Ed25519 public key for independent offline verification */
  publicKeyPem: string;
  /** Base64 Ed25519 signature over canonical JSON payload */
  signature: string;
}

export interface MMUStats {
  branchId: string;
  maxResidentTokens: number;
  pinnedTokens: number;
  residentTokens: number;
  swappedTokens: number;
  quarantinedTokens: number;
  virtualTokens: number;
  totalPages: number;
  pinnedPages: number;
  residentPages: number;
  swappedPages: number;
  quarantinedPages: number;
  erasedPages: number;
  totalPageFaults: number;
  totalEvictions: number;
  totalQuarantines: number;
  totalErasures: number;
  tokenSavingsPercent: number;
  estimatedCostSavedUsd: number;
  kvCachePrefixStability: number; // 0..100%
  policy: EvictionPolicyName;
}

export interface MemoryMapSnapshot {
  branchId: string;
  branches: BranchInfo[];
  stats: MMUStats;
  pages: PageTableEntry[];
  provenance: ProvenanceEdge[];
  recentEvents: TelemetryEvent[];
  certificates: ErasureCertificate[];
}

export type TelemetryEventType =
  | 'ALLOCATE'
  | 'PAGE_OUT'
  | 'PAGE_FAULT'
  | 'PIN'
  | 'UNPIN'
  | 'NX_VIOLATION'
  | 'RING_DENIED'
  | 'FORK'
  | 'CASCADE_FORGET'
  | 'PROXY_REQUEST'
  | 'PROXY_FAULT_INTERCEPT';

export interface TelemetryEvent {
  id: string;
  timestamp: number;
  type: TelemetryEventType;
  branchId: string;
  pageId?: string;
  detail: string;
  tokensDelta?: number;
  ring?: ProtectionRing;
  severity?: 'info' | 'warn' | 'alert';
}

export interface MMUConfig {
  /** Path to SQLite database or ':memory:' */
  dbPath?: string;
  /** Maximum active tokens in physical context RAM (default: 16000) */
  maxResidentTokens?: number;
  /** Single tool-result / message token threshold for immediate auto-paging (default: 1200) */
  oversizePageThreshold?: number;
  /** Eviction algorithm (default: 'clock-pro') */
  policy?: EvictionPolicyName;
  /** Whether to scan Ring 2/3 pages for NX violations & memory poisoning (default: true) */
  enableNXGuard?: boolean;
  /** Whether to quarantine critical/high threats automatically (default: true) */
  autoQuarantine?: boolean;
  /** Reference model used for USD cost savings estimation */
  pricingModel?: string;
  /** Optional Ed25519 keypair JSON path (defaults to `<dbPath>.ed25519.json` for file-backed DBs) */
  keyPath?: string;
}

export interface AllocateOptions {
  content: string;
  kind: PageKind;
  label: string;
  origin: string;
  ring?: ProtectionRing;
  branchId?: string;
  parentIds?: string[];
  relation?: ProvenanceEdge['relation'];
  pin?: boolean;
  tags?: string[];
  /** Force immediate page-out (useful for oversized tool dumps) */
  forceSwap?: boolean;
}

export interface AllocateResult {
  entry: PageTableEntry;
  scan: NXScanResult;
  evictedPageIds: string[];
  admitted: boolean;
  denialReason?: string;
}

export interface PageFaultResult {
  pageId: string;
  label: string;
  ring: ProtectionRing;
  tainted: boolean;
  nxBit: boolean;
  totalLines: number;
  returnedLines: [number, number];
  content: string;
  tokens: number;
  truncated: boolean;
  faultLatencyMs: number;
}

export interface SearchHit {
  pageId: string;
  label: string;
  kind: PageKind;
  status: PageStatus;
  ring: ProtectionRing;
  tainted: boolean;
  score: number;
  snippet: string;
  tokens: number;
}

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
  name?: string;
  tool_call_id?: string;
  tool_calls?: Array<{
    id: string;
    type: 'function';
    function: { name: string; arguments: string };
  }>;
}

export interface CompactedContext {
  messages: ChatMessage[];
  originalTokens: number;
  compactedTokens: number;
  savedTokens: number;
  swappedPageIds: string[];
  quarantinedPageIds: string[];
  kvPrefixStable: boolean;
}
