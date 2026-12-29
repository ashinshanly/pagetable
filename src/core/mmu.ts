/**
 * PageTable MMU (Memory Management Unit) — Virtual Memory kernel for AI Agents.
 *
 * Orchestrates:
 * - Content-addressed page allocation with Hardware Protection Rings (Ring 0-3) & NX scanning
 * - Automatic paging of oversized tool outputs & Clock-Pro / LRU / Utility eviction
 * - Sub-millisecond demand page faults with line-range & query-centered slicing + NX fencing
 * - Copy-on-Write (CoW) memory branch forking & diffing
 * - Provenance-DAG cascade cryptographic `forget()` with Ed25519 verifiable certificates
 * - KV-cache-friendly message-array compaction for LLM proxies and agent SDKs
 */

import { createHash, randomUUID } from 'node:crypto';
import {
  scanPageContent,
  redactSecrets,
} from '../security/nx-scanner.js';
import {
  inferDefaultRing,
  isNXProtected,
  evaluateAdmission,
  wrapNXData,
} from '../security/rings.js';
import {
  ErasureAuthority,
  verifyErasureCertificate,
  computeCascadeClosure,
} from '../security/erasure.js';
import { buildPageDigest, formatPageDescriptor } from './digest.js';
import { selectEvictionVictims } from './eviction.js';
import { ERASED_SHA256, PageStore } from './store.js';
import { estimateCostUsd, estimateTokens } from './tokenizer.js';
import {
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
  type PageFaultResult,
  type PageKind,
  type PageStatus,
  type PageTableEntry,
  type ProvenanceEdge,
  type SearchHit,
  type TelemetryEvent,
} from './types.js';

export interface ResolvedMMUConfig {
  dbPath: string;
  maxResidentTokens: number;
  oversizePageThreshold: number;
  policy: EvictionPolicyName;
  enableNXGuard: boolean;
  autoQuarantine: boolean;
  pricingModel: string;
  keyPath?: string;
}

export interface PageFaultOptions {
  branchId?: string;
  query?: string;
  startLine?: number;
  endLine?: number;
  maxTokens?: number;
  wrapNX?: boolean;
}

export interface ForgetSelector {
  pageIds?: string[];
  query?: string;
  tag?: string;
  originPrefix?: string;
  branchId?: string;
  reason?: string;
}

const DEFAULT_BRANCH_ID = 'main';
const QUERY_CONTEXT_RADIUS = 8;

function sha256Hex(content: string): string {
  return createHash('sha256').update(content, 'utf8').digest('hex');
}

function counterKey(branchId: string, metric: string): string {
  return `${branchId}:${metric}`;
}

function scoreLineForQuery(line: string, fullQueryLower: string, terms: string[]): number {
  if (line.length === 0) return 0;
  const lower = line.toLowerCase();
  let score = 0;

  if (fullQueryLower.length > 0 && lower.includes(fullQueryLower)) {
    score += 12;
  }

  let matchedTerms = 0;
  for (const term of terms) {
    let idx = lower.indexOf(term);
    if (idx !== -1) {
      matchedTerms++;
      score += 3;
      // Small bonus for additional occurrences on the same line
      let extra = 0;
      while (extra < 3) {
        idx = lower.indexOf(term, idx + term.length);
        if (idx === -1) break;
        score += 0.5;
        extra++;
      }
    }
  }

  if (terms.length > 1 && matchedTerms === terms.length) {
    score += 6;
  }

  return score;
}

function truncateSliceToTokens(
  lines: string[],
  startIdx: number,
  endIdx: number,
  maxTokens: number,
  anchorIdx?: number,
  anchorMatch?: { offset: number; length: number },
): { text: string; startLine: number; endLine: number; clipped: boolean } {
  if (lines.length === 0 || startIdx > endIdx) {
    return { text: '', startLine: 1, endLine: 0, clipped: false };
  }

  const clampedStart = Math.max(0, startIdx);
  const clampedEnd = Math.min(lines.length - 1, endIdx);
  const initialSlice = lines.slice(clampedStart, clampedEnd + 1);
  const joined = initialSlice.join('\n');

  if (estimateTokens(joined) <= maxTokens) {
    return {
      text: joined,
      startLine: clampedStart + 1,
      endLine: clampedEnd + 1,
      clipped: false,
    };
  }

  // If anchored on a query hit, expand outward from the anchor so the hit line is preserved
  if (anchorIdx !== undefined && anchorIdx >= clampedStart && anchorIdx <= clampedEnd) {
    let lo = anchorIdx;
    let hi = anchorIdx;
    let currentText = lines[anchorIdx] ?? '';
    let currentTokens = estimateTokens(currentText);

    if (currentTokens > maxTokens) {
      // Single huge line (e.g., minified JS or single-line JSON) — center window around match
      const ratio = Math.min(1, maxTokens / Math.max(1, currentTokens));
      const anchorOffset = anchorMatch?.offset ?? -1;
      const matchLen = Math.max(1, anchorMatch?.length ?? 0);
      const minNeeded = Math.max(64, matchLen + 32);
      const maxChars = Math.max(minNeeded, Math.floor(currentText.length * ratio));

      if (anchorOffset >= 0 && anchorOffset < currentText.length) {
        const matchEnd = Math.min(currentText.length, anchorOffset + matchLen);
        let start = Math.max(0, anchorOffset - Math.floor(maxChars * 0.35));
        let end = Math.min(currentText.length, start + maxChars);
        if (end - start < maxChars && start > 0) {
          start = Math.max(0, end - maxChars);
        }
        if (matchEnd > end) {
          end = matchEnd;
          start = Math.max(0, end - maxChars);
        }

        let windowText = currentText.slice(start, end);
        const windowTokens = estimateTokens(windowText);
        if (windowTokens > maxTokens && end - start > minNeeded) {
          const shrinkRatio = Math.max(0.2, (maxTokens * 0.95) / windowTokens);
          const refinedChars = Math.max(minNeeded, Math.floor((end - start) * shrinkRatio));
          start = Math.max(0, anchorOffset - Math.floor(refinedChars * 0.35));
          end = Math.min(currentText.length, start + refinedChars);
          if (end - start < refinedChars && start > 0) {
            start = Math.max(0, end - refinedChars);
          }
          if (matchEnd > end) {
            end = matchEnd;
            start = Math.max(0, end - refinedChars);
          }
          windowText = currentText.slice(start, end);
        }

        const prefix = start > 0 ? '...' : '';
        const suffix = end < currentText.length ? '...' : '';
        return {
          text: `${prefix}${windowText}${suffix}`,
          startLine: anchorIdx + 1,
          endLine: anchorIdx + 1,
          clipped: true,
        };
      }

      let headText = currentText.slice(0, maxChars);
      const headTokens = estimateTokens(headText);
      if (headTokens > maxTokens && maxChars > 32) {
        const refinedChars = Math.max(32, Math.floor(maxChars * ((maxTokens * 0.95) / headTokens)));
        headText = currentText.slice(0, refinedChars);
      }
      return {
        text: `${headText}...`,
        startLine: anchorIdx + 1,
        endLine: anchorIdx + 1,
        clipped: true,
      };
    }

    while (lo > clampedStart || hi < clampedEnd) {
      let expanded = false;
      if (hi < clampedEnd) {
        const nextLine = lines[hi + 1] ?? '';
        const candidate = `${currentText}\n${nextLine}`;
        const tok = estimateTokens(candidate);
        if (tok <= maxTokens) {
          hi++;
          currentText = candidate;
          currentTokens = tok;
          expanded = true;
        }
      }
      if (lo > clampedStart) {
        const prevLine = lines[lo - 1] ?? '';
        const candidate = `${prevLine}\n${currentText}`;
        const tok = estimateTokens(candidate);
        if (tok <= maxTokens) {
          lo--;
          currentText = candidate;
          currentTokens = tok;
          expanded = true;
        }
      }
      if (!expanded) break;
    }

    return {
      text: currentText,
      startLine: lo + 1,
      endLine: hi + 1,
      clipped: true,
    };
  }

  // Sequential truncation from clampedStart forward
  const kept: string[] = [];
  let tokenBudgetUsed = 0;

  for (let i = clampedStart; i <= clampedEnd; i++) {
    const line = lines[i] ?? '';
    const lineTokens = estimateTokens(line) + (kept.length > 0 ? 1 : 0);

    if (kept.length > 0 && tokenBudgetUsed + lineTokens > maxTokens) {
      break;
    }

    if (kept.length === 0 && lineTokens > maxTokens) {
      const ratio = Math.min(1, maxTokens / Math.max(1, lineTokens));
      let maxChars = Math.max(32, Math.floor(line.length * ratio));
      let headText = line.slice(0, maxChars);
      const headTokens = estimateTokens(headText);
      if (headTokens > maxTokens && maxChars > 32) {
        maxChars = Math.max(32, Math.floor(maxChars * ((maxTokens * 0.95) / headTokens)));
        headText = line.slice(0, maxChars);
      }
      return {
        text: `${headText}...`,
        startLine: clampedStart + 1,
        endLine: clampedStart + 1,
        clipped: true,
      };
    }

    kept.push(line);
    tokenBudgetUsed += lineTokens;
  }

  return {
    text: kept.join('\n'),
    startLine: clampedStart + 1,
    endLine: clampedStart + kept.length,
    clipped: true,
  };
}

function estimateMessageTokens(msg: ChatMessage): number {
  let total = 4; // per-message role framing overhead
  if (msg.content) {
    total += estimateTokens(msg.content);
  }
  if (msg.name) {
    total += estimateTokens(msg.name);
  }
  if (msg.tool_calls && msg.tool_calls.length > 0) {
    total += estimateTokens(JSON.stringify(msg.tool_calls));
  }
  return total;
}

function findAnchorCharOffset(
  line: string,
  fullQueryLower: string,
  terms: string[],
): { offset: number; length: number } {
  const lower = line.toLowerCase();
  if (fullQueryLower.length > 0) {
    const exactIdx = lower.indexOf(fullQueryLower);
    if (exactIdx !== -1) {
      return { offset: exactIdx, length: fullQueryLower.length };
    }
  }
  const sortedTerms = [...terms].sort((a, b) => b.length - a.length);
  for (const term of sortedTerms) {
    const idx = lower.indexOf(term);
    if (idx !== -1) {
      return { offset: idx, length: term.length };
    }
  }
  return { offset: -1, length: 0 };
}

export class PageTableMMU {
  public readonly config: ResolvedMMUConfig;
  private readonly store: PageStore;
  private readonly erasureAuthority: ErasureAuthority;
  private readonly listeners = new Set<(event: TelemetryEvent) => void>();

  constructor(config: MMUConfig = {}) {
    const dbPath = config.dbPath ?? ':memory:';
    const isMemoryDb = dbPath === ':memory:' || dbPath.trim() === '';
    const resolvedKeyPath =
      config.keyPath ?? (!isMemoryDb ? `${dbPath}.ed25519.json` : undefined);

    this.config = {
      dbPath,
      maxResidentTokens: config.maxResidentTokens ?? 16_000,
      oversizePageThreshold: config.oversizePageThreshold ?? 1_200,
      policy: config.policy ?? 'clock-pro',
      enableNXGuard: config.enableNXGuard ?? true,
      autoQuarantine: config.autoQuarantine ?? true,
      pricingModel: config.pricingModel ?? 'claude-sonnet-4-5',
      ...(resolvedKeyPath !== undefined ? { keyPath: resolvedKeyPath } : {}),
    };

    this.store = new PageStore(this.config.dbPath);
    this.erasureAuthority = new ErasureAuthority(
      resolvedKeyPath ? { keyPath: resolvedKeyPath } : undefined,
    );
    this.store.ensureBranch(DEFAULT_BRANCH_ID, DEFAULT_BRANCH_ID, null, Date.now());
  }

  private assertBranchExists(branchId: string): void {
    if (branchId === DEFAULT_BRANCH_ID) {
      this.store.ensureBranch(DEFAULT_BRANCH_ID, DEFAULT_BRANCH_ID, null, Date.now());
      return;
    }
    const branch = this.store.getBranch(branchId);
    if (!branch) {
      throw new Error(`BRANCH_NOT_FOUND: branch "${branchId}" does not exist`);
    }
  }

  /**
   * Allocates a new virtual memory page (or refreshes an identical existing page),
   * enforcing Ring 0-3 admission control, NX scanning, provenance taint propagation,
   * immediate auto-paging for oversize pages, and eviction when physical RAM exceeds budget.
   */
  public allocate(opts: AllocateOptions): AllocateResult {
    const branchId = opts.branchId ?? DEFAULT_BRANCH_ID;
    this.assertBranchExists(branchId);

    const now = Date.now();
    const requestedRing = opts.ring ?? inferDefaultRing(opts.kind, opts.origin);
    const parentIds = Array.from(new Set(opts.parentIds ?? []));

    // 1. Inspect provenance ancestors for taint and ring monotonicity
    let parentTainted = false;
    let parentMaxRing: ProtectionRing = ProtectionRing.RING_0_KERNEL;

    for (const parentId of parentIds) {
      const parent = this.store.getEntry(parentId, branchId);
      if (!parent) continue;
      if (parent.tainted || parent.ring === ProtectionRing.RING_3_UNTRUSTED) {
        parentTainted = true;
      }
      if (parent.ring > parentMaxRing) {
        parentMaxRing = parent.ring;
      }
    }

    // 2. Run NX scanner at the highest applicable untrusted ring so tainted descendants
    // cannot evade NX inspection by targeting a higher-privilege ring.
    const scanRing: ProtectionRing = parentTainted
      ? ProtectionRing.RING_3_UNTRUSTED
      : (Math.max(requestedRing, parentMaxRing) as ProtectionRing);

    const scan: NXScanResult = this.config.enableNXGuard
      ? scanPageContent(opts.content, scanRing, opts.kind)
      : {
          safe: true,
          action: 'allow',
          riskScore: 0,
          findings: [],
          sanitizedContent: opts.content,
        };

    // 3. Evaluate hardware Protection Ring admission gate
    const admission = evaluateAdmission({
      ring: requestedRing,
      kind: opts.kind,
      origin: opts.origin,
      parentTainted,
      parentMaxRing,
      scan,
      autoQuarantine: this.config.autoQuarantine,
    });

    const redactedForDigest = redactSecrets(
      scan.action === 'sanitize' ? scan.sanitizedContent : opts.content,
    ).redacted;

    if (!admission.admitted) {
      const denialReason =
        admission.denialReason ?? 'RING_VIOLATION: page admission denied by kernel policy';
      const rejectedHash = sha256Hex(opts.content);
      const rejectedDigest = buildPageDigest(redactedForDigest, opts.kind, opts.label);
      const rejectedEntry: PageTableEntry = {
        id: `pg_${rejectedHash.slice(0, 12)}`,
        sha256: rejectedHash,
        branchId,
        kind: opts.kind,
        label: opts.label,
        origin: opts.origin,
        ring: admission.effectiveRing,
        nxBit: admission.nxBit || isNXProtected(admission.effectiveRing),
        tainted: admission.tainted,
        status: 'quarantined',
        tokens: estimateTokens(opts.content),
        descriptorTokens: rejectedDigest.descriptorTokens,
        digest: rejectedDigest,
        parentIds,
        accessCount: 0,
        faultCount: 0,
        referenced: false,
        createdAt: now,
        lastAccessedAt: now,
        tags: [...(opts.tags ?? [])],
        threats: [...scan.findings],
      };

      this.recordTelemetry({
        type: 'RING_DENIED',
        branchId,
        pageId: rejectedEntry.id,
        detail: `${denialReason} (label="${opts.label}", requested=R${requestedRing})`,
        ring: requestedRing,
        severity: 'alert',
      });

      return {
        entry: rejectedEntry,
        scan,
        evictedPageIds: [],
        admitted: false,
        denialReason,
      };
    }

    // 4. Determine content to store (neutralize sanitized findings; keep original in quarantine for audit)
    const storedContent =
      admission.status !== 'quarantined' && scan.action === 'sanitize'
        ? scan.sanitizedContent
        : opts.content;

    const contentSha256 = sha256Hex(storedContent);
    const baseId = `pg_${contentSha256.slice(0, 12)}`;
    const existingBase = this.store.getPage(baseId, branchId);

    // Handle idempotent re-allocation of the exact same non-erased page
    if (
      existingBase &&
      existingBase.status !== 'erased' &&
      existingBase.sha256 === contentSha256 &&
      existingBase.label === opts.label &&
      existingBase.kind === opts.kind &&
      existingBase.origin === opts.origin
    ) {
      const mergedTags = Array.from(new Set([...existingBase.tags, ...(opts.tags ?? [])]));
      const mergedParents = Array.from(new Set([...existingBase.parentIds, ...parentIds]));
      const upgradedStatus: PageStatus =
        existingBase.status === 'quarantined'
          ? 'quarantined'
          : opts.pin || admission.effectiveRing === ProtectionRing.RING_0_KERNEL
            ? 'pinned'
            : opts.forceSwap
              ? 'swapped'
              : existingBase.status;

      const updatedPage: MemoryPage = {
        ...existingBase,
        status: upgradedStatus,
        tags: mergedTags,
        parentIds: mergedParents,
        accessCount: existingBase.accessCount + 1,
        referenced: true,
        lastAccessedAt: now,
      };

      this.store.upsertPage(updatedPage);
      const relation = opts.relation ?? 'derived_from';
      for (const pid of parentIds) {
        this.store.addProvenanceEdge(pid, updatedPage.id, branchId, relation, now);
      }

      const { content: _c, ...updatedEntry } = updatedPage;
      return {
        entry: updatedEntry,
        scan,
        evictedPageIds: [],
        admitted: true,
      };
    }

    // Resolve collision-safe page ID (never reuse an erased tombstone or colliding label/kind)
    let pageId = baseId;
    if (existingBase) {
      let attempt = 1;
      while (this.store.getEntry(pageId, branchId) !== null) {
        const disambiguator = sha256Hex(
          `${contentSha256}:${opts.kind}:${opts.label}:${opts.origin}:${attempt}`,
        );
        pageId = `pg_${disambiguator.slice(0, 12)}`;
        attempt++;
      }
    }

    const tokens = estimateTokens(storedContent);
    const digest = buildPageDigest(redactedForDigest, opts.kind, opts.label);

    // 5. Determine initial residency status
    let initialStatus: PageStatus;
    if (admission.status === 'quarantined') {
      initialStatus = 'quarantined';
    } else if (opts.pin || admission.effectiveRing === ProtectionRing.RING_0_KERNEL) {
      initialStatus = 'pinned';
    } else if (opts.forceSwap || tokens >= this.config.oversizePageThreshold) {
      initialStatus = 'swapped';
    } else {
      initialStatus = 'resident';
    }

    const entry: PageTableEntry = {
      id: pageId,
      sha256: contentSha256,
      branchId,
      kind: opts.kind,
      label: opts.label,
      origin: opts.origin,
      ring: admission.effectiveRing,
      nxBit: admission.nxBit || isNXProtected(admission.effectiveRing),
      tainted: admission.tainted,
      status: initialStatus,
      tokens,
      descriptorTokens: digest.descriptorTokens,
      digest,
      parentIds,
      accessCount: 1,
      faultCount: 0,
      referenced: true,
      createdAt: now,
      lastAccessedAt: now,
      tags: Array.from(new Set(opts.tags ?? [])),
      threats: [...scan.findings],
    };

    // Refine exact PTE descriptor token count using actual ID, ring, and token metadata
    const exactDescTokens = estimateTokens(formatPageDescriptor(entry));
    entry.descriptorTokens = exactDescTokens;
    entry.digest.descriptorTokens = exactDescTokens;

    const memoryPage: MemoryPage = {
      ...entry,
      content: storedContent,
    };

    this.store.upsertPage(memoryPage);

    // 6. Record provenance DAG edges
    const relation = opts.relation ?? 'derived_from';
    for (const parentId of parentIds) {
      this.store.addProvenanceEdge(parentId, pageId, branchId, relation, now);
    }

    // 7. Emit telemetry and update counters
    const safeLabel = redactSecrets(opts.label).redacted;
    this.recordTelemetry({
      type: 'ALLOCATE',
      branchId,
      pageId,
      detail: `Allocated ${opts.kind} "${safeLabel}" (${tokens} tok, R${entry.ring}${entry.nxBit ? '|NX' : ''}${entry.tainted ? '|TAINTED' : ''}, status=${initialStatus})`,
      tokensDelta: tokens,
      ring: entry.ring,
      severity: initialStatus === 'quarantined' ? 'alert' : 'info',
    });

    if (initialStatus === 'quarantined') {
      this.store.incrementCounter(counterKey(branchId, 'totalQuarantines'), 1);
      const categories = Array.from(new Set(scan.findings.map((f) => f.category))).join(', ');
      this.recordTelemetry({
        type: 'NX_VIOLATION',
        branchId,
        pageId,
        detail: `Quarantined "${safeLabel}" (risk=${scan.riskScore}/100, threats=${categories || 'nx_violation'})`,
        ring: entry.ring,
        severity: 'alert',
      });
    } else if (initialStatus === 'swapped') {
      this.store.incrementCounter(counterKey(branchId, 'totalEvictions'), 1);
      this.recordTelemetry({
        type: 'PAGE_OUT',
        branchId,
        pageId,
        detail: `Auto-paged oversize page "${safeLabel}" (${tokens} tok -> ${entry.descriptorTokens} tok PTE)`,
        tokensDelta: -(tokens - entry.descriptorTokens),
        ring: entry.ring,
        severity: 'info',
      });
    }

    // 8. Run eviction loop if physical RAM usage exceeds maxResidentTokens
    const evictedPageIds =
      initialStatus === 'resident' || initialStatus === 'pinned'
        ? this.enforceResidentBudget(branchId, pageId, now)
        : [];

    // Re-fetch entry in case the newly allocated page itself had to be evicted under extreme pressure
    const finalEntry = this.store.getEntry(pageId, branchId) ?? entry;

    return {
      entry: finalEntry,
      scan,
      evictedPageIds,
      admitted: true,
    };
  }

  /**
   * Evicts resident pages to disk swap when active physical RAM (`pinned + resident`)
   * exceeds `maxResidentTokens`. Prefers evicting older resident frames before
   * evicting `protectedPageId` (the just-allocated frame).
   */
  private enforceResidentBudget(
    branchId: string,
    protectedPageId?: string,
    now = Date.now(),
  ): string[] {
    const allPages = this.store.listPages(branchId);
    let activeTokens = 0;
    const residentCandidates: PageTableEntry[] = [];

    for (const p of allPages) {
      if (p.status === 'pinned') {
        activeTokens += p.tokens;
      } else if (p.status === 'resident') {
        activeTokens += p.tokens;
        residentCandidates.push(p);
      }
    }

    if (activeTokens <= this.config.maxResidentTokens || residentCandidates.length === 0) {
      return [];
    }

    const tokensToFree = activeTokens - this.config.maxResidentTokens;
    const otherCandidates = protectedPageId
      ? residentCandidates.filter((p) => p.id !== protectedPageId)
      : residentCandidates;

    const initialRefs = new Map<string, boolean>(
      residentCandidates.map((p) => [p.id, p.referenced]),
    );

    let victims = selectEvictionVictims(otherCandidates, tokensToFree, this.config.policy, now);
    let freed = victims.reduce((sum, v) => sum + Math.max(1, v.tokens), 0);

    // If evicting all other resident pages still wasn't enough, consider the newly allocated page too
    if (freed < tokensToFree && protectedPageId) {
      const protectedCandidate = residentCandidates.find((p) => p.id === protectedPageId);
      if (protectedCandidate && protectedCandidate.ring !== ProtectionRing.RING_0_KERNEL) {
        const extra = selectEvictionVictims(
          [protectedCandidate],
          tokensToFree - freed,
          this.config.policy,
          now,
        );
        victims = [...victims, ...extra];
      }
    }

    const victimSet = new Set(victims.map((v) => v.id));

    // Persist any Clock-Pro second-chance `referenced = false` updates on surviving candidates
    for (const cand of residentCandidates) {
      if (!victimSet.has(cand.id) && initialRefs.get(cand.id) !== cand.referenced) {
        this.store.updatePageReferenced(cand.id, branchId, cand.referenced);
      }
    }

    const evictedPageIds: string[] = [];
    for (const victim of victims) {
      this.store.updatePageStatus(victim.id, branchId, 'swapped');
      this.store.incrementCounter(counterKey(branchId, 'totalEvictions'), 1);
      evictedPageIds.push(victim.id);

      this.recordTelemetry({
        type: 'PAGE_OUT',
        branchId,
        pageId: victim.id,
        detail: `Evicted (${this.config.policy}) "${victim.label}" (${victim.tokens} tok -> ${victim.descriptorTokens} tok PTE)`,
        tokensDelta: -(victim.tokens - victim.descriptorTokens),
        ring: victim.ring,
        severity: 'info',
      });
    }

    return evictedPageIds;
  }

  /**
   * Demand page fault: loads a targeted line range or query-centered slice from
   * a swapped or resident page. Blocks erased and quarantined pages, and wraps
   * NX/tainted content in non-executable data delimiters by default.
   */
  public pageFault(pageId: string, opts: PageFaultOptions = {}): PageFaultResult {
    const startMs = performance.now();
    const branchId = opts.branchId ?? DEFAULT_BRANCH_ID;
    this.assertBranchExists(branchId);

    const page = this.store.getPage(pageId, branchId);
    if (!page) {
      throw new Error(`PAGE_NOT_FOUND: page ${pageId} does not exist in branch "${branchId}"`);
    }

    if (page.status === 'erased') {
      throw new Error(
        `PAGE_ERASED: page ${pageId} has been cryptographically erased and cannot be faulted`,
      );
    }

    if (page.status === 'quarantined') {
      throw new Error(
        `SECURITY_FAULT: page ${pageId} is quarantined due to NX/poisoning violation`,
      );
    }

    const now = Date.now();
    const wasSwapped = page.status === 'swapped';
    const nextAccessCount = page.accessCount + 1;
    const nextFaultCount = wasSwapped ? page.faultCount + 1 : page.faultCount;

    this.store.updatePageAccess(pageId, branchId, {
      accessCount: nextAccessCount,
      faultCount: nextFaultCount,
      referenced: true,
      lastAccessedAt: now,
    });

    const allLines = page.content.length === 0 ? [] : page.content.split(/\r?\n/);
    const totalLines = allLines.length;
    const maxTokens = Math.max(32, opts.maxTokens ?? 2000);

    let sliceText = '';
    let returnedStart = totalLines > 0 ? 1 : 0;
    let returnedEnd = totalLines;
    let truncated = false;

    if (totalLines > 0) {
      if (opts.startLine !== undefined || opts.endLine !== undefined) {
        const reqStart = Math.max(1, Math.floor(opts.startLine ?? 1));
        const reqEnd = Math.min(totalLines, Math.max(reqStart, Math.floor(opts.endLine ?? totalLines)));
        const bounded = truncateSliceToTokens(allLines, reqStart - 1, reqEnd - 1, maxTokens);
        sliceText = bounded.text;
        returnedStart = bounded.startLine;
        returnedEnd = bounded.endLine;
        truncated = bounded.clipped;
      } else if (opts.query && opts.query.trim().length > 0) {
        const fullQueryLower = opts.query.trim().toLowerCase();
        const terms = Array.from(
          new Set(
            fullQueryLower
              .split(/[^\p{L}\p{N}_-]+/u)
              .map((t) => t.trim())
              .filter((t) => t.length >= 2),
          ),
        );

        let bestIdx = -1;
        let bestScore = 0;

        for (let i = 0; i < allLines.length; i++) {
          const score = scoreLineForQuery(allLines[i] ?? '', fullQueryLower, terms);
          if (score > bestScore) {
            bestScore = score;
            bestIdx = i;
          }
        }

        if (bestIdx !== -1) {
          let winStart = Math.max(0, bestIdx - QUERY_CONTEXT_RADIUS);
          let winEnd = Math.min(totalLines - 1, bestIdx + QUERY_CONTEXT_RADIUS);

          // Gently expand if another strong match lies just outside ±8 lines
          for (
            let i = Math.max(0, winStart - 8);
            i <= Math.min(totalLines - 1, winEnd + 8);
            i++
          ) {
            if (i >= winStart && i <= winEnd) continue;
            const s = scoreLineForQuery(allLines[i] ?? '', fullQueryLower, terms);
            if (s >= Math.max(3, bestScore * 0.6)) {
              winStart = Math.min(winStart, Math.max(0, i - 4));
              winEnd = Math.max(winEnd, Math.min(totalLines - 1, i + 4));
            }
          }

          const anchorMatch = findAnchorCharOffset(allLines[bestIdx] ?? '', fullQueryLower, terms);
          const bounded = truncateSliceToTokens(
            allLines,
            winStart,
            winEnd,
            maxTokens,
            bestIdx,
            anchorMatch.offset >= 0 ? anchorMatch : undefined,
          );
          sliceText = bounded.text;
          returnedStart = bounded.startLine;
          returnedEnd = bounded.endLine;
          truncated = bounded.clipped || returnedStart > 1 || returnedEnd < totalLines;
        } else {
          const noteBudget = estimateTokens(
            `[No direct match for query "${opts.query}" in ${page.label}; showing lines 1-${totalLines} of ${totalLines}]\n`,
          );
          const contentBudget = Math.max(16, maxTokens - noteBudget);
          const bounded = truncateSliceToTokens(allLines, 0, totalLines - 1, contentBudget);
          returnedStart = bounded.startLine;
          returnedEnd = bounded.endLine;
          const noMatchNote = `[No direct match for query "${opts.query}" in ${page.label}; showing lines ${returnedStart}-${returnedEnd} of ${totalLines}]\n`;
          sliceText = `${noMatchNote}${bounded.text}`;
          truncated = bounded.clipped || returnedEnd < totalLines;
        }
      } else {
        const bounded = truncateSliceToTokens(allLines, 0, totalLines - 1, maxTokens);
        sliceText = bounded.text;
        returnedStart = bounded.startLine;
        returnedEnd = bounded.endLine;
        truncated = bounded.clipped;
      }
    } else if (opts.query && opts.query.trim().length > 0) {
      sliceText = `[No direct match for query "${opts.query}" in ${page.label}; showing lines 0-0 of 0]\n`;
    }

    const shouldWrapNX =
      opts.wrapNX !== false && (page.nxBit || page.tainted || isNXProtected(page.ring));

    const finalContent = shouldWrapNX
      ? wrapNXData(page.id, page.label, page.ring, page.tainted, sliceText)
      : sliceText;

    const returnedTokens = estimateTokens(finalContent);
    const faultLatencyMs = Math.max(0.01, Number((performance.now() - startMs).toFixed(2)));

    if (wasSwapped) {
      this.store.incrementCounter(counterKey(branchId, 'totalPageFaults'), 1);
      const sliceDesc = opts.query
        ? `query="${opts.query}"`
        : `lines ${returnedStart}-${returnedEnd}`;
      this.recordTelemetry({
        type: 'PAGE_FAULT',
        branchId,
        pageId,
        detail: `Faulted "${page.label}" (${sliceDesc} -> ${returnedTokens} tok in ${faultLatencyMs}ms)`,
        tokensDelta: returnedTokens,
        ring: page.ring,
        severity: 'info',
      });
    }

    return {
      pageId: page.id,
      label: page.label,
      ring: page.ring,
      tainted: page.tainted,
      nxBit: page.nxBit,
      totalLines,
      returnedLines: [returnedStart, returnedEnd],
      content: finalContent,
      tokens: returnedTokens,
      truncated,
      faultLatencyMs,
    };
  }

  public getPage(pageId: string, branchId = DEFAULT_BRANCH_ID): MemoryPage | null {
    return this.store.getPage(pageId, branchId);
  }

  public listPages(branchId = DEFAULT_BRANCH_ID): PageTableEntry[] {
    return this.store.listPages(branchId);
  }

  /**
   * Full-text BM25 search across active & swapped pages.
   * Strictly excludes quarantined and cryptographically erased pages.
   */
  public search(
    query: string,
    opts?: { branchId?: string; limit?: number; includeSwapped?: boolean },
  ): SearchHit[] {
    const branchId = opts?.branchId ?? DEFAULT_BRANCH_ID;
    return this.store.searchPages(query, {
      branchId,
      limit: opts?.limit ?? 10,
      includeSwapped: opts?.includeSwapped ?? true,
    });
  }

  public pin(pageId: string, branchId = DEFAULT_BRANCH_ID): PageTableEntry {
    this.assertBranchExists(branchId);
    const entry = this.store.getEntry(pageId, branchId);
    if (!entry) {
      throw new Error(`PAGE_NOT_FOUND: page ${pageId} does not exist in branch "${branchId}"`);
    }
    if (entry.status === 'erased') {
      throw new Error(`PAGE_ERASED: cannot pin erased page ${pageId}`);
    }
    if (entry.status === 'quarantined') {
      throw new Error(`SECURITY_FAULT: cannot pin quarantined page ${pageId}`);
    }

    this.store.updatePageStatus(pageId, branchId, 'pinned');
    this.store.updatePageAccess(pageId, branchId, {
      accessCount: entry.accessCount + 1,
      faultCount: entry.faultCount,
      referenced: true,
      lastAccessedAt: Date.now(),
    });

    this.recordTelemetry({
      type: 'PIN',
      branchId,
      pageId,
      detail: `Pinned "${entry.label}" (${entry.tokens} tok) into L0 resident frame`,
      ring: entry.ring,
      severity: 'info',
    });

    this.enforceResidentBudget(branchId);
    return this.store.getEntry(pageId, branchId) ?? { ...entry, status: 'pinned' };
  }

  public unpin(pageId: string, branchId = DEFAULT_BRANCH_ID): PageTableEntry {
    this.assertBranchExists(branchId);
    const entry = this.store.getEntry(pageId, branchId);
    if (!entry) {
      throw new Error(`PAGE_NOT_FOUND: page ${pageId} does not exist in branch "${branchId}"`);
    }
    if (entry.status === 'erased') {
      throw new Error(`PAGE_ERASED: cannot unpin erased page ${pageId}`);
    }
    if (entry.status === 'quarantined') {
      throw new Error(`SECURITY_FAULT: cannot unpin quarantined page ${pageId}`);
    }
    if (entry.ring === ProtectionRing.RING_0_KERNEL) {
      throw new Error(`RING_VIOLATION: cannot unpin Ring-0 kernel page ${pageId}`);
    }

    this.store.updatePageStatus(pageId, branchId, 'resident');
    if (entry.status === 'pinned') {
      this.store.incrementCounter(counterKey(branchId, 'prefixBreaks'), 1);
    }

    this.recordTelemetry({
      type: 'UNPIN',
      branchId,
      pageId,
      detail: `Unpinned "${entry.label}" -> resident`,
      ring: entry.ring,
      severity: 'info',
    });

    this.enforceResidentBudget(branchId);
    return this.store.getEntry(pageId, branchId) ?? { ...entry, status: 'resident' };
  }

  /**
   * Explicit human operator override to release a quarantined page after inspection.
   * Preserves NX & taint bits so faulted reads remain strictly NX-fenced.
   */
  public releaseQuarantine(pageId: string, branchId = DEFAULT_BRANCH_ID): PageTableEntry {
    this.assertBranchExists(branchId);
    const page = this.store.getPage(pageId, branchId);
    if (!page) {
      throw new Error(`PAGE_NOT_FOUND: page ${pageId} does not exist in branch "${branchId}"`);
    }
    if (page.status !== 'quarantined') {
      throw new Error(`INVALID_STATE: page ${pageId} is not quarantined (status=${page.status})`);
    }

    const nextStatus: PageStatus =
      page.tokens >= this.config.oversizePageThreshold ? 'swapped' : 'resident';
    this.store.updatePageStatus(pageId, branchId, nextStatus);

    this.recordTelemetry({
      type: 'ALLOCATE',
      branchId,
      pageId,
      detail: `Operator released "${page.label}" from quarantine -> ${nextStatus} (NX=${page.nxBit || isNXProtected(page.ring) ? '1' : '0'})`,
      ring: page.ring,
      severity: 'warn',
    });

    if (nextStatus === 'resident') {
      this.enforceResidentBudget(branchId, pageId);
    }

    return this.store.getEntry(pageId, branchId) ?? { ...page, status: nextStatus };
  }

  /**
   * Copy-on-Write (CoW) fork of an entire virtual memory branch address space.
   */
  public fork(newBranchName: string, fromBranchId = DEFAULT_BRANCH_ID): BranchInfo {
    this.assertBranchExists(fromBranchId);

    const cleanedName = newBranchName.trim();
    if (cleanedName.length === 0) {
      throw new Error('INVALID_BRANCH_NAME: branch name must be non-empty');
    }

    let candidateId = cleanedName.replace(/[^A-Za-z0-9_.-]+/g, '-').replace(/^-+|-+$/g, '');
    if (candidateId.length === 0) {
      candidateId = `branch-${randomUUID().slice(0, 8)}`;
    }
    if (this.store.getBranch(candidateId) !== null) {
      candidateId = `${candidateId}-${randomUUID().slice(0, 6)}`;
    }

    const info = this.store.forkBranch(fromBranchId, candidateId, cleanedName, Date.now());

    // Clone cumulative branch counters so metrics continue smoothly on the forked address space
    for (const metric of [
      'totalPageFaults',
      'totalEvictions',
      'totalQuarantines',
      'totalErasures',
      'prefixBreaks',
    ]) {
      const val = this.store.getCounter(counterKey(fromBranchId, metric));
      this.store.setCounter(counterKey(candidateId, metric), val);
    }

    this.recordTelemetry({
      type: 'FORK',
      branchId: candidateId,
      detail: `CoW forked branch "${cleanedName}" (${candidateId}) from "${fromBranchId}" (${info.pageCount} pages, ${info.virtualTokens} virtual tok)`,
      severity: 'info',
    });

    return info;
  }

  public listBranches(): BranchInfo[] {
    return this.store.listBranches();
  }

  public diffBranches(baseBranchId: string, targetBranchId: string): BranchDiff {
    this.assertBranchExists(baseBranchId);
    this.assertBranchExists(targetBranchId);

    const basePages = this.store.listPages(baseBranchId);
    const targetPages = this.store.listPages(targetBranchId);

    const baseMap = new Map(basePages.map((p) => [p.id, p]));
    const targetMap = new Map(targetPages.map((p) => [p.id, p]));

    const added: PageTableEntry[] = [];
    const removed: PageTableEntry[] = [];
    const statusChanged: BranchDiff['statusChanged'] = [];
    let sharedCount = 0;

    for (const target of targetPages) {
      const base = baseMap.get(target.id);
      if (!base) {
        added.push(target);
      } else {
        sharedCount++;
        if (base.status !== target.status) {
          statusChanged.push({
            pageId: target.id,
            label: target.label,
            baseStatus: base.status,
            targetStatus: target.status,
          });
        }
      }
    }

    for (const base of basePages) {
      if (!targetMap.has(base.id)) {
        removed.push(base);
      }
    }

    return {
      baseBranch: baseBranchId,
      targetBranch: targetBranchId,
      added,
      removed,
      statusChanged,
      sharedCount,
    };
  }

  /**
   * Provenance-DAG cascade cryptographic `forget()`.
   *
   * Resolves all root pages matching `selector`, traverses the Provenance DAG
   * via BFS to collect every direct and transitive derivative page, shreds all
   * bytes and FTS5 postings, audits 0 residual matches, and issues an Ed25519
   * cryptographically signed ErasureCertificate.
   */
  public forget(selector: ForgetSelector): ErasureCertificate {
    const scopeBranches = selector.branchId
      ? [selector.branchId]
      : this.store.listBranches().map((b) => b.id);

    if (selector.branchId) {
      this.assertBranchExists(selector.branchId);
    }

    const rootSelectors: string[] = [];
    if (selector.pageIds && selector.pageIds.length > 0) {
      for (const pid of selector.pageIds) {
        rootSelectors.push(`page:${pid}`);
      }
    }
    if (selector.query && selector.query.trim().length > 0) {
      rootSelectors.push(`query:${selector.query.trim()}`);
    }
    if (selector.tag && selector.tag.trim().length > 0) {
      rootSelectors.push(`tag:${selector.tag.trim()}`);
    }
    if (selector.originPrefix && selector.originPrefix.trim().length > 0) {
      rootSelectors.push(`origin:${selector.originPrefix.trim()}`);
    }

    const eraseTargets: Array<{ pageId: string; branchId: string }> = [];
    let overallMaxDepth = 0;
    const pinnedErasedByBranch = new Map<string, number>();

    for (const branchId of scopeBranches) {
      const branchRootIds = new Set<string>();
      const branchPages = this.store.listAllPages(branchId);

      // 1. Direct pageIds
      if (selector.pageIds) {
        for (const pid of selector.pageIds) {
          if (branchPages.some((p) => p.id === pid)) {
            branchRootIds.add(pid);
          }
        }
      }

      // 2. Query match (FTS5 search + direct substring sweep including quarantined pages)
      if (selector.query && selector.query.trim().length > 0) {
        const q = selector.query.trim();
        const searchHits = this.store.searchPages(q, {
          branchId,
          limit: 500,
          includeSwapped: true,
        });
        for (const hit of searchHits) {
          branchRootIds.add(hit.pageId);
        }

        const qLower = q.toLowerCase();
        for (const p of branchPages) {
          if (p.status === 'erased') continue;
          if (
            p.content.toLowerCase().includes(qLower) ||
            p.label.toLowerCase().includes(qLower) ||
            p.origin.toLowerCase().includes(qLower) ||
            p.tags.some((t) => t.toLowerCase().includes(qLower))
          ) {
            branchRootIds.add(p.id);
          }
        }
      }

      // 3. Tag match
      if (selector.tag && selector.tag.trim().length > 0) {
        const targetTag = selector.tag.trim();
        for (const p of branchPages) {
          if (p.status !== 'erased' && p.tags.includes(targetTag)) {
            branchRootIds.add(p.id);
          }
        }
      }

      // 4. Origin prefix match
      if (selector.originPrefix && selector.originPrefix.trim().length > 0) {
        const prefix = selector.originPrefix.trim();
        for (const p of branchPages) {
          if (p.status !== 'erased' && p.origin.startsWith(prefix)) {
            branchRootIds.add(p.id);
          }
        }
      }

      if (branchRootIds.size === 0) continue;

      // Traverse Provenance DAG for full cascade closure
      const edges = this.store.listProvenance(branchId);
      const { allPageIds, maxDepth } = computeCascadeClosure(Array.from(branchRootIds), edges);
      if (maxDepth > overallMaxDepth) {
        overallMaxDepth = maxDepth;
      }

      const pageStatusMap = new Map(branchPages.map((p) => [p.id, p.status]));
      for (const pid of allPageIds) {
        eraseTargets.push({ pageId: pid, branchId });
        if (pageStatusMap.get(pid) === 'pinned') {
          pinnedErasedByBranch.set(branchId, (pinnedErasedByBranch.get(branchId) ?? 0) + 1);
        }
      }
    }

    // Cryptographically shred pages + FTS5 postings
    const erasedRecords = this.store.erasePages(eraseTargets);

    const uniqueErasedPageIds: string[] = [];
    const uniqueErasedDigests: string[] = [];
    const seenIds = new Set<string>();
    const seenDigests = new Set<string>();
    let totalBytesShredded = 0;
    let totalTokensReclaimed = 0;
    const perBranchErasedCounts = new Map<string, number>();

    for (const rec of erasedRecords) {
      totalBytesShredded += rec.bytesShredded;
      totalTokensReclaimed += rec.tokensReclaimed;
      perBranchErasedCounts.set(
        rec.branchId,
        (perBranchErasedCounts.get(rec.branchId) ?? 0) + 1,
      );

      if (!seenIds.has(rec.pageId)) {
        seenIds.add(rec.pageId);
        uniqueErasedPageIds.push(rec.pageId);
      }
      if (rec.previousSha256 !== ERASED_SHA256 && !seenDigests.has(rec.previousSha256)) {
        seenDigests.add(rec.previousSha256);
        uniqueErasedDigests.push(rec.previousSha256);
      }
    }

    // Post-erasure independent residual audit across `pages` and `pages_fts`
    const allAuditedIds = Array.from(
      new Set([...uniqueErasedPageIds, ...eraseTargets.map((t) => t.pageId)]),
    );
    const residualMatchesVerified = this.store.verifyResidualOccurrences(allAuditedIds, {
      branchId: selector.branchId,
      forgottenQuery: selector.query,
    });

    // Sign Ed25519 Erasure Certificate
    const certificate = this.erasureAuthority.signCertificate({
      certificateId: `cert_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
      version: '1.0',
      issuedAt: new Date().toISOString(),
      reason: selector.reason ?? 'User-initiated cryptographic cascade forget()',
      rootSelectors,
      erasedPageIds: uniqueErasedPageIds,
      erasedDigests: uniqueErasedDigests,
      cascadeDepth: overallMaxDepth,
      totalBytesShredded,
      totalTokensReclaimed,
      residualMatchesVerified,
    });

    this.store.insertCertificate(certificate);

    for (const [bId, count] of perBranchErasedCounts.entries()) {
      this.store.incrementCounter(counterKey(bId, 'totalErasures'), count);
    }
    for (const [bId, pinnedCount] of pinnedErasedByBranch.entries()) {
      this.store.incrementCounter(counterKey(bId, 'prefixBreaks'), pinnedCount);
    }

    const telemetryBranch = selector.branchId ?? DEFAULT_BRANCH_ID;
    this.recordTelemetry({
      type: 'CASCADE_FORGET',
      branchId: telemetryBranch,
      pageId: uniqueErasedPageIds[0],
      detail: `Cascade-erased ${uniqueErasedPageIds.length} page(s) (depth=${overallMaxDepth}, ${totalBytesShredded} bytes shredded, residual=${residualMatchesVerified}, cert=${certificate.certificateId})`,
      tokensDelta: -totalTokensReclaimed,
      severity: 'warn',
    });

    return certificate;
  }

  public verifyCertificate(cert: ErasureCertificate): { valid: boolean; reason?: string } {
    return verifyErasureCertificate(cert);
  }

  /**
   * Compacts a chat transcript for LLM proxy / SDK calls while:
   * - Keeping pinned leading system prompts byte-identical (KV-cache prefix stability)
   * - Auto-paging oversized tool results & cold turns to compact PTE descriptors
   * - Replacing quarantined NX-violating messages with safe tombstones
   * - Preserving exact role alternation, `tool_call_id`, and `tool_calls` schemas
   */
  public compactMessages(
    messages: ChatMessage[],
    branchId = DEFAULT_BRANCH_ID,
  ): CompactedContext {
    this.assertBranchExists(branchId);

    const originalTokens = messages.reduce((sum, m) => sum + estimateMessageTokens(m), 0);

    // Track leading system prompt span to verify KV-cache prefix stability
    let leadingSystemCount = 0;
    while (
      leadingSystemCount < messages.length &&
      messages[leadingSystemCount]?.role === 'system'
    ) {
      leadingSystemCount++;
    }

    interface TrackedMessage {
      msg: ChatMessage;
      index: number;
      result: AllocateResult | null;
      existingStubPageId?: string;
      isLeadingSystem: boolean;
    }

    const EXISTING_STUB_RE =
      /^\s*\[PAGETABLE\s+(?:PTE|QUARANTINE|ERASED|RING_DENIED)\s*\|\s*id=(pg_[A-Za-z0-9_]+)\b/;

    const tracked: TrackedMessage[] = [];
    const lastUserIdx = (() => {
      for (let i = messages.length - 1; i >= 0; i--) {
        if (messages[i]?.role === 'user') return i;
      }
      return -1;
    })();

    for (let i = 0; i < messages.length; i++) {
      const msg = messages[i]!;
      const isLeadingSystem = i < leadingSystemCount;

      if (!msg.content || msg.content.length === 0) {
        tracked.push({ msg, index: i, result: null, isLeadingSystem });
        continue;
      }

      // Recognize already-compacted PageTable PTE descriptors / tombstones so multi-turn
      // in-process compaction never allocates bogus duplicate pages AND scrubs post-forget() stubs.
      const stubMatch = EXISTING_STUB_RE.exec(msg.content);
      if (stubMatch?.[1]) {
        tracked.push({
          msg,
          index: i,
          result: null,
          existingStubPageId: stubMatch[1],
          isLeadingSystem,
        });
        continue;
      }

      let kind: PageKind;
      let origin: string;
      let label: string;
      let ring: ProtectionRing | undefined;
      let pin = false;

      if (msg.role === 'system') {
        kind = 'system';
        origin = 'system:prompt';
        label = msg.name ?? `system:prompt-${i}`;
        ring = ProtectionRing.RING_0_KERNEL;
        pin = true;
      } else if (msg.role === 'user') {
        kind = 'user';
        origin = 'user:stdin';
        label = msg.name ?? `user:turn-${i}`;
        ring = ProtectionRing.RING_1_USER;
      } else if (msg.role === 'assistant') {
        kind = 'assistant';
        origin = 'assistant:llm';
        label = msg.name ?? `assistant:turn-${i}`;
        ring = ProtectionRing.RING_2_WORKSPACE;
      } else {
        // role === 'tool'
        kind = 'tool_result';
        const toolName = msg.name?.trim();
        origin = toolName ? `tool:${toolName}` : `tool:call_${msg.tool_call_id ?? i}`;
        label = toolName ? `tool:${toolName}` : `tool:result-${i}`;
        ring = inferDefaultRing('tool_result', origin);
      }

      const result = this.allocate({
        content: msg.content,
        kind,
        label,
        origin,
        ring,
        branchId,
        pin,
      });

      tracked.push({ msg, index: i, result, isLeadingSystem });
    }

    // Refresh access timestamp on the latest user turn so active intent stays hot
    if (lastUserIdx >= 0) {
      const latestUser = tracked[lastUserIdx];
      if (latestUser?.result?.admitted && latestUser.result.entry.status === 'resident') {
        const current = this.store.getEntry(latestUser.result.entry.id, branchId);
        if (current && current.status === 'resident') {
          this.store.updatePageAccess(current.id, branchId, {
            accessCount: current.accessCount + 1,
            faultCount: current.faultCount,
            referenced: true,
            lastAccessedAt: Date.now(),
          });
        }
      }
    }

    const swappedPageIds: string[] = [];
    const quarantinedPageIds: string[] = [];
    const compactedMessages: ChatMessage[] = [];
    let kvPrefixStable = true;

    for (const item of tracked) {
      const cloned: ChatMessage = {
        role: item.msg.role,
        content: item.msg.content,
      };
      if (item.msg.name !== undefined) cloned.name = item.msg.name;
      if (item.msg.tool_call_id !== undefined) cloned.tool_call_id = item.msg.tool_call_id;
      if (item.msg.tool_calls !== undefined) cloned.tool_calls = item.msg.tool_calls;

      if (item.existingStubPageId) {
        const refEntry = this.store.getEntry(item.existingStubPageId, branchId);
        if (refEntry) {
          if (refEntry.status === 'erased') {
            cloned.content = `[PAGETABLE ERASED | id=${refEntry.id} | cryptographically shredded]`;
            if (item.isLeadingSystem && cloned.content !== item.msg.content) {
              kvPrefixStable = false;
            }
          } else if (refEntry.status === 'quarantined') {
            quarantinedPageIds.push(refEntry.id);
            const categories = Array.from(new Set(refEntry.threats.map((t) => t.category))).join(
              ', ',
            );
            cloned.content = `[PAGETABLE QUARANTINE | id=${refEntry.id} | NX_VIOLATION blocked | threats=${categories || 'prompt_injection'}]`;
          } else if (refEntry.status === 'swapped') {
            swappedPageIds.push(refEntry.id);
            cloned.content = formatPageDescriptor(refEntry);
          }
        }
        compactedMessages.push(cloned);
        continue;
      }

      if (!item.result) {
        compactedMessages.push(cloned);
        continue;
      }

      if (!item.result.admitted) {
        const id = item.result.entry.id;
        quarantinedPageIds.push(id);
        cloned.content = `[PAGETABLE QUARANTINE | id=${id} | NX_VIOLATION blocked | ${item.result.denialReason ?? 'RING_VIOLATION'}]`;
        if (item.isLeadingSystem) kvPrefixStable = false;
        compactedMessages.push(cloned);
        continue;
      }

      const latestPage = this.store.getPage(item.result.entry.id, branchId);
      const currentEntry = latestPage ?? item.result.entry;

      if (currentEntry.status === 'quarantined') {
        quarantinedPageIds.push(currentEntry.id);
        const categories = Array.from(new Set(currentEntry.threats.map((t) => t.category))).join(', ');
        cloned.content = `[PAGETABLE QUARANTINE | id=${currentEntry.id} | NX_VIOLATION blocked | threats=${categories || 'prompt_injection'}]`;
        if (item.isLeadingSystem) kvPrefixStable = false;
      } else if (currentEntry.status === 'swapped') {
        swappedPageIds.push(currentEntry.id);
        cloned.content = formatPageDescriptor(currentEntry);
        if (item.isLeadingSystem) kvPrefixStable = false;
      } else if (currentEntry.status === 'erased') {
        cloned.content = `[PAGETABLE ERASED | id=${currentEntry.id} | cryptographically shredded]`;
        if (item.isLeadingSystem) kvPrefixStable = false;
      } else if (latestPage && item.result.scan.action === 'sanitize') {
        cloned.content = latestPage.content;
        if (item.isLeadingSystem && cloned.content !== item.msg.content) {
          kvPrefixStable = false;
        }
      }

      compactedMessages.push(cloned);
    }

    const compactedTokens = compactedMessages.reduce(
      (sum, m) => sum + estimateMessageTokens(m),
      0,
    );
    const savedTokens = Math.max(0, originalTokens - compactedTokens);

    return {
      messages: compactedMessages,
      originalTokens,
      compactedTokens,
      savedTokens,
      swappedPageIds,
      quarantinedPageIds,
      kvPrefixStable,
    };
  }

  public getStats(branchId = DEFAULT_BRANCH_ID): MMUStats {
    this.assertBranchExists(branchId);
    const pages = this.store.listPages(branchId);

    let pinnedTokens = 0;
    let residentTokens = 0;
    let swappedTokens = 0;
    let swappedDescriptorTokens = 0;
    let quarantinedTokens = 0;

    let pinnedPages = 0;
    let residentPages = 0;
    let swappedPages = 0;
    let quarantinedPages = 0;
    let erasedPages = 0;

    for (const p of pages) {
      switch (p.status) {
        case 'pinned':
          pinnedPages++;
          pinnedTokens += p.tokens;
          break;
        case 'resident':
          residentPages++;
          residentTokens += p.tokens;
          break;
        case 'swapped':
          swappedPages++;
          swappedTokens += p.tokens;
          swappedDescriptorTokens += p.descriptorTokens;
          break;
        case 'quarantined':
          quarantinedPages++;
          quarantinedTokens += p.tokens;
          break;
        case 'erased':
          erasedPages++;
          break;
      }
    }

    const virtualTokens = pinnedTokens + residentTokens + swappedTokens;
    const activeContextTokens = pinnedTokens + residentTokens + swappedDescriptorTokens;
    const savedTokens = Math.max(0, virtualTokens - activeContextTokens);
    const tokenSavingsPercent =
      virtualTokens > 0 ? Number(((savedTokens / virtualTokens) * 100).toFixed(2)) : 0;
    const estimatedCostSavedUsd = Number(
      estimateCostUsd(savedTokens, this.config.pricingModel, false).toFixed(6),
    );

    const prefixBreaks = this.store.getCounter(counterKey(branchId, 'prefixBreaks'));
    const kvCachePrefixStability =
      prefixBreaks === 0
        ? 100
        : Math.max(
            0,
            Number((100 - (prefixBreaks / Math.max(1, pinnedPages + prefixBreaks)) * 100).toFixed(1)),
          );

    return {
      branchId,
      maxResidentTokens: this.config.maxResidentTokens,
      pinnedTokens,
      residentTokens,
      swappedTokens,
      quarantinedTokens,
      virtualTokens,
      totalPages: pages.length,
      pinnedPages,
      residentPages,
      swappedPages,
      quarantinedPages,
      erasedPages,
      totalPageFaults: this.store.getCounter(counterKey(branchId, 'totalPageFaults')),
      totalEvictions: this.store.getCounter(counterKey(branchId, 'totalEvictions')),
      totalQuarantines: this.store.getCounter(counterKey(branchId, 'totalQuarantines')),
      totalErasures: this.store.getCounter(counterKey(branchId, 'totalErasures')),
      tokenSavingsPercent,
      estimatedCostSavedUsd,
      kvCachePrefixStability,
      policy: this.config.policy,
    };
  }

  public getMemoryMap(branchId = DEFAULT_BRANCH_ID): MemoryMapSnapshot {
    this.assertBranchExists(branchId);
    return {
      branchId,
      branches: this.listBranches(),
      stats: this.getStats(branchId),
      pages: this.listPages(branchId),
      provenance: this.store.listProvenance(branchId),
      recentEvents: this.store.listTelemetry(branchId, 100),
      certificates: this.store.listCertificates(50),
    };
  }

  public subscribe(listener: (event: TelemetryEvent) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  public recordTelemetry(event: Omit<TelemetryEvent, 'id' | 'timestamp'>): TelemetryEvent {
    const fullEvent: TelemetryEvent = {
      ...event,
      id: `evt_${randomUUID().replace(/-/g, '').slice(0, 12)}`,
      timestamp: Date.now(),
      severity: event.severity ?? 'info',
    };

    this.store.insertTelemetry(fullEvent);

    for (const listener of this.listeners) {
      try {
        listener(fullEvent);
      } catch {
        // Isolate subscriber exceptions from kernel execution
      }
    }

    return fullEvent;
  }

  public close(): void {
    this.listeners.clear();
    this.store.close();
  }
}

export function createMMU(config?: MMUConfig): PageTableMMU {
  return new PageTableMMU(config);
}
