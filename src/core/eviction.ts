/**
 * Virtual Memory Page Eviction Policies: LRU, scan-resistant Clock-Pro, and
 * ring- & utility-weighted Knapsack Utility.
 */

import { ProtectionRing, type EvictionPolicyName, type PageTableEntry } from './types.js';

const RECENCY_HALF_LIFE_MS = 300_000; // 5 minutes

function getRingUtilityWeight(ring: ProtectionRing): number {
  switch (ring) {
    case ProtectionRing.RING_0_KERNEL:
      return Number.POSITIVE_INFINITY;
    case ProtectionRing.RING_1_USER:
      return 3.0;
    case ProtectionRing.RING_2_WORKSPACE:
      return 1.8;
    case ProtectionRing.RING_3_UNTRUSTED:
      return 0.7;
    default:
      return 1.0;
  }
}

/**
 * Computes token-efficiency utility score for a resident page:
 * combines recency decay, accessCount, faultCount, protection ring privilege,
 * taint discount, and log-scaled token footprint cost (`utility / log2(tokens + 2)`).
 * Higher score = more valuable to retain in physical RAM.
 */
export function computePageUtility(entry: PageTableEntry, now = Date.now()): number {
  if (entry.status === 'pinned' || entry.ring === ProtectionRing.RING_0_KERNEL) {
    return Number.POSITIVE_INFINITY;
  }

  const ageMs = Math.max(0, now - entry.lastAccessedAt);
  const recency = Math.exp((-ageMs * Math.LN2) / RECENCY_HALF_LIFE_MS);
  const accessFactor = Math.log2(Math.max(0, entry.accessCount) + 1);
  const faultFactor = Math.max(0, entry.faultCount) * 1.6;
  const ringWeight = getRingUtilityWeight(entry.ring);
  const taintMultiplier = entry.tainted ? 0.85 : 1.0;

  const rawUtility =
    ringWeight * (1.0 + recency * 2.0 + accessFactor + faultFactor) * taintMultiplier;
  const tokenCost = Math.log2(Math.max(1, entry.tokens) + 2);

  return rawUtility / tokenCost;
}

function isHotWorkingSetPage(entry: PageTableEntry): boolean {
  return entry.faultCount > 0 || entry.accessCount >= 2;
}

/**
 * Clock-Pro scan-resistant victim selection:
 *
 * 1. Partitions evictable resident pages into:
 *    - Cold / scan-candidate tier (`accessCount <= 1 && faultCount === 0`), where
 *      large one-time scan dumps (e.g. giant pytest/file outputs) live.
 *    - Hot working-set tier (`faultCount > 0 || accessCount >= 2`).
 * 2. Runs a Clock second-chance hand over the Cold tier first (evicting unreferenced
 *    pages first and clearing `referenced = false` on the first sweep, prioritizing
 *    large one-time scan footprints over small cold metadata).
 * 3. Only if evicting all Cold pages still does not meet `tokensToFree`, runs a
 *    Clock second-chance hand over the Hot tier (clearing `referenced = false` on
 *    first sweep and evicting least-heated / oldest pages on second sweep).
 */
function selectClockProVictims(
  eligible: PageTableEntry[],
  tokensToFree: number,
): PageTableEntry[] {
  const cold = eligible.filter((p) => !isHotWorkingSetPage(p));
  const hot = eligible.filter((p) => isHotWorkingSetPage(p));

  const victims: PageTableEntry[] = [];
  let freed = 0;

  // Cold tier order: prioritize large one-time scan dumps (higher tokens), then older lastAccessedAt
  const coldOrdered = [...cold].sort((a, b) => {
    const aLargeScan = a.tokens >= 400 ? 1 : 0;
    const bLargeScan = b.tokens >= 400 ? 1 : 0;
    if (aLargeScan !== bLargeScan) return bLargeScan - aLargeScan;
    if (b.tokens !== a.tokens) return b.tokens - a.tokens;
    if (a.lastAccessedAt !== b.lastAccessedAt) return a.lastAccessedAt - b.lastAccessedAt;
    return a.id.localeCompare(b.id);
  });

  // Clock sweep over Cold tier (max 2 passes: pass 0 skips & clears referenced; pass 1 evicts remaining)
  const coldEvicted = new Set<string>();
  for (let pass = 0; pass < 2 && freed < tokensToFree; pass++) {
    for (const page of coldOrdered) {
      if (freed >= tokensToFree) break;
      if (coldEvicted.has(page.id)) continue;

      if (pass === 0 && page.referenced) {
        page.referenced = false;
        continue;
      }

      coldEvicted.add(page.id);
      victims.push(page);
      freed += Math.max(1, page.tokens);
    }
  }

  if (freed >= tokensToFree) {
    return victims;
  }

  // Hot tier order: oldest lastAccessedAt first, tie-break by lower heat (faultCount*3 + accessCount)
  const hotOrdered = [...hot].sort((a, b) => {
    if (a.lastAccessedAt !== b.lastAccessedAt) return a.lastAccessedAt - b.lastAccessedAt;
    const aHeat = a.faultCount * 3 + a.accessCount;
    const bHeat = b.faultCount * 3 + b.accessCount;
    if (aHeat !== bHeat) return aHeat - bHeat;
    if (b.tokens !== a.tokens) return b.tokens - a.tokens;
    return a.id.localeCompare(b.id);
  });

  // Clock sweep over Hot tier (pass 0 clears referenced bit for second-chance; pass 1 evicts)
  const hotEvicted = new Set<string>();
  for (let pass = 0; pass < 2 && freed < tokensToFree; pass++) {
    for (const page of hotOrdered) {
      if (freed >= tokensToFree) break;
      if (hotEvicted.has(page.id)) continue;

      if (pass === 0 && page.referenced) {
        page.referenced = false;
        continue;
      }

      hotEvicted.add(page.id);
      victims.push(page);
      freed += Math.max(1, page.tokens);
    }
  }

  return victims;
}

/**
 * Selects resident pages to swap out until at least `tokensToFree` tokens are freed.
 *
 * Invariants:
 * - NEVER evicts pages with `status === 'pinned'` or `ring === ProtectionRing.RING_0_KERNEL`.
 * - Only considers pages currently in `status === 'resident'`.
 */
export function selectEvictionVictims(
  candidates: PageTableEntry[],
  tokensToFree: number,
  policy: EvictionPolicyName,
  now = Date.now(),
): PageTableEntry[] {
  if (tokensToFree <= 0 || candidates.length === 0) {
    return [];
  }

  const eligible = candidates.filter(
    (entry) =>
      entry.status === 'resident' &&
      entry.ring !== ProtectionRing.RING_0_KERNEL,
  );

  if (eligible.length === 0) {
    return [];
  }

  if (policy === 'clock-pro') {
    return selectClockProVictims(eligible, tokensToFree);
  }

  let ordered: PageTableEntry[];

  if (policy === 'lru') {
    ordered = [...eligible].sort((a, b) => {
      if (a.lastAccessedAt !== b.lastAccessedAt) return a.lastAccessedAt - b.lastAccessedAt;
      if (a.createdAt !== b.createdAt) return a.createdAt - b.createdAt;
      if (b.tokens !== a.tokens) return b.tokens - a.tokens;
      return a.id.localeCompare(b.id);
    });
  } else {
    // 'utility': lowest token-efficiency utility evicted first
    const scored = eligible.map((entry) => ({
      entry,
      utility: computePageUtility(entry, now),
    }));
    scored.sort((a, b) => {
      if (a.utility !== b.utility) return a.utility - b.utility;
      if (a.entry.lastAccessedAt !== b.entry.lastAccessedAt) {
        return a.entry.lastAccessedAt - b.entry.lastAccessedAt;
      }
      if (b.entry.tokens !== a.entry.tokens) return b.entry.tokens - a.entry.tokens;
      return a.entry.id.localeCompare(b.entry.id);
    });
    ordered = scored.map((item) => item.entry);
  }

  const victims: PageTableEntry[] = [];
  let freed = 0;

  for (const page of ordered) {
    if (freed >= tokensToFree) break;
    victims.push(page);
    freed += Math.max(1, page.tokens);
  }

  return victims;
}
