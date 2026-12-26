/**
 * Example 04 — Copy-on-Write (CoW) Virtual Memory Branching for Multi-Path Agent Exploration
 *
 * Demonstrates zero-API-key speculative agent branching:
 *   1. Seed a shared baseline context on `main` (pinned Ring-0 kernel + Ring-2 codebase + large log)
 *   2. CoW-fork two isolated virtual address spaces (`experiment/redis-cache` & `experiment/sqlite-lru`)
 *   3. Explore divergent implementations, pin pages, and trigger demand page faults independently
 *   4. Compare branches cleanly with `diffBranches()` while leaving `main` untouched
 *
 * Run:
 *   npm run build && node --no-warnings=ExperimentalWarning --experimental-strip-types examples/04-cow-branching.ts
 */

import { ProtectionRing, createMMU } from 'pagetable';

function main(): void {
  const mmu = createMMU({
    dbPath: ':memory:',
    maxResidentTokens: 4_000,
    oversizePageThreshold: 500,
    policy: 'clock-pro',
  });

  try {
    // 1. Seed shared baseline state on `main`
    mmu.allocate({
      content: 'Kernel invariant: preserve sub-10ms p99 API latency with zero data loss.',
      kind: 'system',
      label: 'system:kernel',
      origin: 'system:prompt',
      ring: ProtectionRing.RING_0_KERNEL,
    });

    const routerFile = mmu.allocate({
      content: [
        'export interface CacheBackend {',
        '  get(key: string): Promise<string | null>;',
        '  set(key: string, value: string, ttlSeconds: number): Promise<void>;',
        '}',
      ].join('\n'),
      kind: 'file',
      label: 'file:src/cache/interface.ts',
      origin: 'workspace://src/cache/interface.ts',
      ring: ProtectionRing.RING_2_WORKSPACE,
    });

    const benchmarkTrace = mmu.allocate({
      content: Array.from(
        { length: 140 },
        (_, i) =>
          i === 84
            ? '[perf] HOTSPOT: cache miss storm on /api/v2/sessions (p99=184ms, missRate=42%)'
            : `[perf] endpoint_${i} p50=3.2ms p99=8.1ms ok`,
      ).join('\n'),
      kind: 'tool_result',
      label: 'tool:loadtest-report',
      origin: 'tool:k6',
      ring: ProtectionRing.RING_2_WORKSPACE,
    });

    console.log(
      `[main] seeded ${mmu.listPages('main').length} pages (loadtest status=${benchmarkTrace.entry.status}, ${benchmarkTrace.entry.tokens} tok -> ${benchmarkTrace.entry.descriptorTokens} tok PTE)`,
    );

    // 2. Copy-on-Write fork two parallel agent exploration branches
    const redisBranch = mmu.fork('experiment/redis-cache');
    const lruBranch = mmu.fork('experiment/sqlite-lru');

    // 3a. Branch A explores a distributed Redis cache and pins the interface contract
    mmu.pin(routerFile.entry.id, redisBranch.id);
    mmu.allocate({
      content:
        'export class RedisCache implements CacheBackend { /* pipelined cluster adapter, ttl=60s */ }',
      kind: 'file',
      label: 'file:src/cache/redis.ts',
      origin: 'workspace://src/cache/redis.ts',
      ring: ProtectionRing.RING_2_WORKSPACE,
      branchId: redisBranch.id,
      parentIds: [routerFile.entry.id],
    });

    // Demand-fault the hotspot inside Branch A without loading the whole 140-line trace
    const fault = mmu.pageFault(benchmarkTrace.entry.id, {
      branchId: redisBranch.id,
      query: 'HOTSPOT',
      maxTokens: 250,
    });
    console.log(
      `[${redisBranch.name}] demand-faulted lines ${fault.returnedLines[0]}-${fault.returnedLines[1]} in ${fault.faultLatencyMs}ms`,
    );

    // 3b. Branch B explores an embedded SQLite LRU cache
    mmu.allocate({
      content:
        'export class SqliteLruCache implements CacheBackend { /* WAL-backed local cache, 0 infra */ }',
      kind: 'file',
      label: 'file:src/cache/sqlite-lru.ts',
      origin: 'workspace://src/cache/sqlite-lru.ts',
      ring: ProtectionRing.RING_2_WORKSPACE,
      branchId: lruBranch.id,
      parentIds: [routerFile.entry.id],
    });

    // 4. Inspect all branches & diff `main` vs `experiment/redis-cache`
    console.log('\nActive Virtual Memory Branches:');
    for (const b of mmu.listBranches()) {
      console.log(
        `  - ${b.name} (id=${b.id}, parent=${b.parentBranchId ?? 'root'}, pages=${b.pageCount}, virtual=${b.virtualTokens} tok, resident=${b.residentTokens} tok)`,
      );
    }

    const diff = mmu.diffBranches('main', redisBranch.id);
    console.log(`\nDiff main -> ${redisBranch.name}:`);
    console.log(`  Shared pages  : ${diff.sharedCount}`);
    console.log(`  Added pages   : ${diff.added.map((p) => p.label).join(', ') || '(none)'}`);
    console.log(`  Removed pages : ${diff.removed.map((p) => p.label).join(', ') || '(none)'}`);
    console.log(
      `  Status changes: ${diff.statusChanged.map((c) => `${c.label} (${c.baseStatus} -> ${c.targetStatus})`).join(', ') || '(none)'}`,
    );
  } finally {
    mmu.close();
  }
}

main();
