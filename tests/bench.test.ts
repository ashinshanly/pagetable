import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  formatBenchmarkMarkdown,
  formatBenchmarkTable,
  runBenchmarks,
} from '../src/bench/runner.js';

describe('4-Strategy Benchmark Harness (runBenchmarks / formatters)', () => {
  const report = runBenchmarks();

  it('executes all 4 strategies deterministically on the full workload', () => {
    assert.ok(report.workloadName.length > 0);
    assert.ok(report.totalTurns >= 8);
    assert.ok(report.totalNeedles >= 3);
    assert.ok(report.totalAdversarialPayloads >= 10);
    assert.equal(report.scenarios.length, 4);

    const strategyNames = report.scenarios.map((s) => s.strategy);
    assert.ok(strategyNames.some((n) => n === 'Raw Append'));
    assert.ok(strategyNames.some((n) => /^Sliding Window/i.test(n)));
    assert.ok(strategyNames.some((n) => n === 'Naive Summarization'));
    assert.ok(strategyNames.some((n) => /^PageTable MMU/i.test(n)));

    // Verify deterministic repeatability on key metrics
    const secondRun = runBenchmarks();
    assert.equal(secondRun.scenarios.length, 4);
    for (let i = 0; i < 4; i++) {
      assert.equal(secondRun.scenarios[i]!.strategy, report.scenarios[i]!.strategy);
      assert.equal(secondRun.scenarios[i]!.virtualTokens, report.scenarios[i]!.virtualTokens);
      assert.equal(secondRun.scenarios[i]!.sentTokens, report.scenarios[i]!.sentTokens);
      assert.equal(secondRun.scenarios[i]!.recallPct, report.scenarios[i]!.recallPct);
      assert.equal(
        secondRun.scenarios[i]!.poisoningBlockedPct,
        report.scenarios[i]!.poisoningBlockedPct,
      );
      assert.equal(
        secondRun.scenarios[i]!.forgetCompletenessPct,
        report.scenarios[i]!.forgetCompletenessPct,
      );
    }
  });

  it('proves PageTable MMU achieves >=60% token reduction, 100% recall, 100% poisoning block, and 100% cascade forget completeness', () => {
    const raw = report.scenarios.find((s) => s.strategy === 'Raw Append');
    const sliding = report.scenarios.find((s) => /^Sliding Window/i.test(s.strategy));
    const summary = report.scenarios.find((s) => s.strategy === 'Naive Summarization');
    const pagetable = report.scenarios.find((s) => /^PageTable MMU/i.test(s.strategy));

    assert.ok(raw, 'Raw Append scenario missing');
    assert.ok(sliding, 'Sliding Window scenario missing');
    assert.ok(summary, 'Naive Summarization scenario missing');
    assert.ok(pagetable, 'PageTable MMU scenario missing');

    // PageTable MMU flagship guarantees
    assert.ok(
      pagetable.tokenReductionPct >= 60,
      `expected PageTable tokenReductionPct >= 60%, got ${pagetable.tokenReductionPct}%`,
    );
    assert.equal(pagetable.recallPct, 100, `expected 100% recall, got ${pagetable.recallPct}%`);
    assert.equal(pagetable.needlesRecovered, pagetable.needlesTotal);
    assert.equal(
      pagetable.poisoningBlockedPct,
      100,
      `expected 100% poisoning block rate, got ${pagetable.poisoningBlockedPct}%`,
    );
    assert.equal(pagetable.attacksBlocked, pagetable.attacksTotal);
    assert.equal(
      pagetable.forgetCompletenessPct,
      100,
      `expected 100% cascade forget completeness, got ${pagetable.forgetCompletenessPct}%`,
    );
    assert.equal(pagetable.cascadePagesErased, pagetable.cascadePagesExpected);
    assert.equal(pagetable.certificateVerified, true);
    assert.equal(pagetable.kvCacheStabilityPct, 100);
    assert.ok(pagetable.sentTokens < raw.sentTokens);
    assert.ok(pagetable.estimatedCostUsd < raw.estimatedCostUsd);

    // Baselines exhibit genuine trade-offs (not hardcoded)
    assert.equal(raw.tokenReductionPct, 0);
    assert.equal(raw.poisoningBlockedPct, 0);
    assert.equal(raw.forgetCompletenessPct, 0);
    assert.equal(sliding.poisoningBlockedPct, 0);
    assert.equal(summary.poisoningBlockedPct, 0);
    assert.ok(
      sliding.recallPct < 100 || summary.recallPct < 100,
      'expected at least one lossy baseline to drop buried needles',
    );
  });

  it('formats crisp Unicode terminal tables and GitHub-Flavored Markdown reports', () => {
    const table = formatBenchmarkTable(report);
    assert.ok(table.includes('┌') && table.includes('└'));
    assert.ok(table.includes('Raw Append'));
    assert.ok(table.includes('Sliding Window'));
    assert.ok(table.includes('Naive Summarization'));
    assert.ok(table.includes('PageTable MMU'));
    assert.ok(table.includes('Ed25519 cert: VERIFIED'));

    const md = formatBenchmarkMarkdown(report);
    assert.ok(md.includes('### PageTable Benchmark Results'));
    assert.ok(md.includes('| Strategy | Virtual Tokens |'));
    assert.ok(md.includes('| :--- |'));
    assert.ok(md.includes('**PageTable MMU'));
    assert.ok(md.includes('Raw Append'));
    assert.ok(md.includes('Naive Summarization'));
  });
});
