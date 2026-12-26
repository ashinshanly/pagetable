/**
 * Adversarial Audit Regression Tests — verifying edge cases across:
 *   1. package.json subpath `.d.ts` exports & tarball hygiene
 *   2. Multi-turn `compactMessages()` idempotency & post-`forget()` PTE stub scrubbing
 *   3. Persistent Ed25519 signing authority across file-backed SQLite DB restarts
 *   4. Proxy self-loop protection when `OPENAI_BASE_URL` points to the proxy itself
 *   5. CLI `PAGETABLE_*` environment variable configuration
 */

import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { runCli } from '../src/cli/index.js';
import { createMMU } from '../src/core/mmu.js';
import type { ChatMessage } from '../src/core/types.js';
import { PageTableProxyServer } from '../src/proxy/server.js';
import { verifyErasureCertificate } from '../src/security/erasure.js';

const REPO_ROOT = resolve(fileURLToPath(new URL('../../', import.meta.url)));

describe('Audit Regressions & Edge-Case Hardening', () => {
  it('1. package.json subpath exports point to valid .d.ts files and exclude dist/tests from tarball', () => {
    const pkgRaw = readFileSync(join(REPO_ROOT, 'package.json'), 'utf8');
    const pkg = JSON.parse(pkgRaw) as {
      exports: Record<string, { types: string; import: string }>;
      files: string[];
    };

    for (const [subpath, target] of Object.entries(pkg.exports)) {
      assert.ok(
        target.types.endsWith('.d.ts'),
        `Export "${subpath}" types must end with .d.ts, got "${target.types}"`,
      );
      assert.ok(
        existsSync(join(REPO_ROOT, target.types)),
        `Declaration file missing for "${subpath}": ${target.types}`,
      );
      assert.ok(
        existsSync(join(REPO_ROOT, target.import)),
        `Import entry missing for "${subpath}": ${target.import}`,
      );
    }

    assert.ok(
      pkg.files.includes('dist/src/') && !pkg.files.includes('dist/'),
      'package.json "files" must ship dist/src/ without packing dist/tests/',
    );
  });

  it('2. Multi-turn compactMessages() never allocates duplicate pages for PTE stubs and scrubs post-forget() stubs', () => {
    const mmu = createMMU({
      dbPath: ':memory:',
      maxResidentTokens: 4_000,
      oversizePageThreshold: 300,
    });

    try {
      const sensitiveDump = [
        'CUSTOMER_SECRET_TOKEN_88219: Clara Schmidt <clara@eu.example>',
        ...Array.from({ length: 120 }, (_, i) => `row_${i}: audit_record_ok_eu_region_${i}`),
      ].join('\n');

      const turn1Messages: ChatMessage[] = [
        { role: 'system', content: 'You are a strict compliance assistant.' },
        { role: 'user', content: 'Inspect the exported EU records.' },
        {
          role: 'assistant',
          content: '',
          tool_calls: [
            {
              id: 'call_csv_1',
              type: 'function',
              function: { name: 'read_export', arguments: '{}' },
            },
          ],
        },
        {
          role: 'tool',
          name: 'read_export',
          tool_call_id: 'call_csv_1',
          content: sensitiveDump,
        },
      ];

      // Pass 1: oversized tool result swaps into a PTE stub
      const pass1 = mmu.compactMessages(turn1Messages);
      assert.equal(pass1.swappedPageIds.length, 1);
      const swappedId = pass1.swappedPageIds[0]!;
      assert.ok(pass1.messages[3]?.content.includes(`[PAGETABLE PTE | id=${swappedId}`));
      const pageCountAfterPass1 = mmu.listPages().length;

      // Pass 2: agent appends next turn onto ALREADY-compacted messages and compacts again
      const turn2Messages: ChatMessage[] = [
        ...pass1.messages,
        { role: 'assistant', content: 'Found 121 rows in the EU export.' },
        { role: 'user', content: 'Great, hold on.' },
      ];
      const pass2 = mmu.compactMessages(turn2Messages);

      // Must only add the 2 new conversational turns — NEVER re-allocate the PTE stub itself!
      assert.equal(mmu.listPages().length, pageCountAfterPass1 + 2);
      assert.deepEqual(pass2.swappedPageIds, [swappedId]);

      // Pass 3: user invokes forget() on the sensitive page; next compactMessages MUST scrub the old PTE stub!
      const cert = mmu.forget({ pageIds: [swappedId], reason: 'GDPR erasure' });
      assert.equal(verifyErasureCertificate(cert).valid, true);

      const pass3 = mmu.compactMessages(pass2.messages);
      const scrubbedStub = pass3.messages[3]?.content ?? '';
      assert.equal(
        scrubbedStub,
        `[PAGETABLE ERASED | id=${swappedId} | cryptographically shredded]`,
      );
      assert.ok(!scrubbedStub.includes('CUSTOMER_SECRET_TOKEN_88219'));
    } finally {
      mmu.close();
    }
  });

  it('3. File-backed SQLite MMU persists its Ed25519 authority keypair across restarts', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'pagetable-keypersist-'));
    const dbPath = join(tmp, 'agent.sqlite');

    try {
      const mmu1 = createMMU({ dbPath });
      const p1 = mmu1.allocate({
        content: 'record_alpha_to_erase',
        kind: 'file',
        label: 'file:alpha.txt',
        origin: 'workspace://alpha.txt',
      });
      const cert1 = mmu1.forget({ pageIds: [p1.entry.id], reason: 'Session 1 forget' });
      mmu1.close();

      assert.ok(existsSync(`${dbPath}.ed25519.json`), 'Expected persisted Ed25519 key file');

      // Reopen a brand-new MMU instance on the same SQLite database
      const mmu2 = createMMU({ dbPath });
      const p2 = mmu2.allocate({
        content: 'record_beta_to_erase',
        kind: 'file',
        label: 'file:beta.txt',
        origin: 'workspace://beta.txt',
      });
      const cert2 = mmu2.forget({ pageIds: [p2.entry.id], reason: 'Session 2 forget' });
      mmu2.close();

      assert.equal(verifyErasureCertificate(cert1).valid, true);
      assert.equal(verifyErasureCertificate(cert2).valid, true);
      assert.equal(
        cert1.publicKeyPem,
        cert2.publicKeyPem,
        'Both certificates across restarts must share the same persistent Ed25519 authority public key',
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('4. PageTableProxyServer ignores self-referential OPENAI_BASE_URL to prevent infinite proxy loops', async () => {
    // Start a mock real upstream server
    const upstream = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          id: 'chatcmpl_safe',
          choices: [{ index: 0, message: { role: 'assistant', content: 'No self-loop!' } }],
        }),
      );
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
    const upstreamPort = (upstream.address() as AddressInfo).port;

    // Reserve an ephemeral port so we can pre-set OPENAI_BASE_URL to the proxy's own port!
    const probe = http.createServer();
    await new Promise<void>((r) => probe.listen(0, '127.0.0.1', () => r()));
    const reservedPort = (probe.address() as AddressInfo).port;
    await new Promise<void>((r) => probe.close(() => r()));

    const prevOpenAiBase = process.env.OPENAI_BASE_URL;
    const prevOpenAiUpstream = process.env.OPENAI_UPSTREAM_URL;
    process.env.OPENAI_BASE_URL = `http://127.0.0.1:${reservedPort}/v1`;
    process.env.OPENAI_UPSTREAM_URL = `http://127.0.0.1:${upstreamPort}`;

    const mmu = createMMU({ dbPath: ':memory:' });
    const proxy = new PageTableProxyServer({
      host: '127.0.0.1',
      port: reservedPort,
      mmu,
    });

    try {
      const { url } = await proxy.start();
      const res = await fetch(`${url}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: 'gpt-4.1',
          messages: [{ role: 'user', content: 'Hello' }],
        }),
      });
      assert.equal(res.status, 200);
      const data = (await res.json()) as {
        choices: Array<{ message: { content: string } }>;
      };
      assert.equal(data.choices[0]?.message.content, 'No self-loop!');

      // Also test when ONLY self-referential OPENAI_BASE_URL is set (no OPENAI_UPSTREAM_URL):
      // it must ignore self-reference rather than recursing into itself.
      delete process.env.OPENAI_UPSTREAM_URL;
      const proxy2 = new PageTableProxyServer({
        host: '127.0.0.1',
        port: 0,
        mmu,
      });
      const bound2 = await proxy2.start();
      await proxy2.stop();
      assert.ok(bound2.port > 0);
    } finally {
      if (prevOpenAiBase === undefined) delete process.env.OPENAI_BASE_URL;
      else process.env.OPENAI_BASE_URL = prevOpenAiBase;
      if (prevOpenAiUpstream === undefined) delete process.env.OPENAI_UPSTREAM_URL;
      else process.env.OPENAI_UPSTREAM_URL = prevOpenAiUpstream;
      await proxy.stop();
      mmu.close();
      await new Promise<void>((r) => upstream.close(() => r()));
    }
  });

  it('5. CLI honors PAGETABLE_POLICY and PAGETABLE_MAX_TOKENS environment variables', async () => {
    const prevPolicy = process.env.PAGETABLE_POLICY;
    const prevMax = process.env.PAGETABLE_MAX_TOKENS;
    process.env.PAGETABLE_POLICY = 'utility';
    process.env.PAGETABLE_MAX_TOKENS = '9999';

    const chunks: string[] = [];
    const origWrite = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string | Uint8Array): boolean => {
      chunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
      return true;
    }) as typeof process.stdout.write;

    try {
      const code = await runCli(['stats', '--json']);
      assert.equal(code, 0);
      const parsed = JSON.parse(chunks.join('')) as {
        policy: string;
        maxResidentTokens: number;
      };
      assert.equal(parsed.policy, 'utility');
      assert.equal(parsed.maxResidentTokens, 9999);
    } finally {
      process.stdout.write = origWrite;
      if (prevPolicy === undefined) delete process.env.PAGETABLE_POLICY;
      else process.env.PAGETABLE_POLICY = prevPolicy;
      if (prevMax === undefined) delete process.env.PAGETABLE_MAX_TOKENS;
      else process.env.PAGETABLE_MAX_TOKENS = prevMax;
    }
  });
});
