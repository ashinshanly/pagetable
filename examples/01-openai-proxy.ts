/**
 * Example 01 — Transparent OpenAI Wire Proxy with Virtual Memory & Mid-Flight Page Faults
 *
 * Starts a local PageTable Wire Proxy forwarding to OpenAI (`/v1/chat/completions`).
 * Any OpenAI SDK or `fetch` client can point `OPENAI_BASE_URL` at this proxy to get:
 *   - 60-85% token reduction via automatic demand paging of oversized tool outputs
 *   - 100% KV-cache prefix stability (Ring-0 system prompts stay byte-identical)
 *   - Ring-3 NX quarantine blocking indirect prompt injections & memory poisoning
 *   - Invisible mid-flight `mmu_page_fault` / `mmu_read_lines` / `mmu_search_swap` resolution
 *
 * Run:
 *   npm run build
 *   OPENAI_API_KEY=sk-... node --experimental-strip-types examples/01-openai-proxy.ts
 *
 * Or point any existing OpenAI SDK client at a running CLI proxy:
 *   npx pagetable proxy --port 7331
 *   export OPENAI_BASE_URL=http://127.0.0.1:7331/v1
 */

import { PageTableProxyServer, createMMU } from 'pagetable';

async function main(): Promise<void> {
  const mmu = createMMU({
    dbPath: ':memory:',
    maxResidentTokens: 8_000,
    oversizePageThreshold: 800,
    policy: 'clock-pro',
    enableNXGuard: true,
    autoQuarantine: true,
    pricingModel: 'gpt-5',
  });

  const proxy = new PageTableProxyServer({
    host: '127.0.0.1',
    port: Number(process.env.PAGETABLE_PORT ?? 7331),
    mmu,
    upstreams: {
      openai: process.env.OPENAI_UPSTREAM_URL ?? 'https://api.openai.com',
    },
    injectMmuTools: true,
    maxFaultHops: 4,
  });

  const { url } = await proxy.start();
  console.log(`PageTable OpenAI Proxy listening at ${url}`);
  console.log(`Set OPENAI_BASE_URL=${url}/v1 in any OpenAI SDK or agent framework.\n`);

  const apiKey = process.env.OPENAI_API_KEY;
  if (!apiKey) {
    console.log('Tip: set OPENAI_API_KEY to send a live request through the proxy.');
    console.log('Shutting down cleanly.');
    await proxy.stop();
    mmu.close();
    return;
  }

  // Simulate a huge CI test log that PageTable auto-swaps to a ~60-token PTE stub
  const giantToolLog = [
    ...Array.from({ length: 140 }, (_, i) => `tests/unit/test_${i}.ts ... PASS`),
    'FAIL tests/auth/jwt.test.ts:142 — AssertionError: ERR_JWT_CLOCK_SKEW_401 (skew=95s)',
    ...Array.from({ length: 40 }, (_, i) => `tests/integration/test_${i}.ts ... PASS`),
  ].join('\n');

  try {
    const response = await fetch(`${url}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model: process.env.OPENAI_MODEL ?? 'gpt-4.1',
        messages: [
          {
            role: 'system',
            content: 'You are a concise debugging engineer. Cite exact file paths and error codes.',
          },
          { role: 'user', content: 'Inspect the test run and tell me which test failed and why.' },
          {
            role: 'assistant',
            content: '',
            tool_calls: [
              {
                id: 'call_test_1',
                type: 'function',
                function: { name: 'vitest', arguments: '{}' },
              },
            ],
          },
          {
            role: 'tool',
            name: 'vitest',
            tool_call_id: 'call_test_1',
            content: giantToolLog,
          },
        ],
      }),
    });

    console.log('PageTable Telemetry Headers:');
    console.log('  Original Tokens :', response.headers.get('x-pagetable-original-tokens'));
    console.log('  Sent Tokens     :', response.headers.get('x-pagetable-sent-tokens'));
    console.log('  Saved Tokens    :', response.headers.get('x-pagetable-saved-tokens'));
    console.log('  Mid-Flight Hops :', response.headers.get('x-pagetable-fault-hops'));
    console.log('  KV Prefix Stable:', response.headers.get('x-pagetable-kv-prefix-stable'));

    const payload = (await response.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    console.log('\nAssistant Response:\n', payload.choices?.[0]?.message?.content ?? payload);
  } finally {
    await proxy.stop();
    mmu.close();
  }
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
