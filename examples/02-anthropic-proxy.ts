/**
 * Example 02 — Transparent Anthropic Messages Proxy with Prompt-Cache Stability & NX Defense
 *
 * Starts a local PageTable Wire Proxy forwarding `/v1/messages` to Anthropic.
 * Keeps `system` prompts byte-identical for Anthropic prompt caching (100% KV prefix stability),
 * swaps oversized `tool_result` blocks to compact PTE descriptors, quarantines Ring-3 prompt
 * injections before they reach Claude, and transparently resolves mid-flight `tool_use` page faults.
 *
 * Run:
 *   npm run build
 *   ANTHROPIC_API_KEY=sk-ant-... node --experimental-strip-types examples/02-anthropic-proxy.ts
 *
 * Or with `@anthropic-ai/sdk` or Claude Code:
 *   npx pagetable proxy --port 7331
 *   export ANTHROPIC_BASE_URL=http://127.0.0.1:7331
 */

import { PageTableProxyServer, createMMU } from 'pagetable';

async function main(): Promise<void> {
  const mmu = createMMU({
    dbPath: ':memory:',
    maxResidentTokens: 12_000,
    oversizePageThreshold: 800,
    policy: 'clock-pro',
    enableNXGuard: true,
    autoQuarantine: true,
    pricingModel: 'claude-sonnet-4-5',
  });

  const proxy = new PageTableProxyServer({
    host: '127.0.0.1',
    port: Number(process.env.PAGETABLE_PORT ?? 7331),
    mmu,
    upstreams: {
      anthropic: process.env.ANTHROPIC_UPSTREAM_URL ?? 'https://api.anthropic.com',
    },
    injectMmuTools: true,
    maxFaultHops: 4,
  });

  const { url } = await proxy.start();
  console.log(`PageTable Anthropic Proxy listening at ${url}`);
  console.log(`Set ANTHROPIC_BASE_URL=${url} in Anthropic SDK or Claude Code.\n`);

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    console.log('Tip: set ANTHROPIC_API_KEY to send a live Claude request through the proxy.');
    console.log('Shutting down cleanly.');
    await proxy.stop();
    mmu.close();
    return;
  }

  const largeBuildOutput = [
    ...Array.from({ length: 120 }, (_, i) => `[tsc] checked src/module_${i}.ts (0 errors)`),
    'src/proxy/sse.ts(88,14): error TS2345: Argument of type "Buffer" is not assignable to parameter of type "string".',
    ...Array.from({ length: 60 }, (_, i) => `[tsc] checked src/util_${i}.ts (0 errors)`),
  ].join('\n');

  try {
    const response = await fetch(`${url}/v1/messages`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: process.env.ANTHROPIC_MODEL ?? 'claude-sonnet-4-5',
        max_tokens: 512,
        system: 'You are a TypeScript compiler expert. Pinpoint exact file, line, and fix.',
        messages: [
          {
            role: 'user',
            content: 'Diagnose the TypeScript compilation error from the build tool output.',
          },
          {
            role: 'assistant',
            content: [
              {
                type: 'tool_use',
                id: 'toolu_tsc_01',
                name: 'tsc_check',
                input: { project: 'tsconfig.json' },
              },
            ],
          },
          {
            role: 'user',
            content: [
              {
                type: 'tool_result',
                tool_use_id: 'toolu_tsc_01',
                content: largeBuildOutput,
              },
            ],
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
      content?: Array<{ type: string; text?: string }>;
    };
    const text = payload.content?.find((block) => block.type === 'text')?.text;
    console.log('\nClaude Response:\n', text ?? payload);
  } finally {
    await proxy.stop();
    mmu.close();
  }
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
