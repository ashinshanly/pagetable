/**
 * Example 06: Streaming (`stream: true`) OpenRouter / Groq / OpenAI Proxy
 *
 * Shows how PageTable compacts oversized tool outputs on prefixed router URLs
 * (`/api/v1`) and resolves `mmu_page_fault` tool calls mid-flight over SSE
 * before streaming the final answer back to your app.
 *
 * Run (uses OPENROUTER_API_KEY, defaults to a free model):
 *   OPENROUTER_API_KEY=sk-or-... node --experimental-strip-types examples/06-openrouter-streaming.ts
 */

import { createMMU, PageTableProxyServer } from '../dist/src/index.js';

const apiKey = process.env.OPENROUTER_API_KEY;
if (!apiKey) {
  console.error('Set OPENROUTER_API_KEY to run against OpenRouter.');
  process.exit(1);
}

const model = process.env.OPENROUTER_MODEL ?? 'nvidia/nemotron-3.5-super-vl:free';

const mmu = createMMU({
  dbPath: ':memory:',
  maxResidentTokens: 4_000,
  oversizePageThreshold: 500,
  policy: 'clock-pro',
});

const proxy = new PageTableProxyServer({
  mmu,
  host: '127.0.0.1',
  port: 0,
  upstreams: {
    openai: 'https://openrouter.ai/api/v1',
  },
});

const bound = await proxy.start();

// Build a synthetic 500-line crash log with one buried root cause
const logLines = Array.from({ length: 500 }, (_, i) => {
  const n = i + 1;
  if (n === 318) {
    return '2026-12-30T11:41:09Z ERROR [auth] ERR_JWT_CLOCK_SKEW: token iat +4120ms > maxSkew 3000ms (auth.ts:142)';
  }
  return `2026-12-30T11:41:00Z INFO [worker-${(n % 4) + 1}] GET /health 200 OK seq=${n}`;
});

try {
  const res = await fetch(`${bound.url}/v1/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      stream: true,
      messages: [
        { role: 'system', content: 'You are a concise debugging assistant.' },
        { role: 'user', content: 'Inspect the gateway crash log and find the exact error code and drift.' },
        {
          role: 'assistant',
          content: null,
          tool_calls: [
            {
              id: 'call_log_1',
              type: 'function',
              function: { name: 'read_file', arguments: '{"path":"logs/gateway-crash.log"}' },
            },
          ],
        },
        {
          role: 'tool',
          tool_call_id: 'call_log_1',
          content: logLines.join('\n'),
        },
      ],
    }),
  });

  console.log('X-PageTable-Original-Tokens:', res.headers.get('x-pagetable-original-tokens'));
  console.log('X-PageTable-Sent-Tokens:    ', res.headers.get('x-pagetable-sent-tokens'));
  console.log('X-PageTable-Saved-Tokens:   ', res.headers.get('x-pagetable-saved-tokens'));
  console.log('X-PageTable-Fault-Hops:     ', res.headers.get('x-pagetable-fault-hops'));
  console.log('\n--- Streamed Response ---');

  const bodyText = await res.text();
  for (const line of bodyText.split('\n')) {
    if (!line.startsWith('data: ') || line === 'data: [DONE]') continue;
    try {
      const chunk = JSON.parse(line.slice(6)) as {
        choices?: Array<{ delta?: { content?: string } }>;
      };
      const delta = chunk.choices?.[0]?.delta?.content;
      if (delta) process.stdout.write(delta);
    } catch {
      // Ignore keepalive chunks
    }
  }
  console.log('\n');
} finally {
  await proxy.stop();
  mmu.close();
}
