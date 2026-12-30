import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { buildInitConfig, runCli } from '../src/cli/index.js';

describe('CLI `pagetable init` configuration generator', () => {
  it('generates Claude Code, Cursor, and Proxy configs with resolved binary path', () => {
    const claude = buildInitConfig('claude', { db: './custom.sqlite' });
    assert.equal(claude.target, 'claude');
    assert.ok(claude.command?.includes('claude mcp add pagetable'));
    const servers = claude.config?.mcpServers as Record<string, { command: string; args: string[] }>;
    assert.equal(servers.pagetable?.command, 'node');
    assert.ok(servers.pagetable?.args.some((a) => a.endsWith('bin/pagetable.mjs')));
    assert.ok(servers.pagetable?.args.includes('./custom.sqlite'));

    const proxy = buildInitConfig('proxy', { port: '7444', host: '127.0.0.1' });
    assert.equal(proxy.target, 'proxy');
    assert.equal(proxy.env?.OPENAI_BASE_URL, 'http://127.0.0.1:7444/v1');
    assert.equal(proxy.env?.ANTHROPIC_BASE_URL, 'http://127.0.0.1:7444');
    assert.equal(proxy.env?.GEMINI_API_BASE, 'http://127.0.0.1:7444/gemini');
    assert.equal(proxy.env?.OLLAMA_HOST, 'http://127.0.0.1:7444');
  });

  it('safely merges into an existing MCP JSON config when --write is passed without clobbering other servers', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pagetable-init-'));
    try {
      const targetFile = join(dir, '.mcp.json');
      writeFileSync(
        targetFile,
        JSON.stringify(
          {
            theme: 'dark',
            mcpServers: {
              filesystem: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem'] },
            },
          },
          null,
          2,
        ),
        'utf8',
      );

      const res = buildInitConfig('claude', { write: true, out: targetFile });
      assert.equal(res.wrote, true);
      assert.equal(res.configPath, targetFile);

      const saved = JSON.parse(readFileSync(targetFile, 'utf8')) as {
        theme: string;
        mcpServers: Record<string, unknown>;
      };
      assert.equal(saved.theme, 'dark');
      assert.ok(saved.mcpServers.filesystem, 'Existing MCP server entry must be preserved');
      assert.ok(saved.mcpServers.pagetable, 'PageTable MCP server entry must be added');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('returns exit code 1 on unknown init target', async () => {
    const code = await runCli(['init', 'nonexistent-client']);
    assert.equal(code, 1);
  });
});
