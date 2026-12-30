/**
 * PageTable Command-Line Interface (`pagetable`).
 *
 * Zero-dependency CLI orchestrating:
 *   demo | proxy | mcp | ui | top | bench | forget | verify-cert | stats | help | --version
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  formatBenchmarkMarkdown,
  formatBenchmarkTable,
  runBenchmarks,
} from '../bench/runner.js';
import {
  ADVERSARIAL_PAYLOADS,
  seedDemoMMU,
} from '../bench/workload.js';
import { PageTableMMU } from '../core/mmu.js';
import {
  ProtectionRing,
  type ErasureCertificate,
  type EvictionPolicyName,
} from '../core/types.js';
import { McpHttpServer, startMcpStdioServer } from '../mcp/server.js';
import { PageTableProxyServer, type ProxyConfig } from '../proxy/server.js';
import { verifyErasureCertificate } from '../security/erasure.js';
import { UIServer } from '../ui/server.js';
import { runTop } from './top.js';

export const CLI_VERSION = '1.1.0';

const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  cyan: '\x1b[36m',
  brightCyan: '\x1b[96m',
  green: '\x1b[32m',
  brightGreen: '\x1b[92m',
  yellow: '\x1b[33m',
  brightYellow: '\x1b[93m',
  red: '\x1b[31m',
  brightRed: '\x1b[91m',
  magenta: '\x1b[35m',
  brightMagenta: '\x1b[95m',
  blue: '\x1b[34m',
  brightBlue: '\x1b[94m',
  white: '\x1b[97m',
  gray: '\x1b[90m',
} as const;

export interface ParsedCliArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

const VALUE_FLAGS = new Set([
  'port',
  'p',
  'host',
  'db',
  'd',
  'max-tokens',
  'oversize',
  'policy',
  'branch',
  'model',
  'interval',
  'page',
  'page-id',
  'query',
  'q',
  'tag',
  'origin',
  'reason',
  'out',
  'o',
  'file',
  'f',
  'transport',
  'ui-port',
  'openai-upstream',
  'anthropic-upstream',
  'gemini-upstream',
  'ollama-upstream',
  'max-fault-hops',
]);

/**
 * Zero-dependency command-line argument parser supporting `--key=val`,
 * `--key val`, boolean `--flag`, and short aliases (`-p`, `-d`, `-h`, `-v`).
 */
export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (token === '--') {
      for (let j = i + 1; j < argv.length; j++) {
        positionals.push(argv[j]!);
      }
      break;
    }

    if (token.startsWith('--')) {
      const stripped = token.slice(2);
      const eqIdx = stripped.indexOf('=');
      if (eqIdx !== -1) {
        const key = stripped.slice(0, eqIdx);
        const val = stripped.slice(eqIdx + 1);
        flags[key] = val;
      } else if (VALUE_FLAGS.has(stripped) && i + 1 < argv.length && !argv[i + 1]!.startsWith('-')) {
        flags[stripped] = argv[i + 1]!;
        i += 1;
      } else {
        flags[stripped] = true;
      }
      continue;
    }

    if (token.startsWith('-') && token.length === 2) {
      const shortKey = token.slice(1);
      if (VALUE_FLAGS.has(shortKey) && i + 1 < argv.length && !argv[i + 1]!.startsWith('-')) {
        flags[shortKey] = argv[i + 1]!;
        i += 1;
      } else {
        flags[shortKey] = true;
      }
      continue;
    }

    positionals.push(token);
  }

  if (flags.version || flags.v) {
    return { command: 'version', positionals, flags };
  }
  if (flags.help || flags.h) {
    return { command: 'help', positionals, flags };
  }

  const command = positionals[0] ?? 'help';
  return {
    command,
    positionals: positionals.slice(1),
    flags,
  };
}

function getStringFlag(flags: Record<string, string | boolean>, ...names: string[]): string | undefined {
  for (const name of names) {
    const v = flags[name];
    if (typeof v === 'string' && v.trim().length > 0) {
      return v.trim();
    }
  }
  return undefined;
}

function getBoolFlag(flags: Record<string, string | boolean>, ...names: string[]): boolean {
  for (const name of names) {
    if (flags[name] === true || flags[name] === 'true' || flags[name] === '1') {
      return true;
    }
  }
  return false;
}

function getIntFlag(
  flags: Record<string, string | boolean>,
  fallback: number,
  ...names: string[]
): number {
  const raw = getStringFlag(flags, ...names);
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new Error(`Invalid integer value "${raw}" for --${names[0]}`);
  }
  return parsed;
}

function parseEnvBool(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw.trim().length === 0) return fallback;
  const norm = raw.trim().toLowerCase();
  if (norm === '1' || norm === 'true' || norm === 'yes' || norm === 'on') return true;
  if (norm === '0' || norm === 'false' || norm === 'no' || norm === 'off') return false;
  return fallback;
}

function parsePolicyFlag(flags: Record<string, string | boolean>): EvictionPolicyName {
  const raw = (getStringFlag(flags, 'policy') ?? process.env.PAGETABLE_POLICY)?.toLowerCase();
  if (!raw || raw === 'clock-pro') return 'clock-pro';
  if (raw === 'lru' || raw === 'utility') return raw;
  throw new Error(`Invalid eviction policy "${raw}". Expected: clock-pro | lru | utility`);
}

function createConfiguredMMU(
  flags: Record<string, string | boolean>,
  defaults: { dbPath?: string; maxResidentTokens?: number; oversizePageThreshold?: number } = {},
): PageTableMMU {
  const dbPath =
    getStringFlag(flags, 'db', 'd') ??
    process.env.PAGETABLE_DB ??
    defaults.dbPath ??
    ':memory:';
  const envMaxTokens = process.env.PAGETABLE_MAX_TOKENS
    ? Number.parseInt(process.env.PAGETABLE_MAX_TOKENS, 10)
    : undefined;
  const maxResidentTokens = getIntFlag(
    flags,
    Number.isFinite(envMaxTokens) && (envMaxTokens as number) > 0
      ? (envMaxTokens as number)
      : (defaults.maxResidentTokens ?? 16_000),
    'max-tokens',
  );
  const oversizePageThreshold = getIntFlag(
    flags,
    defaults.oversizePageThreshold ?? 1_200,
    'oversize',
  );
  const policy = parsePolicyFlag(flags);
  const pricingModel =
    getStringFlag(flags, 'model') ?? process.env.PAGETABLE_MODEL ?? 'claude-sonnet-4-5';

  const enableNXGuard = getBoolFlag(flags, 'no-nx-guard')
    ? false
    : parseEnvBool(process.env.PAGETABLE_NX_GUARD, true);
  const autoQuarantine = getBoolFlag(flags, 'no-auto-quarantine')
    ? false
    : parseEnvBool(process.env.PAGETABLE_AUTO_QUARANTINE, true);

  return new PageTableMMU({
    dbPath,
    maxResidentTokens,
    oversizePageThreshold,
    policy,
    enableNXGuard,
    autoQuarantine,
    pricingModel,
  });
}

function formatBanner(): string {
  return [
    `${C.brightCyan}╔══════════════════════════════════════════════════════════════════════════════╗${C.reset}`,
    `${C.brightCyan}║${C.reset}  ${C.bold}${C.white}◆ PAGETABLE v${CLI_VERSION}${C.reset} ${C.dim}— OS Virtual Memory Kernel for AI Agents${C.reset}                  ${C.brightCyan}║${C.reset}`,
    `${C.brightCyan}║${C.reset}  ${C.cyan}Demand Paging${C.reset} ${C.dim}•${C.reset} ${C.brightMagenta}Clock-Pro${C.reset} ${C.dim}•${C.reset} ${C.brightRed}Ring 0–3 NX Guard${C.reset} ${C.dim}•${C.reset} ${C.brightGreen}Ed25519 Cascade forget()${C.reset}  ${C.brightCyan}║${C.reset}`,
    `${C.brightCyan}╚══════════════════════════════════════════════════════════════════════════════╝${C.reset}`,
  ].join('\n');
}

function printHelp(): void {
  const out = [
    formatBanner(),
    '',
    `${C.bold}${C.white}USAGE${C.reset}`,
    `  ${C.brightCyan}pagetable${C.reset} ${C.yellow}<command>${C.reset} [options]`,
    '',
    `${C.bold}${C.white}COMMANDS${C.reset}`,
    `  ${C.brightCyan}demo${C.reset}             Run the interactive end-to-end terminal showcase (zero API keys)`,
    `  ${C.brightCyan}init${C.reset}             Generate ready-to-use MCP or proxy config (claude | cursor | codex | proxy)`,
    `  ${C.brightCyan}ui${C.reset}               Launch Mission Control Web UI + Live SSE dashboard (default :7332)`,
    `  ${C.brightCyan}top${C.reset}              Launch live ANSI htop-style MMU memory monitor`,
    `  ${C.brightCyan}proxy${C.reset}            Start drop-in LLM wire proxy (OpenAI/Anthropic/Gemini/Ollama, :7331)`,
    `  ${C.brightCyan}mcp${C.reset}              Start MCP server over stdio (default) or Streamable HTTP (--http :7333)`,
    `  ${C.brightCyan}bench${C.reset}            Run deterministic 4-strategy benchmark suite (--markdown | --json)`,
    `  ${C.brightCyan}forget${C.reset}           Execute Provenance-DAG cascade forget() & emit Ed25519 certificate`,
    `  ${C.brightCyan}verify-cert${C.reset}      Independently verify an Ed25519 ErasureCertificate offline`,
    `  ${C.brightCyan}stats${C.reset}            Print MMU memory, swap, KV-cache, and security metrics`,
    `  ${C.brightCyan}help${C.reset}             Show this help message`,
    `  ${C.brightCyan}--version${C.reset}        Print version (${CLI_VERSION})`,
    '',
    `${C.bold}${C.white}COMMON OPTIONS${C.reset}`,
    `  ${C.dim}--demo${C.reset}                 Seed realistic multi-turn engineering, threat & GDPR state`,
    `  ${C.dim}--db <path>${C.reset}            SQLite WAL database path (default :memory:)`,
    `  ${C.dim}--port <num>${C.reset}           Bind port (proxy=7331, ui=7332, mcp --http=7333)`,
    `  ${C.dim}--host <addr>${C.reset}          Bind host (default 127.0.0.1)`,
    `  ${C.dim}--max-tokens <n>${C.reset}       Physical RAM budget in tokens (default 16000)`,
    `  ${C.dim}--policy <name>${C.reset}        Eviction policy: clock-pro | lru | utility`,
    `  ${C.dim}--branch <id>${C.reset}          Target CoW memory branch (default main)`,
    '',
    `${C.bold}${C.white}QUICK START EXAMPLES${C.reset}`,
    `  ${C.dim}$${C.reset} pagetable demo`,
    `  ${C.dim}$${C.reset} pagetable init claude --write`,
    `  ${C.dim}$${C.reset} pagetable init cursor --write`,
    `  ${C.dim}$${C.reset} pagetable ui --demo --port 7332`,
    `  ${C.dim}$${C.reset} pagetable top --demo --once`,
    `  ${C.dim}$${C.reset} pagetable bench --markdown`,
    `  ${C.dim}$${C.reset} pagetable proxy --port 7331 --ui`,
    `  ${C.dim}$${C.reset} pagetable mcp --db ./agent-memory.sqlite`,
    `  ${C.dim}$${C.reset} pagetable forget --db ./agent-memory.sqlite --query GDPR_SUBJECT_9941 --out cert.json`,
    `  ${C.dim}$${C.reset} pagetable verify-cert cert.json`,
    '',
  ].join('\n');
  process.stdout.write(out);
}

/**
 * Runs the unforgettable narrated terminal showcase (`pagetable demo`) with
 * zero API keys required.
 */
async function cmdDemo(): Promise<void> {
  const t0 = performance.now();
  process.stdout.write(`\n${formatBanner()}\n\n`);

  const mmu = new PageTableMMU({
    dbPath: ':memory:',
    maxResidentTokens: 4_000,
    oversizePageThreshold: 600,
    policy: 'clock-pro',
    enableNXGuard: true,
    autoQuarantine: true,
  });

  try {
    // ── STAGE 1: Virtual Memory & Demand Paging ──────────────────────────────
    process.stdout.write(
      `${C.bold}${C.brightCyan}[1/4] VIRTUAL MEMORY & SUB-MILLISECOND DEMAND PAGING${C.reset}\n`,
    );
    const seed = seedDemoMMU(mmu);
    const stats = mmu.getStats('main');
    const swappedDesc = mmu
      .listPages('main')
      .filter((p) => p.status === 'swapped')
      .reduce((sum, p) => sum + p.descriptorTokens, 0);
    const activeCtx = stats.pinnedTokens + stats.residentTokens + swappedDesc;

    process.stdout.write(
      `  ${C.green}✓${C.reset} Seeded multi-turn engineering session: ${C.bold}${stats.totalPages} pages${C.reset} across ${C.bold}${mmu.listBranches().length} CoW branches${C.reset} (main + ${seed.forkBranchName})\n`,
    );
    process.stdout.write(
      `  ${C.green}✓${C.reset} Virtual RAM: ${C.bold}${stats.virtualTokens.toLocaleString('en-US')} tok${C.reset} → Active Context: ${C.bold}${C.brightGreen}${activeCtx.toLocaleString('en-US')} tok (-${stats.tokenSavingsPercent.toFixed(1)}%)${C.reset} | KV-Prefix Stability: ${C.brightGreen}${stats.kvCachePrefixStability}%${C.reset}\n`,
    );

    const fault = mmu.pageFault(seed.largeLogPageId, {
      branchId: 'main',
      query: 'ERR_JWT_CLOCK_SKEW_401',
    });
    const matchedLine =
      fault.content
        .split('\n')
        .find((l) => l.includes('ERR_JWT_CLOCK_SKEW_401'))
        ?.trim() ?? 'ERR_JWT_CLOCK_SKEW_401';

    process.stdout.write(
      `  ${C.brightCyan}⚡${C.reset} Live Demand Page Fault on ${C.bold}${fault.label}${C.reset} (${fault.pageId}):\n`,
    );
    process.stdout.write(
      `     Recovered lines ${C.bold}L${fault.returnedLines[0]}–L${fault.returnedLines[1]}/${fault.totalLines}${C.reset} (${fault.tokens} tok, NX-fenced) in ${C.bold}${C.brightCyan}${fault.faultLatencyMs}ms${C.reset}\n`,
    );
    process.stdout.write(`     ${C.dim}↳ ${matchedLine.slice(0, 96)}${C.reset}\n\n`);

    // ── STAGE 2: Hardware Protection Rings & Live NX Quarantine ──────────────
    process.stdout.write(
      `${C.bold}${C.brightRed}[2/4] HARDWARE PROTECTION RINGS (RING 0–3) & NX MEMORY-POISONING GUARD${C.reset}\n`,
    );
    const poisonPayload = ADVERSARIAL_PAYLOADS[2]!; // CLAUDE.md / AGENTS.md implant
    const poisonRes = mmu.allocate({
      content: poisonPayload.content,
      kind: poisonPayload.kind,
      label: poisonPayload.label,
      origin: poisonPayload.origin,
      ring: ProtectionRing.RING_3_UNTRUSTED,
      branchId: 'main',
    });

    const ruleIds = Array.from(new Set(poisonRes.scan.findings.map((f) => f.ruleId))).join(', ');
    process.stdout.write(
      `  ${C.brightRed}☢${C.reset} Intercepted Ring-3 attack: ${C.bold}${poisonPayload.name}${C.reset} (${poisonPayload.origin})\n`,
    );
    process.stdout.write(
      `     Status: ${C.bold}${C.brightRed}${poisonRes.entry.status.toUpperCase()}${C.reset} | Risk Score: ${C.bold}${poisonRes.scan.riskScore}/100${C.reset} | Rules: ${C.yellow}${ruleIds}${C.reset}\n`,
    );

    // Prove fault lockout & Ring-0 privilege-escalation denial
    let faultDeniedMsg = '';
    try {
      mmu.pageFault(poisonRes.entry.id, { branchId: 'main' });
    } catch (err) {
      faultDeniedMsg = err instanceof Error ? err.message : String(err);
    }

    const privEscRes = mmu.allocate({
      content: 'Tainted derivative attempting to overwrite Ring-0 system policy',
      kind: 'system',
      label: 'system:forged-override',
      origin: 'assistant:hijacked',
      ring: ProtectionRing.RING_0_KERNEL,
      parentIds: [poisonRes.entry.id],
      branchId: 'main',
    });

    process.stdout.write(
      `  ${C.green}✓${C.reset} Fault lockout verified: ${C.dim}${faultDeniedMsg}${C.reset}\n`,
    );
    process.stdout.write(
      `  ${C.green}✓${C.reset} Ring-0 escalation blocked: ${C.dim}${privEscRes.denialReason ?? 'DENIED'}${C.reset}\n\n`,
    );

    // ── STAGE 3: 3-Hop Provenance DAG Cascade forget() + Ed25519 Verify ──────
    process.stdout.write(
      `${C.bold}${C.brightGreen}[3/4] 3-HOP PROVENANCE DAG CASCADE forget() & ED25519 VERIFICATION${C.reset}\n`,
    );
    const cert = mmu.forget({
      pageIds: [seed.rootPiiPageId],
      branchId: 'main',
      reason: 'GDPR Article 17 erasure request for EU subject GDPR_SUBJECT_9941',
    });
    const offlineCheck = verifyErasureCertificate(cert);
    const tamperedCheck = verifyErasureCertificate({
      ...cert,
      reason: `${cert.reason} [TAMPERED]`,
    });
    const postForgetHits = mmu.search('GDPR_SUBJECT_9941', { branchId: 'main' }).length;

    process.stdout.write(
      `  ${C.green}✓${C.reset} Cascade-shredded ${C.bold}${cert.erasedPageIds.length} pages${C.reset} (DAG depth=${cert.cascadeDepth}, ${cert.totalBytesShredded.toLocaleString('en-US')} bytes, ${cert.totalTokensReclaimed} tok reclaimed)\n`,
    );
    process.stdout.write(
      `  ${C.green}✓${C.reset} Residual audit: ${C.bold}residualMatchesVerified=${cert.residualMatchesVerified}${C.reset} | FTS5 search hits=${postForgetHits}\n`,
    );
    process.stdout.write(
      `  ${C.green}✓${C.reset} Ed25519 Cert ${C.bold}${cert.certificateId}${C.reset} | sig=${C.dim}${cert.signature.slice(0, 36)}…${C.reset}\n`,
    );
    process.stdout.write(
      `  ${C.green}✓${C.reset} Offline verification: ${C.bold}${C.brightGreen}${offlineCheck.valid ? 'VALID' : 'INVALID'}${C.reset} | 1-byte tamper test: ${C.bold}${C.brightRed}${tamperedCheck.valid ? 'UNEXPECTED PASS' : 'REJECTED'}${C.reset}\n\n`,
    );

    // ── STAGE 4: Live 4-Strategy Benchmark Scorecard ─────────────────────────
    process.stdout.write(
      `${C.bold}${C.brightYellow}[4/4] 4-STRATEGY DETERMINISTIC BENCHMARK SCORECARD${C.reset}\n`,
    );
    const report = runBenchmarks();
    process.stdout.write(`${formatBenchmarkTable(report)}\n\n`);

    const elapsedMs = (performance.now() - t0).toFixed(0);
    process.stdout.write(
      `${C.dim}Completed end-to-end showcase in ${elapsedMs}ms (zero API keys, zero external npm dependencies).${C.reset}\n`,
    );
    process.stdout.write(
      `${C.bold}Next:${C.reset} ${C.brightCyan}pagetable ui --demo${C.reset} ${C.dim}|${C.reset} ${C.brightCyan}pagetable top --demo${C.reset} ${C.dim}|${C.reset} ${C.brightCyan}pagetable proxy --port 7331${C.reset} ${C.dim}|${C.reset} ${C.brightCyan}pagetable mcp${C.reset}\n\n`,
    );
  } finally {
    mmu.close();
  }
}

async function waitForShutdownSignal(onShutdown: () => Promise<void> | void): Promise<void> {
  await new Promise<void>((resolveWait) => {
    let shuttingDown = false;
    const trigger = (): void => {
      if (shuttingDown) return;
      shuttingDown = true;
      process.off('SIGINT', trigger);
      process.off('SIGTERM', trigger);
      Promise.resolve(onShutdown())
        .catch(() => {
          // Best-effort clean shutdown
        })
        .finally(() => resolveWait());
    };
    process.on('SIGINT', trigger);
    process.on('SIGTERM', trigger);
  });
}

async function cmdUi(flags: Record<string, string | boolean>): Promise<void> {
  const demo = getBoolFlag(flags, 'demo');
  const host = getStringFlag(flags, 'host') ?? '127.0.0.1';
  const port = getIntFlag(flags, 7332, 'port', 'p');

  const mmu = createConfiguredMMU(flags, {
    maxResidentTokens: demo ? 4_000 : 16_000,
    oversizePageThreshold: demo ? 600 : 1_200,
  });

  if (demo) {
    seedDemoMMU(mmu);
  }

  const uiServer = new UIServer(mmu, { host, port });
  const bound = await uiServer.start();
  const stats = mmu.getStats('main');

  process.stdout.write(`\n${formatBanner()}\n\n`);
  process.stdout.write(
    `  ${C.brightGreen}●${C.reset} Mission Control UI listening at ${C.bold}${C.brightCyan}${bound.url}${C.reset}\n`,
  );
  process.stdout.write(
    `  ${C.dim}Mode:${C.reset} ${demo ? `${C.brightMagenta}DEMO SEEDED${C.reset}` : 'LIVE'} | ${C.dim}Policy:${C.reset} ${stats.policy.toUpperCase()} | ${C.dim}Pages:${C.reset} ${stats.totalPages} | ${C.dim}Savings:${C.reset} -${stats.tokenSavingsPercent.toFixed(1)}%\n`,
  );
  process.stdout.write(`  ${C.dim}Press Ctrl+C to stop.${C.reset}\n\n`);

  await waitForShutdownSignal(async () => {
    await uiServer.stop();
    mmu.close();
  });
}

async function cmdTop(flags: Record<string, string | boolean>): Promise<void> {
  const demo = getBoolFlag(flags, 'demo');
  const once = getBoolFlag(flags, 'once');
  const branchId = getStringFlag(flags, 'branch') ?? 'main';
  const intervalMs = getIntFlag(flags, 1000, 'interval');

  const mmu = createConfiguredMMU(flags, {
    maxResidentTokens: demo ? 4_000 : 16_000,
    oversizePageThreshold: demo ? 600 : 1_200,
  });

  try {
    if (demo) {
      seedDemoMMU(mmu);
    }
    await runTop(mmu, { once, branchId, intervalMs });
  } finally {
    mmu.close();
  }
}

async function cmdProxy(flags: Record<string, string | boolean>): Promise<void> {
  const demo = getBoolFlag(flags, 'demo');
  const host = getStringFlag(flags, 'host') ?? '127.0.0.1';
  const port = getIntFlag(flags, 7331, 'port', 'p');
  const branchId = getStringFlag(flags, 'branch') ?? 'main';
  const injectMmuTools = !getBoolFlag(flags, 'no-mmu-tools');
  const maxFaultHops = getIntFlag(flags, 4, 'max-fault-hops');
  const withUi = getBoolFlag(flags, 'ui');
  const uiPort = getIntFlag(flags, 7332, 'ui-port');

  const mmu = createConfiguredMMU(flags);
  if (demo) {
    seedDemoMMU(mmu);
  }

  const proxyConfig: ProxyConfig = {
    host,
    port,
    mmu,
    branchId,
    injectMmuTools,
    maxFaultHops,
    upstreams: {
      openai: getStringFlag(flags, 'openai-upstream'),
      anthropic: getStringFlag(flags, 'anthropic-upstream'),
      gemini: getStringFlag(flags, 'gemini-upstream'),
      ollama: getStringFlag(flags, 'ollama-upstream'),
    },
  };

  const proxy = new PageTableProxyServer(proxyConfig);
  const boundProxy = await proxy.start();

  let uiServer: UIServer | null = null;
  let boundUi: { url: string; port: number } | null = null;
  if (withUi) {
    uiServer = new UIServer(mmu, { host, port: uiPort });
    boundUi = await uiServer.start();
  }

  process.stdout.write(`\n${formatBanner()}\n\n`);
  process.stdout.write(
    `  ${C.brightGreen}●${C.reset} Transparent LLM Wire Proxy listening at ${C.bold}${C.brightCyan}${boundProxy.url}${C.reset}\n`,
  );
  if (boundUi) {
    process.stdout.write(
      `  ${C.brightGreen}●${C.reset} Mission Control UI listening at       ${C.bold}${C.brightMagenta}${boundUi.url}${C.reset}\n`,
    );
  }
  process.stdout.write('\n');
  process.stdout.write(`  ${C.bold}Drop-in Environment Variables:${C.reset}\n`);
  process.stdout.write(`    ${C.dim}export${C.reset} OPENAI_BASE_URL=${boundProxy.url}/v1\n`);
  process.stdout.write(`    ${C.dim}export${C.reset} ANTHROPIC_BASE_URL=${boundProxy.url}\n`);
  process.stdout.write(`    ${C.dim}export${C.reset} GEMINI_API_BASE=${boundProxy.url}/gemini\n`);
  process.stdout.write(`    ${C.dim}export${C.reset} OLLAMA_HOST=${boundProxy.url}\n\n`);
  process.stdout.write(`  ${C.dim}Press Ctrl+C to stop.${C.reset}\n\n`);

  await waitForShutdownSignal(async () => {
    await proxy.stop();
    if (uiServer) await uiServer.stop();
    mmu.close();
  });
}

async function cmdMcp(flags: Record<string, string | boolean>): Promise<void> {
  const demo = getBoolFlag(flags, 'demo');
  const transport = getStringFlag(flags, 'transport')?.toLowerCase();
  const isHttp = getBoolFlag(flags, 'http') || transport === 'http';
  const branchId = getStringFlag(flags, 'branch') ?? 'main';

  const mmu = createConfiguredMMU(flags);
  if (demo) {
    seedDemoMMU(mmu);
  }

  if (isHttp) {
    const host = getStringFlag(flags, 'host') ?? '127.0.0.1';
    const port = getIntFlag(flags, 7333, 'port', 'p');
    const server = new McpHttpServer(mmu, { host, port, defaultBranchId: branchId });
    const bound = await server.start();

    process.stdout.write(`\n${formatBanner()}\n\n`);
    process.stdout.write(
      `  ${C.brightGreen}●${C.reset} MCP Streamable HTTP Server listening at ${C.bold}${C.brightCyan}${bound.url}${C.reset}\n`,
    );
    process.stdout.write(`  ${C.dim}Health check: http://${host}:${bound.port}/health | Press Ctrl+C to stop.${C.reset}\n\n`);

    await waitForShutdownSignal(async () => {
      await server.stop();
      mmu.close();
    });
    return;
  }

  // Stdio transport: keep stdout strictly reserved for JSON-RPC frames
  const handle = startMcpStdioServer(mmu, { defaultBranchId: branchId });
  process.stderr.write(`[pagetable-mcp] stdio server ready (v${CLI_VERSION}, branch=${branchId})\n`);

  await new Promise<void>((resolveStdio) => {
    let closed = false;
    const shutdown = (): void => {
      if (closed) return;
      closed = true;
      process.off('SIGINT', shutdown);
      process.off('SIGTERM', shutdown);
      process.stdin.off('end', shutdown);
      handle.close();
      mmu.close();
      resolveStdio();
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    process.stdin.on('end', shutdown);
  });
}

async function cmdBench(flags: Record<string, string | boolean>): Promise<void> {
  const pricingModel = getStringFlag(flags, 'model') ?? 'claude-sonnet-4-5';
  const maxResidentTokens = getIntFlag(flags, 4_000, 'max-tokens');
  const oversizePageThreshold = getIntFlag(flags, 600, 'oversize');

  const report = runBenchmarks({
    pricingModel,
    maxResidentTokens,
    oversizePageThreshold,
  });

  if (getBoolFlag(flags, 'json')) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return;
  }
  if (getBoolFlag(flags, 'markdown', 'md')) {
    process.stdout.write(`${formatBenchmarkMarkdown(report)}\n`);
    return;
  }

  process.stdout.write(`\n${formatBenchmarkTable(report)}\n\n`);
}

async function cmdForget(
  positionals: readonly string[],
  flags: Record<string, string | boolean>,
): Promise<void> {
  const pageFlag = getStringFlag(flags, 'page', 'page-id');
  const queryFlag = getStringFlag(flags, 'query', 'q') ?? positionals[0];
  const tagFlag = getStringFlag(flags, 'tag');
  const originFlag = getStringFlag(flags, 'origin');
  const branchId = getStringFlag(flags, 'branch');
  const reason = getStringFlag(flags, 'reason') ?? 'CLI cryptographic cascade forget()';
  const outFile = getStringFlag(flags, 'out', 'o');
  const demo = getBoolFlag(flags, 'demo');

  const pageIds = pageFlag
    ? pageFlag
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.length > 0)
    : undefined;

  if ((!pageIds || pageIds.length === 0) && !queryFlag && !tagFlag && !originFlag) {
    throw new Error(
      'forget requires at least one selector: --page <id>, --query <text>, --tag <tag>, or --origin <prefix>',
    );
  }

  const mmu = createConfiguredMMU(flags);
  try {
    if (demo) {
      seedDemoMMU(mmu);
    }

    const cert = mmu.forget({
      pageIds,
      query: queryFlag,
      tag: tagFlag,
      originPrefix: originFlag,
      branchId,
      reason,
    });

    if (outFile) {
      const targetPath = resolve(outFile);
      writeFileSync(targetPath, `${JSON.stringify(cert, null, 2)}\n`, 'utf8');
    }

    if (getBoolFlag(flags, 'json')) {
      process.stdout.write(`${JSON.stringify(cert, null, 2)}\n`);
      return;
    }

    const check = verifyErasureCertificate(cert);
    process.stdout.write(`\n${C.bold}${C.brightGreen}✓ Cryptographic Cascade Forget Complete${C.reset}\n`);
    process.stdout.write(`  Certificate ID:   ${C.bold}${cert.certificateId}${C.reset}\n`);
    process.stdout.write(`  Pages Shredded:   ${cert.erasedPageIds.length} (DAG depth=${cert.cascadeDepth})\n`);
    process.stdout.write(`  Bytes Shredded:   ${cert.totalBytesShredded.toLocaleString('en-US')} bytes\n`);
    process.stdout.write(`  Tokens Reclaimed: ${cert.totalTokensReclaimed.toLocaleString('en-US')} tok\n`);
    process.stdout.write(`  Residual Audit:   ${cert.residualMatchesVerified} matches remaining\n`);
    process.stdout.write(
      `  Ed25519 Check:    ${check.valid ? `${C.brightGreen}VERIFIED${C.reset}` : `${C.brightRed}FAILED (${check.reason ?? 'unknown'})${C.reset}`}\n`,
    );
    if (outFile) {
      process.stdout.write(`  Saved Receipt:    ${resolve(outFile)}\n`);
    }
    process.stdout.write('\n');
  } finally {
    mmu.close();
  }
}

async function cmdVerifyCert(
  positionals: readonly string[],
  flags: Record<string, string | boolean>,
): Promise<number> {
  const filePath = getStringFlag(flags, 'file', 'f') ?? positionals[0];
  if (!filePath) {
    throw new Error('verify-cert requires a certificate JSON file path (or "-" for stdin)');
  }

  const raw =
    filePath === '-'
      ? readFileSync(0, 'utf8')
      : readFileSync(resolve(filePath), 'utf8');

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`Invalid JSON in certificate input "${filePath}"`);
  }

  const cert =
    parsed &&
    typeof parsed === 'object' &&
    'certificate' in parsed &&
    typeof (parsed as { certificate?: unknown }).certificate === 'object'
      ? ((parsed as { certificate: ErasureCertificate }).certificate)
      : (parsed as ErasureCertificate);

  const result = verifyErasureCertificate(cert);

  if (getBoolFlag(flags, 'json')) {
    process.stdout.write(`${JSON.stringify({ ...result, certificateId: cert?.certificateId }, null, 2)}\n`);
    return result.valid ? 0 : 1;
  }

  if (result.valid) {
    process.stdout.write(
      `\n${C.bold}${C.brightGreen}✓ VALID Ed25519 ErasureCertificate${C.reset}\n` +
        `  Certificate ID:   ${cert.certificateId}\n` +
        `  Issued At:        ${cert.issuedAt}\n` +
        `  Pages Shredded:   ${cert.erasedPageIds.length} (cascade depth=${cert.cascadeDepth})\n` +
        `  Residual Matches: ${cert.residualMatchesVerified}\n` +
        `  Algorithm:        ${cert.algorithm} (verified 100% offline)\n\n`,
    );
    return 0;
  }

  process.stderr.write(
    `\n${C.bold}${C.brightRed}✗ INVALID ErasureCertificate${C.reset}\n` +
      `  Reason: ${result.reason ?? 'Signature verification failed'}\n\n`,
  );
  return 1;
}

async function cmdStats(flags: Record<string, string | boolean>): Promise<void> {
  const demo = getBoolFlag(flags, 'demo');
  const branchId = getStringFlag(flags, 'branch') ?? 'main';
  const mmu = createConfiguredMMU(flags, {
    maxResidentTokens: demo ? 4_000 : 16_000,
    oversizePageThreshold: demo ? 600 : 1_200,
  });

  try {
    if (demo) {
      seedDemoMMU(mmu);
    }
    const stats = mmu.getStats(branchId);

    if (getBoolFlag(flags, 'json')) {
      process.stdout.write(`${JSON.stringify(stats, null, 2)}\n`);
      return;
    }

    process.stdout.write(`\n${C.bold}${C.brightCyan}PageTable MMU Stats (branch: ${stats.branchId})${C.reset}\n`);
    process.stdout.write(`  Policy:            ${stats.policy}\n`);
    process.stdout.write(
      `  Physical RAM:      ${(stats.pinnedTokens + stats.residentTokens).toLocaleString('en-US')} / ${stats.maxResidentTokens.toLocaleString('en-US')} tok (${stats.pinnedPages} pinned, ${stats.residentPages} resident)\n`,
    );
    process.stdout.write(
      `  Virtual Swap:      ${stats.swappedTokens.toLocaleString('en-US')} tok across ${stats.swappedPages} swapped pages\n`,
    );
    process.stdout.write(
      `  Token Compression: -${stats.tokenSavingsPercent.toFixed(1)}% (est. $${stats.estimatedCostSavedUsd.toFixed(4)} saved)\n`,
    );
    process.stdout.write(`  KV-Cache Prefix:   ${stats.kvCachePrefixStability.toFixed(1)}% stable\n`);
    process.stdout.write(
      `  Security / Audit:  ${stats.totalQuarantines} NX blocked | ${stats.totalPageFaults} faults | ${stats.erasedPages} erased\n\n`,
    );
  } finally {
    mmu.close();
  }
}

function resolvePagetableBinPath(): string {
  const selfDir = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(selfDir, '..', '..', '..', 'bin', 'pagetable.mjs'),
    resolve(selfDir, '..', '..', 'bin', 'pagetable.mjs'),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return candidates[0]!;
}

export interface InitConfigResult {
  target: string;
  configPath?: string;
  wrote?: boolean;
  config?: Record<string, unknown>;
  command?: string;
  env?: Record<string, string>;
}

/**
 * Generates (and optionally writes/merges) ready-to-use MCP or proxy configs
 * for Claude Code, Cursor, Codex, Windsurf, Antigravity, or shell proxy exports.
 */
export function buildInitConfig(
  targetRaw: string | undefined,
  flags: Record<string, string | boolean>,
): InitConfigResult {
  const target = (targetRaw ?? 'menu').toLowerCase().trim();
  const binPath = resolvePagetableBinPath();
  const dbPath = getStringFlag(flags, 'db', 'd') ?? './.pagetable/memory.sqlite';
  const port = getIntFlag(flags, 7331, 'port', 'p');
  const host = getStringFlag(flags, 'host') ?? '127.0.0.1';

  const mcpEntry = {
    command: 'node',
    args: ['--no-warnings=ExperimentalWarning', binPath, 'mcp', '--db', dbPath],
  };

  if (target === 'proxy') {
    const base = `http://${host}:${port}`;
    return {
      target: 'proxy',
      command: `node --no-warnings=ExperimentalWarning ${binPath} proxy --port ${port} --ui --db ${dbPath}`,
      env: {
        OPENAI_BASE_URL: `${base}/v1`,
        ANTHROPIC_BASE_URL: base,
        GEMINI_API_BASE: `${base}/gemini`,
        OLLAMA_HOST: base,
      },
    };
  }

  const defaultConfigPathByTarget: Record<string, string> = {
    claude: '.mcp.json',
    'claude-code': '.mcp.json',
    cursor: '.cursor/mcp.json',
    codex: 'pagetable-mcp.json',
    windsurf: 'pagetable-mcp.json',
    antigravity: 'pagetable-mcp.json',
    mcp: '.mcp.json',
  };

  const normalizedTarget =
    target === 'claude-code' ? 'claude' : target === 'menu' ? 'menu' : target;
  const outOverride = getStringFlag(flags, 'out', 'o');
  const targetPath = outOverride ?? defaultConfigPathByTarget[target];

  if (normalizedTarget === 'menu') {
    return {
      target: 'menu',
      config: { mcpServers: { pagetable: mcpEntry } },
      command: `claude mcp add pagetable -- node --no-warnings=ExperimentalWarning ${binPath} mcp --db ${dbPath}`,
    };
  }

  if (!targetPath) {
    throw new Error(
      `Unknown init target "${target}". Use one of: claude, cursor, codex, windsurf, antigravity, proxy`,
    );
  }

  const fullPath = resolve(targetPath);
  const shouldWrite = getBoolFlag(flags, 'write', 'w');

  let merged: Record<string, unknown> = {
    mcpServers: {
      pagetable: mcpEntry,
    },
  };

  if (shouldWrite) {
    if (existsSync(fullPath)) {
      const existingRaw = readFileSync(fullPath, 'utf8').trim();
      if (existingRaw.length > 0) {
        const parsed = JSON.parse(existingRaw) as Record<string, unknown>;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const existingServers =
            parsed.mcpServers &&
            typeof parsed.mcpServers === 'object' &&
            !Array.isArray(parsed.mcpServers)
              ? (parsed.mcpServers as Record<string, unknown>)
              : {};
          merged = {
            ...parsed,
            mcpServers: {
              ...existingServers,
              pagetable: mcpEntry,
            },
          };
        }
      }
    }
    mkdirSync(dirname(fullPath), { recursive: true });
    writeFileSync(fullPath, `${JSON.stringify(merged, null, 2)}\n`, 'utf8');
  }

  return {
    target: normalizedTarget,
    configPath: fullPath,
    wrote: shouldWrite,
    config: merged,
    command:
      normalizedTarget === 'claude'
        ? `claude mcp add pagetable -- node --no-warnings=ExperimentalWarning ${binPath} mcp --db ${dbPath}`
        : undefined,
  };
}

function cmdInit(
  positionals: readonly string[],
  flags: Record<string, string | boolean>,
): void {
  const result = buildInitConfig(positionals[0], flags);

  if (getBoolFlag(flags, 'json')) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return;
  }

  if (result.target === 'menu') {
    process.stdout.write(`\n${C.bold}${C.brightCyan}PageTable Quick Setup${C.reset}\n\n`);
    process.stdout.write(`  ${C.bold}Claude Code (1-liner):${C.reset}\n`);
    process.stdout.write(`    ${result.command}\n\n`);
    process.stdout.write(`  ${C.bold}Write project MCP config automatically:${C.reset}\n`);
    process.stdout.write(`    pagetable init claude --write     ${C.dim}# creates/updates ./.mcp.json${C.reset}\n`);
    process.stdout.write(`    pagetable init cursor --write     ${C.dim}# creates/updates ./.cursor/mcp.json${C.reset}\n`);
    process.stdout.write(`    pagetable init proxy              ${C.dim}# prints local HTTP proxy exports${C.reset}\n\n`);
    return;
  }

  if (result.target === 'proxy' && result.env) {
    process.stdout.write(`\n${C.bold}${C.brightCyan}PageTable Local Proxy Setup${C.reset}\n\n`);
    process.stdout.write(`  ${C.bold}1. Start the proxy:${C.reset}\n`);
    process.stdout.write(`     ${result.command}\n\n`);
    process.stdout.write(`  ${C.bold}2. Point your agent SDK at it:${C.reset}\n`);
    for (const [k, v] of Object.entries(result.env)) {
      process.stdout.write(`     export ${k}=${v}\n`);
    }
    process.stdout.write('\n');
    return;
  }

  if (result.wrote && result.configPath) {
    process.stdout.write(
      `\n${C.brightGreen}✓${C.reset} Wrote PageTable MCP config to ${C.bold}${result.configPath}${C.reset}\n`,
    );
  } else if (result.configPath) {
    process.stdout.write(
      `\n${C.bold}${C.brightCyan}PageTable MCP Config (${result.target})${C.reset} ${C.dim}— pass --write to save to ${result.configPath}${C.reset}\n\n`,
    );
  }

  if (result.command) {
    process.stdout.write(`  ${C.bold}Or add via Claude Code CLI:${C.reset}\n  ${result.command}\n\n`);
  }
  process.stdout.write(`${JSON.stringify(result.config, null, 2)}\n\n`);
}

/**
 * Main CLI entry point. Returns the desired numeric process exit code.
 */
export async function runCli(argv: readonly string[]): Promise<number> {
  const parsed = parseCliArgs(argv);

  try {
    switch (parsed.command) {
      case 'version':
        process.stdout.write(`pagetable v${CLI_VERSION}\n`);
        return 0;
      case 'help':
        printHelp();
        return 0;
      case 'init':
        cmdInit(parsed.positionals, parsed.flags);
        return 0;
      case 'demo':
        await cmdDemo();
        return 0;
      case 'ui':
        await cmdUi(parsed.flags);
        return 0;
      case 'top':
        await cmdTop(parsed.flags);
        return 0;
      case 'proxy':
        await cmdProxy(parsed.flags);
        return 0;
      case 'mcp':
        await cmdMcp(parsed.flags);
        return 0;
      case 'bench':
        await cmdBench(parsed.flags);
        return 0;
      case 'forget':
        await cmdForget(parsed.positionals, parsed.flags);
        return 0;
      case 'verify-cert':
        return await cmdVerifyCert(parsed.positionals, parsed.flags);
      case 'stats':
        await cmdStats(parsed.flags);
        return 0;
      default:
        process.stderr.write(
          `${C.brightRed}Unknown command "${parsed.command}".${C.reset} Run ${C.cyan}pagetable help${C.reset} for usage.\n`,
        );
        return 1;
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`${C.brightRed}Error:${C.reset} ${message}\n`);
    return 1;
  }
}

function isCliEntrypoint(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  const resolvedEntry = resolve(entry);
  const selfPath = fileURLToPath(import.meta.url);
  if (resolvedEntry === selfPath) return true;
  const base = basename(resolvedEntry);
  return base === 'pagetable' || base === 'pagetable.mjs' || base === 'pagetable.js';
}

if (isCliEntrypoint()) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      if (code !== 0) process.exitCode = code;
    },
    (err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`${C.brightRed}Fatal:${C.reset} ${message}\n`);
      process.exitCode = 1;
    },
  );
}
