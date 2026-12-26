/**
 * PageTable Mission Control Web UI & Live SSE Server.
 *
 * Zero-dependency `node:http` server serving the self-contained Mission Control
 * dashboard (`app.html`), real-time SSE telemetry streaming, full MMU REST API,
 * interactive workload/poisoning simulators, and live 4-strategy benchmarks.
 */

import { existsSync, readFileSync } from 'node:fs';
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'node:http';
import type { AddressInfo } from 'node:net';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  runBenchmarks,
  type BenchmarkReport,
} from '../bench/runner.js';
import {
  injectDemoPoisonAttack,
  runInteractiveDemoStep,
} from '../bench/workload.js';
import { formatPageDescriptor } from '../core/digest.js';
import type { ForgetSelector, PageTableMMU } from '../core/mmu.js';
import type { ErasureCertificate, TelemetryEvent } from '../core/types.js';
import { verifyErasureCertificate } from '../security/erasure.js';

export interface UIServerOptions {
  port?: number;
  host?: string;
}

const MAX_JSON_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB
const SSE_HEARTBEAT_MS = 15_000;
const BENCH_CACHE_TTL_MS = 3_000;

class HttpError extends Error {
  public readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.name = 'HttpError';
    this.statusCode = statusCode;
  }
}

function resolveAppHtmlPath(): string {
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(currentDir, 'app.html'),
    resolve(currentDir, '..', '..', '..', 'src', 'ui', 'app.html'),
    resolve(currentDir, '..', '..', 'src', 'ui', 'app.html'),
  ];

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }

  return candidates[0]!;
}

function mapDomainErrorStatus(err: unknown): { statusCode: number; message: string } {
  if (err instanceof HttpError) {
    return { statusCode: err.statusCode, message: err.message };
  }
  const message = err instanceof Error ? err.message : String(err);

  if (message.startsWith('SECURITY_FAULT:') || message.startsWith('RING_VIOLATION:')) {
    return { statusCode: 403, message };
  }
  if (message.startsWith('PAGE_NOT_FOUND:') || message.startsWith('BRANCH_NOT_FOUND:')) {
    return { statusCode: 404, message };
  }
  if (message.startsWith('PAGE_ERASED:')) {
    return { statusCode: 403, message };
  }
  if (
    message.startsWith('INVALID_') ||
    message.startsWith('BAD_REQUEST:') ||
    message.includes('must be non-empty')
  ) {
    return { statusCode: 400, message };
  }

  return { statusCode: 500, message };
}

function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolveBody, rejectBody) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    req.on('data', (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      totalBytes += buf.length;
      if (totalBytes > MAX_JSON_BODY_BYTES) {
        rejectBody(new HttpError(413, 'PAYLOAD_TOO_LARGE: JSON body exceeds 2 MiB limit'));
        req.destroy();
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (raw.length === 0) {
        resolveBody({});
        return;
      }
      try {
        const parsed: unknown = JSON.parse(raw);
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          rejectBody(new HttpError(400, 'INVALID_JSON: request body must be a JSON object'));
          return;
        }
        resolveBody(parsed as Record<string, unknown>);
      } catch {
        rejectBody(new HttpError(400, 'INVALID_JSON: malformed JSON request body'));
      }
    });

    req.on('error', (err) => {
      rejectBody(err);
    });
  });
}

function sendJson(res: ServerResponse, statusCode: number, payload: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Accept',
  });
  res.end(body);
}

function asOptionalString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function asOptionalPositiveInt(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    return Math.floor(value);
  }
  if (typeof value === 'string' && value.trim().length > 0) {
    const parsed = Number.parseInt(value, 10);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return undefined;
}

export class UIServer {
  private readonly mmu: PageTableMMU;
  private readonly host: string;
  private readonly requestedPort: number;
  private server: Server | null = null;
  private readonly sseClients = new Set<ServerResponse>();
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private unsubscribeMmu: (() => void) | null = null;
  private htmlCache: string | null = null;
  private benchCache: { report: BenchmarkReport; computedAt: number } | null = null;
  private workloadStepCounter = 0;
  private poisonAttackCounter = 0;

  constructor(mmu: PageTableMMU, opts: UIServerOptions = {}) {
    this.mmu = mmu;
    this.host = opts.host ?? '127.0.0.1';
    this.requestedPort = opts.port ?? 7332;
  }

  private loadHtml(): string {
    if (this.htmlCache !== null) {
      return this.htmlCache;
    }
    const htmlPath = resolveAppHtmlPath();
    if (!existsSync(htmlPath)) {
      throw new HttpError(500, `UI asset app.html not found (checked ${htmlPath})`);
    }
    this.htmlCache = readFileSync(htmlPath, 'utf8');
    return this.htmlCache;
  }

  private broadcastSseEvent(event: TelemetryEvent): void {
    if (this.sseClients.size === 0) return;

    let snapshot = null;
    try {
      snapshot = this.mmu.getMemoryMap(event.branchId);
    } catch {
      // Fallback if branch was deleted concurrently
      try {
        snapshot = this.mmu.getMemoryMap('main');
      } catch {
        snapshot = null;
      }
    }

    const frame = `data: ${JSON.stringify({ event, snapshot })}\n\n`;
    for (const client of this.sseClients) {
      if (client.writableEnded || client.destroyed) {
        this.sseClients.delete(client);
        continue;
      }
      try {
        client.write(frame);
      } catch {
        this.sseClients.delete(client);
      }
    }
  }

  private handleSseStream(req: IncomingMessage, res: ServerResponse): void {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
      'Access-Control-Allow-Origin': '*',
    });
    res.write(': connected\n\n');

    this.sseClients.add(res);

    const cleanup = (): void => {
      this.sseClients.delete(res);
    };
    req.on('close', cleanup);
    res.on('close', cleanup);
    res.on('error', cleanup);
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    const rawUrl = req.url ?? '/';
    const url = new URL(rawUrl, `http://${req.headers.host ?? 'localhost'}`);
    const pathname = url.pathname;

    if (method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Accept',
        'Access-Control-Max-Age': '86400',
      });
      res.end();
      return;
    }

    // 1. Dashboard HTML
    if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      const html = this.loadHtml();
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': Buffer.byteLength(html, 'utf8'),
        'Cache-Control': 'no-store',
      });
      res.end(html);
      return;
    }

    // 2. Health check
    if (method === 'GET' && (pathname === '/health' || pathname === '/api/health')) {
      sendJson(res, 200, { ok: true, service: 'pagetable-ui' });
      return;
    }

    // 3. Full branch memory snapshot
    if (method === 'GET' && pathname === '/api/snapshot') {
      const branch = url.searchParams.get('branch')?.trim() || 'main';
      sendJson(res, 200, this.mmu.getMemoryMap(branch));
      return;
    }

    // 4. Live Server-Sent Events stream
    if (method === 'GET' && pathname === '/api/events') {
      this.handleSseStream(req, res);
      return;
    }

    // 5. Inspect individual page + compact PTE descriptor
    if (method === 'GET' && pathname.startsWith('/api/page/')) {
      const encodedId = pathname.slice('/api/page/'.length);
      let pageId: string;
      try {
        pageId = decodeURIComponent(encodedId).trim();
      } catch {
        throw new HttpError(400, 'INVALID_PAGE_ID: malformed URI encoding');
      }
      if (!pageId) {
        throw new HttpError(400, 'INVALID_PAGE_ID: page ID is required');
      }
      const branch = url.searchParams.get('branch')?.trim() || 'main';
      const page = this.mmu.getPage(pageId, branch);
      if (!page) {
        throw new HttpError(404, `PAGE_NOT_FOUND: page ${pageId} does not exist in branch "${branch}"`);
      }
      sendJson(res, 200, {
        page,
        descriptor: formatPageDescriptor(page),
      });
      return;
    }

    // 6. Demand page fault
    if (method === 'POST' && pathname === '/api/fault') {
      const body = await readJsonBody(req);
      const pageId = asOptionalString(body.pageId);
      if (!pageId) {
        throw new HttpError(400, 'INVALID_REQUEST: pageId is required');
      }
      const result = this.mmu.pageFault(pageId, {
        branchId: asOptionalString(body.branchId) ?? 'main',
        query: asOptionalString(body.query),
        startLine: asOptionalPositiveInt(body.startLine),
        endLine: asOptionalPositiveInt(body.endLine),
        maxTokens: asOptionalPositiveInt(body.maxTokens),
        wrapNX: typeof body.wrapNX === 'boolean' ? body.wrapNX : undefined,
      });
      sendJson(res, 200, result);
      return;
    }

    // 7. Virtual memory FTS5 BM25 search
    if (method === 'POST' && pathname === '/api/search') {
      const body = await readJsonBody(req);
      if (typeof body.query !== 'string') {
        throw new HttpError(400, 'INVALID_REQUEST: query string is required');
      }
      const hits = this.mmu.search(body.query, {
        branchId: asOptionalString(body.branchId) ?? 'main',
        limit: asOptionalPositiveInt(body.limit) ?? 20,
        includeSwapped: typeof body.includeSwapped === 'boolean' ? body.includeSwapped : true,
      });
      sendJson(res, 200, { hits });
      return;
    }

    // 8. Pin / Unpin page in L0 physical RAM
    if (method === 'POST' && pathname === '/api/pin') {
      const body = await readJsonBody(req);
      const pageId = asOptionalString(body.pageId);
      if (!pageId) {
        throw new HttpError(400, 'INVALID_REQUEST: pageId is required');
      }
      const branchId = asOptionalString(body.branchId) ?? 'main';
      const pinned = body.pinned !== false;
      const entry = pinned
        ? this.mmu.pin(pageId, branchId)
        : this.mmu.unpin(pageId, branchId);
      sendJson(res, 200, {
        entry,
        snapshot: this.mmu.getMemoryMap(branchId),
      });
      return;
    }

    // 9. Copy-on-Write branch fork
    if (method === 'POST' && pathname === '/api/fork') {
      const body = await readJsonBody(req);
      const name = asOptionalString(body.name);
      if (!name) {
        throw new HttpError(400, 'INVALID_REQUEST: branch name is required');
      }
      const fromBranchId = asOptionalString(body.fromBranchId) ?? 'main';
      const branch = this.mmu.fork(name, fromBranchId);
      sendJson(res, 200, {
        branch,
        snapshot: this.mmu.getMemoryMap(branch.id),
      });
      return;
    }

    // 10. Copy-on-Write branch diff
    if (method === 'GET' && pathname === '/api/diff') {
      const base = url.searchParams.get('base')?.trim() || 'main';
      const target = url.searchParams.get('target')?.trim() || 'main';
      sendJson(res, 200, this.mmu.diffBranches(base, target));
      return;
    }

    // 11. Provenance-DAG Cryptographic Cascade forget()
    if (method === 'POST' && pathname === '/api/forget') {
      const body = await readJsonBody(req);
      const pageIds = Array.isArray(body.pageIds)
        ? body.pageIds.filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
        : undefined;
      const query = asOptionalString(body.query);
      const tag = asOptionalString(body.tag);
      const originPrefix = asOptionalString(body.originPrefix);
      const branchId = asOptionalString(body.branchId);
      const reason = asOptionalString(body.reason);

      if (
        (!pageIds || pageIds.length === 0) &&
        !query &&
        !tag &&
        !originPrefix
      ) {
        throw new HttpError(
          400,
          'INVALID_REQUEST: forget() requires at least one selector (pageIds, query, tag, or originPrefix)',
        );
      }

      const selector: ForgetSelector = {
        pageIds,
        query,
        tag,
        originPrefix,
        branchId,
        reason,
      };
      const certificate = this.mmu.forget(selector);
      sendJson(res, 200, {
        certificate,
        snapshot: this.mmu.getMemoryMap(branchId ?? 'main'),
      });
      return;
    }

    // 12. Offline Ed25519 Erasure Certificate Verification
    if (method === 'POST' && pathname === '/api/verify-cert') {
      const body = await readJsonBody(req);
      const candidate =
        body.certificate && typeof body.certificate === 'object'
          ? body.certificate
          : typeof body.certificateId === 'string'
            ? body
            : null;
      if (!candidate) {
        throw new HttpError(400, 'INVALID_REQUEST: certificate object is required');
      }
      const verification = verifyErasureCertificate(candidate as ErasureCertificate);
      sendJson(res, 200, verification);
      return;
    }

    // 13. Live Ring-3 Poisoning Attack Simulator
    if (method === 'POST' && pathname === '/api/simulate/poison') {
      const body = await readJsonBody(req);
      const branchId = asOptionalString(body.branchId) ?? 'main';
      const result = injectDemoPoisonAttack(this.mmu, branchId, this.poisonAttackCounter);
      this.poisonAttackCounter += 1;
      sendJson(res, 200, {
        result,
        snapshot: this.mmu.getMemoryMap(branchId),
      });
      return;
    }

    // 14. Live Multi-Turn Agent Workload Step Simulator
    if (method === 'POST' && pathname === '/api/simulate/workload') {
      const body = await readJsonBody(req);
      const branchId = asOptionalString(body.branchId) ?? 'main';
      const summary = runInteractiveDemoStep(this.mmu, branchId, this.workloadStepCounter);
      this.workloadStepCounter += 1;
      sendJson(res, 200, {
        summary,
        snapshot: this.mmu.getMemoryMap(branchId),
      });
      return;
    }

    // 15. 4-Strategy Live Benchmark Suite
    if (method === 'GET' && pathname === '/api/bench') {
      const forceRefresh = url.searchParams.get('refresh') === '1';
      const now = Date.now();
      if (
        forceRefresh ||
        !this.benchCache ||
        now - this.benchCache.computedAt > BENCH_CACHE_TTL_MS
      ) {
        this.benchCache = {
          report: runBenchmarks(),
          computedAt: now,
        };
      }
      sendJson(res, 200, this.benchCache.report);
      return;
    }

    sendJson(res, 404, { error: `NOT_FOUND: ${method} ${pathname}` });
  }

  public start(): Promise<{ url: string; port: number }> {
    if (this.server) {
      const addr = this.server.address() as AddressInfo | null;
      const port = addr?.port ?? this.requestedPort;
      return Promise.resolve({ url: `http://${this.host}:${port}`, port });
    }

    return new Promise((resolveStart, rejectStart) => {
      const server = createServer((req, res) => {
        void this.handleRequest(req, res).catch((err: unknown) => {
          const mapped = mapDomainErrorStatus(err);
          sendJson(res, mapped.statusCode, { error: mapped.message });
        });
      });

      this.unsubscribeMmu = this.mmu.subscribe((event) => {
        this.broadcastSseEvent(event);
      });

      this.heartbeatTimer = setInterval(() => {
        for (const client of this.sseClients) {
          if (client.writableEnded || client.destroyed) {
            this.sseClients.delete(client);
            continue;
          }
          try {
            client.write(': ping\n\n');
          } catch {
            this.sseClients.delete(client);
          }
        }
      }, SSE_HEARTBEAT_MS);
      this.heartbeatTimer.unref();

      const onError = (err: Error): void => {
        this.cleanupResources();
        rejectStart(err);
      };

      server.once('error', onError);
      server.listen(this.requestedPort, this.host, () => {
        server.removeListener('error', onError);
        this.server = server;
        const addr = server.address() as AddressInfo;
        const boundPort = addr.port;
        resolveStart({
          url: `http://${this.host}:${boundPort}`,
          port: boundPort,
        });
      });
    });
  }

  private cleanupResources(): void {
    if (this.unsubscribeMmu) {
      this.unsubscribeMmu();
      this.unsubscribeMmu = null;
    }
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    for (const client of this.sseClients) {
      try {
        if (!client.writableEnded) {
          client.end();
        }
        client.destroy();
      } catch {
        // Ignore teardown socket errors
      }
    }
    this.sseClients.clear();
  }

  public stop(): Promise<void> {
    this.cleanupResources();
    const server = this.server;
    this.server = null;

    if (!server) {
      return Promise.resolve();
    }

    return new Promise((resolveStop) => {
      server.close(() => {
        resolveStop();
      });
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
    });
  }
}
