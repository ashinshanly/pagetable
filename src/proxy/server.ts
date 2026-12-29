/**
 * PageTable Transparent Drop-In LLM Wire Proxy Server.
 *
 * Sits transparently between any LLM client/SDK (OpenAI, Anthropic, Google Gemini,
 * Ollama) and the upstream provider API:
 *   1. Compacts oversized tool results & cold context into ~60-token PTE descriptors
 *      while keeping Ring-0 system prompts byte-identical (100% KV-cache prefix stability).
 *   2. Enforces Ring 0-3 Hardware Protection & NX quarantine before untrusted data
 *      ever leaves the machine to an upstream LLM.
 *   3. Performs **Invisible Mid-Flight Demand Page-Fault Resolution**: injects virtual
 *      MMU tools, intercepts `mmu_page_fault` / `mmu_read_lines` / `mmu_search_swap`
 *      calls from the upstream LLM, resolves exact NX-fenced slices locally in <2ms,
 *      and seamlessly re-calls upstream — returning only the final resolved answer.
 *   4. Streams SSE (`text/event-stream`) and NDJSON responses chunk-by-chunk with zero
 *      buffering lag, and transparently proxies non-generation routes (`/v1/models`, etc.).
 */

import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo, Socket } from 'node:net';
import { URL } from 'node:url';
import type { PageTableMMU } from '../core/mmu.js';
import type { CompactedContext } from '../core/types.js';
import {
  ProviderStreamInspector,
  VIRTUAL_MMU_TOOLS,
  appendVirtualToolResults,
  applyCompactedMessages,
  detectProvider,
  extractGeminiModelFromPath,
  extractMessages,
  extractVirtualMmuToolCalls,
  isToolCallingDisabled,
  stripProviderPrefix,
  type ProviderKind,
  type VirtualMmuToolCall,
  type VirtualToolResult,
} from './providers.js';

export {
  ProviderStreamInspector,
  VIRTUAL_MMU_TOOLS,
  VIRTUAL_MMU_TOOL_NAMES,
  appendVirtualToolResults,
  applyCompactedMessages,
  detectProvider,
  extractGeminiModelFromPath,
  extractMessages,
  extractVirtualMmuToolCalls,
  isToolCallingDisabled,
  isVirtualMmuToolName,
  stripProviderPrefix,
  type ExtractedMessages,
  type ProviderKind,
  type StreamInspectDecision,
  type StreamInspectorOptions,
  type VirtualMmuToolCall,
  type VirtualMmuToolName,
  type VirtualToolResult,
} from './providers.js';

export interface ProxyUpstreams {
  openai?: string;
  anthropic?: string;
  gemini?: string;
  ollama?: string;
}

export interface ProxyConfig {
  port?: number;
  host?: string;
  mmu: PageTableMMU;
  upstreams?: ProxyUpstreams;
  injectMmuTools?: boolean;
  maxFaultHops?: number;
  branchId?: string;
}

export interface ProxyMetrics {
  totalRequests: number;
  compactedRequests: number;
  streamingRequests: number;
  passthroughRequests: number;
  faultIntercepts: number;
  faultHopsTotal: number;
  totalOriginalTokens: number;
  totalSentTokens: number;
  totalSavedTokens: number;
  totalQuarantinedPages: number;
  errors: number;
  byProvider: Record<ProviderKind, number>;
}

interface ResolvedUpstreams {
  openai: string;
  anthropic: string;
  gemini: string;
  ollama: string;
}

interface LocalToolExecution {
  pageId?: string;
  summary: string;
  content: string;
  tokens: number;
  latencyMs: number;
  isError: boolean;
}

const MAX_BODY_BYTES = 50 * 1024 * 1024; // 50 MB safety cap
const MAX_STREAM_PEEK_BYTES = 8 * 1024 * 1024; // 8 MB safety cap for undecided stream peek buffer

const HOP_BY_HOP_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'content-length',
  'proxy-connection',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'upgrade',
  'accept-encoding',
]);

const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'content-length',
  'content-encoding',
  'proxy-connection',
  'te',
  'trailer',
  'upgrade',
]);

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': '*',
  'Access-Control-Expose-Headers': [
    'X-PageTable-Original-Tokens',
    'X-PageTable-Sent-Tokens',
    'X-PageTable-Saved-Tokens',
    'X-PageTable-Fault-Hops',
    'X-PageTable-KV-Prefix-Stable',
    'X-PageTable-Swapped-Pages',
    'X-PageTable-Quarantined-Pages',
  ].join(', '),
};

function normalizeBaseUrl(url: string): string {
  return url.replace(/\/+$/, '');
}

function buildUpstreamUrl(baseUrl: string, upstreamPath: string, search: string): string {
  const cleanBase = normalizeBaseUrl(baseUrl);
  let normalizedPath = upstreamPath.startsWith('/') ? upstreamPath : `/${upstreamPath}`;

  // Prevent duplicate version prefixes for both root versioned URLs (https://api.openai.com/v1)
  // and prefixed router URLs (https://openrouter.ai/api/v1, https://api.groq.com/openai/v1,
  // https://generativelanguage.googleapis.com/v1beta/openai).
  try {
    const parsedBase = new URL(cleanBase);
    const basePath = parsedBase.pathname.replace(/\/+$/, '');
    if (basePath.length > 0) {
      if (normalizedPath === basePath || normalizedPath.startsWith(`${basePath}/`)) {
        normalizedPath = normalizedPath.slice(basePath.length) || '/';
      } else {
        const trailingVer = /\/(v\d+(?:alpha|beta)?)$/i.exec(basePath);
        if (trailingVer?.[1]) {
          const verPrefixLower = `/${trailingVer[1].toLowerCase()}`;
          const normLower = normalizedPath.toLowerCase();
          if (normLower === verPrefixLower || normLower.startsWith(`${verPrefixLower}/`)) {
            normalizedPath = normalizedPath.slice(verPrefixLower.length) || '/';
          }
        } else if (
          basePath.toLowerCase().endsWith('/v1beta/openai') &&
          (normalizedPath === '/v1' || normalizedPath.startsWith('/v1/'))
        ) {
          normalizedPath = normalizedPath.slice(3) || '/';
        }
      }
    }
  } catch {
    // Fall back to direct string concatenation if baseUrl is non-standard
  }

  return `${cleanBase}${normalizedPath}${search}`;
}

function parseOptionalInt(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return Math.trunc(value);
  }
  if (typeof value === 'string' && value.trim().length > 0) {
    const parsed = Number(value.trim());
    if (Number.isFinite(parsed)) return Math.trunc(parsed);
  }
  return undefined;
}

function parseOptionalString(value: unknown): string | undefined {
  if (typeof value === 'string' && value.trim().length > 0) {
    return value.trim();
  }
  return undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

async function readRequestBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > MAX_BODY_BYTES) {
      throw new Error(`Request payload exceeds maximum limit (${MAX_BODY_BYTES} bytes)`);
    }
    chunks.push(buf);
  }

  return Buffer.concat(chunks);
}

function buildForwardHeaders(
  req: IncomingMessage,
  overrideContentType?: string,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(req.headers)) {
    if (rawValue === undefined) continue;
    const key = rawKey.toLowerCase();
    if (HOP_BY_HOP_REQUEST_HEADERS.has(key)) continue;
    if (key.startsWith('x-pagetable-')) continue;
    out[key] = Array.isArray(rawValue) ? rawValue.join(', ') : rawValue;
  }
  if (overrideContentType !== undefined) {
    out['content-type'] = overrideContentType;
  }
  return out;
}

function setHeaderCaseInsensitive(
  target: Record<string, string>,
  canonicalKeyByLower: Map<string, string>,
  key: string,
  value: string,
): void {
  const lower = key.toLowerCase();
  const existingKey = canonicalKeyByLower.get(lower);
  if (existingKey && existingKey !== key) {
    delete target[existingKey];
  }
  canonicalKeyByLower.set(lower, key);
  target[key] = value;
}

function collectUpstreamResponseHeaders(
  upstreamHeaders: Headers,
  extra: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {};
  const keyMap = new Map<string, string>();
  for (const [key, value] of Object.entries(CORS_HEADERS)) {
    setHeaderCaseInsensitive(out, keyMap, key, value);
  }
  upstreamHeaders.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_RESPONSE_HEADERS.has(lower)) return;
    if (lower.startsWith('access-control-')) return;
    setHeaderCaseInsensitive(out, keyMap, key, value);
  });
  for (const [key, value] of Object.entries(extra)) {
    setHeaderCaseInsensitive(out, keyMap, key, value);
  }
  return out;
}

function buildPageTableHeaders(
  compacted: CompactedContext,
  faultHops: number,
): Record<string, string> {
  return {
    'X-PageTable-Original-Tokens': String(compacted.originalTokens),
    'X-PageTable-Sent-Tokens': String(compacted.compactedTokens),
    'X-PageTable-Saved-Tokens': String(compacted.savedTokens),
    'X-PageTable-Fault-Hops': String(faultHops),
    'X-PageTable-KV-Prefix-Stable': compacted.kvPrefixStable ? 'true' : 'false',
    'X-PageTable-Swapped-Pages': String(compacted.swappedPageIds.length),
    'X-PageTable-Quarantined-Pages': String(compacted.quarantinedPageIds.length),
  };
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    ...CORS_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(body, 'utf8')),
    ...extraHeaders,
  });
  res.end(body);
}

async function writeChunkWithBackpressure(
  res: ServerResponse,
  chunk: Uint8Array,
): Promise<boolean> {
  if (res.destroyed || res.writableEnded) return false;
  if (chunk.byteLength === 0) return true;
  const canContinue = res.write(chunk);
  if (!canContinue && !res.destroyed && !res.writableEnded) {
    await new Promise<void>((resolve) => {
      const done = () => {
        res.off('drain', done);
        res.off('close', done);
        res.off('error', done);
        resolve();
      };
      res.once('drain', done);
      res.once('close', done);
      res.once('error', done);
    });
  }
  return !res.destroyed && !res.writableEnded;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]', '0.0.0.0']);

function isSelfReferentialUpstream(candidateUrl: string, selfHost: string, selfPort: number): boolean {
  if (selfPort <= 0) return false;
  try {
    const withProto = /^https?:\/\//i.test(candidateUrl) ? candidateUrl : `http://${candidateUrl}`;
    const parsed = new URL(withProto);
    const candidatePort = parsed.port
      ? Number(parsed.port)
      : parsed.protocol === 'https:'
        ? 443
        : 80;
    if (candidatePort !== selfPort) return false;
    const hostLower = parsed.hostname.toLowerCase();
    const selfLower = selfHost.toLowerCase();
    if (hostLower === selfLower) return true;
    if (LOOPBACK_HOSTS.has(hostLower) && LOOPBACK_HOSTS.has(selfLower)) return true;
    return false;
  } catch {
    return false;
  }
}

function resolveSafeUpstream(
  explicit: string | undefined,
  envCandidates: readonly (string | undefined)[],
  fallback: string,
  selfHost: string,
  selfPort: number,
): string {
  if (explicit && explicit.trim().length > 0) {
    return normalizeBaseUrl(explicit.trim());
  }
  for (const cand of envCandidates) {
    if (!cand || cand.trim().length === 0) continue;
    const cleaned = normalizeBaseUrl(cand.trim());
    if (!isSelfReferentialUpstream(cleaned, selfHost, selfPort)) {
      return cleaned;
    }
  }
  return normalizeBaseUrl(fallback);
}

/**
 * Transparent drop-in HTTP LLM Wire Proxy with Virtual Memory compaction,
 * Ring-3 NX quarantine enforcement, and invisible mid-flight demand paging.
 */
export class PageTableProxyServer {
  private readonly port: number;
  private readonly host: string;
  private readonly mmu: PageTableMMU;
  private readonly explicitUpstreams: ProxyUpstreams | undefined;
  private upstreams: ResolvedUpstreams;
  private readonly injectMmuTools: boolean;
  private readonly maxFaultHops: number;
  private readonly branchId: string;

  private server: http.Server | null = null;
  private readonly sockets = new Set<Socket>();
  private boundPort = 0;

  private readonly metrics: ProxyMetrics = {
    totalRequests: 0,
    compactedRequests: 0,
    streamingRequests: 0,
    passthroughRequests: 0,
    faultIntercepts: 0,
    faultHopsTotal: 0,
    totalOriginalTokens: 0,
    totalSentTokens: 0,
    totalSavedTokens: 0,
    totalQuarantinedPages: 0,
    errors: 0,
    byProvider: {
      openai: 0,
      anthropic: 0,
      gemini: 0,
      ollama: 0,
    },
  };

  constructor(config: ProxyConfig) {
    this.port = config.port ?? 7331;
    this.host = config.host ?? '127.0.0.1';
    this.mmu = config.mmu;
    this.explicitUpstreams = config.upstreams;
    this.injectMmuTools = config.injectMmuTools ?? true;
    this.maxFaultHops = Math.max(0, config.maxFaultHops ?? 4);
    this.branchId = config.branchId ?? 'main';
    this.upstreams = this.computeUpstreams(this.port);
  }

  private computeUpstreams(activePort: number): ResolvedUpstreams {
    return {
      openai: resolveSafeUpstream(
        this.explicitUpstreams?.openai,
        [
          process.env.PAGETABLE_OPENAI_UPSTREAM,
          process.env.OPENAI_UPSTREAM_URL,
          process.env.OPENAI_BASE_URL,
        ],
        'https://api.openai.com',
        this.host,
        activePort,
      ),
      anthropic: resolveSafeUpstream(
        this.explicitUpstreams?.anthropic,
        [
          process.env.PAGETABLE_ANTHROPIC_UPSTREAM,
          process.env.ANTHROPIC_UPSTREAM_URL,
          process.env.ANTHROPIC_BASE_URL,
        ],
        'https://api.anthropic.com',
        this.host,
        activePort,
      ),
      gemini: resolveSafeUpstream(
        this.explicitUpstreams?.gemini,
        [
          process.env.PAGETABLE_GEMINI_UPSTREAM,
          process.env.GEMINI_UPSTREAM_URL,
          process.env.GEMINI_BASE_URL,
          process.env.GEMINI_API_BASE,
        ],
        'https://generativelanguage.googleapis.com',
        this.host,
        activePort,
      ),
      ollama: resolveSafeUpstream(
        this.explicitUpstreams?.ollama,
        [
          process.env.PAGETABLE_OLLAMA_UPSTREAM,
          process.env.OLLAMA_UPSTREAM_URL,
          process.env.OLLAMA_BASE_URL,
          process.env.OLLAMA_HOST,
        ],
        'http://127.0.0.1:11434',
        this.host,
        activePort,
      ),
    };
  }

  public async start(): Promise<{ url: string; port: number }> {
    if (this.server) {
      const displayHost = this.host === '0.0.0.0' ? '127.0.0.1' : this.host;
      return { url: `http://${displayHost}:${this.boundPort}`, port: this.boundPort };
    }

    const server = http.createServer((req, res) => {
      void this.handleRequest(req, res).catch((err: unknown) => {
        this.metrics.errors++;
        const message = err instanceof Error ? err.message : String(err);
        if (!res.headersSent) {
          sendJson(res, 502, {
            error: {
              message: `PageTable proxy error: ${message}`,
              type: 'pagetable_proxy_error',
            },
          });
        } else if (!res.writableEnded) {
          res.end();
        }
      });
    });

    server.on('connection', (socket) => {
      this.sockets.add(socket);
      socket.on('close', () => {
        this.sockets.delete(socket);
      });
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.port, this.host, () => {
        server.off('error', reject);
        resolve();
      });
    });

    const address = server.address() as AddressInfo | null;
    this.boundPort = address?.port ?? this.port;
    this.upstreams = this.computeUpstreams(this.boundPort);
    this.server = server;

    const displayHost = this.host === '0.0.0.0' ? '127.0.0.1' : this.host;
    return {
      url: `http://${displayHost}:${this.boundPort}`,
      port: this.boundPort,
    };
  }

  public async stop(): Promise<void> {
    const server = this.server;
    if (!server) return;
    this.server = null;

    for (const socket of this.sockets) {
      socket.destroy();
    }
    this.sockets.clear();

    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
    });
  }

  public getMetrics(): ProxyMetrics {
    return {
      ...this.metrics,
      byProvider: { ...this.metrics.byProvider },
    };
  }

  // ── Core HTTP Router ───────────────────────────────────────────────────────

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    this.metrics.totalRequests++;
    const method = (req.method ?? 'GET').toUpperCase();
    const parsedUrl = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
    const pathname = parsedUrl.pathname;

    if (method === 'OPTIONS') {
      res.writeHead(204, CORS_HEADERS);
      res.end();
      return;
    }

    // 1. Local PageTable observability & control endpoints
    if (method === 'GET' && pathname === '/health') {
      const branch = parsedUrl.searchParams.get('branch') ?? this.branchId;
      sendJson(res, 200, {
        ok: true,
        service: 'pagetable-proxy',
        stats: this.mmu.getStats(branch),
        metrics: this.getMetrics(),
      });
      return;
    }

    if (method === 'GET' && pathname === '/pagetable/stats') {
      const branch = parsedUrl.searchParams.get('branch') ?? this.branchId;
      try {
        sendJson(res, 200, this.mmu.getStats(branch));
      } catch (err) {
        sendJson(res, 404, {
          error: { message: err instanceof Error ? err.message : String(err) },
        });
      }
      return;
    }

    if (method === 'GET' && pathname === '/pagetable/snapshot') {
      const branch = parsedUrl.searchParams.get('branch') ?? this.branchId;
      try {
        sendJson(res, 200, this.mmu.getMemoryMap(branch));
      } catch (err) {
        sendJson(res, 404, {
          error: { message: err instanceof Error ? err.message : String(err) },
        });
      }
      return;
    }

    // 2. Intercepted LLM generation endpoints (OpenAI, Anthropic, Gemini, Ollama)
    const provider = detectProvider(pathname);
    if (method === 'POST' && provider !== null) {
      await this.handleProviderPost(provider, parsedUrl, req, res);
      return;
    }

    // 3. Unknown / passthrough routes (e.g., GET /v1/models, POST /v1/embeddings)
    await this.handlePassthrough(parsedUrl, req, res);
  }

  // ── Provider Compaction & Mid-Flight Fault Interception ────────────────────

  private async handleProviderPost(
    provider: ProviderKind,
    parsedUrl: URL,
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    this.metrics.compactedRequests++;
    this.metrics.byProvider[provider]++;

    const rawBody = await readRequestBody(req);
    let parsedBody: unknown;
    try {
      parsedBody = JSON.parse(rawBody.toString('utf8'));
    } catch {
      this.metrics.errors++;
      sendJson(res, 400, {
        error: {
          message: 'Invalid JSON request body',
          type: 'invalid_request_error',
        },
      });
      return;
    }

    if (!isRecord(parsedBody)) {
      this.metrics.errors++;
      sendJson(res, 400, {
        error: {
          message: 'Request body must be a JSON object',
          type: 'invalid_request_error',
        },
      });
      return;
    }

    const headerBranch = req.headers['x-pagetable-branch'];
    const branchId =
      typeof headerBranch === 'string' && headerBranch.trim().length > 0
        ? headerBranch.trim()
        : this.branchId;

    const extracted = extractMessages(provider, parsedBody);
    const model =
      provider === 'gemini' && extracted.model === 'unknown'
        ? (extractGeminiModelFromPath(parsedUrl.pathname) ?? 'gemini')
        : extracted.model;

    const isStreamingRequest =
      extracted.stream ||
      (provider === 'gemini' &&
        (parsedUrl.pathname.endsWith(':streamGenerateContent') ||
          parsedUrl.searchParams.get('alt') === 'sse'));

    let compacted: CompactedContext;
    try {
      compacted = this.mmu.compactMessages(extracted.messages, branchId);
    } catch (err) {
      this.metrics.errors++;
      sendJson(res, 400, {
        error: {
          message: err instanceof Error ? err.message : String(err),
          type: 'pagetable_mmu_error',
        },
      });
      return;
    }

    this.metrics.totalOriginalTokens += compacted.originalTokens;
    this.metrics.totalSentTokens += compacted.compactedTokens;
    this.metrics.totalSavedTokens += compacted.savedTokens;
    this.metrics.totalQuarantinedPages += compacted.quarantinedPageIds.length;

    const toolsDisabled = isToolCallingDisabled(provider, parsedBody);
    const shouldInjectTools = this.injectMmuTools && !toolsDisabled;
    let currentBody = applyCompactedMessages(provider, parsedBody, compacted, shouldInjectTools);

    this.mmu.recordTelemetry({
      type: 'PROXY_REQUEST',
      branchId,
      detail: `${provider}/${model} compacted ${compacted.originalTokens} -> ${compacted.compactedTokens} tok (saved ${compacted.savedTokens} tok, swapped=${compacted.swappedPageIds.length}, quarantined=${compacted.quarantinedPageIds.length}, stream=${isStreamingRequest})`,
      tokensDelta: -compacted.savedTokens,
      severity: compacted.quarantinedPageIds.length > 0 ? 'warn' : 'info',
    });

    const upstreamPath = stripProviderPrefix(provider, parsedUrl.pathname);
    const upstreamUrl = buildUpstreamUrl(this.upstreams[provider], upstreamPath, parsedUrl.search);
    const upstreamHeaders = buildForwardHeaders(req, 'application/json');

    // Streaming SSE / NDJSON with fast-path passthrough & invisible mid-flight demand paging
    if (isStreamingRequest) {
      this.metrics.streamingRequests++;
      const abortController = new AbortController();
      const onClose = () => {
        if (!res.writableEnded) {
          abortController.abort();
        }
      };
      res.once('close', onClose);

      try {
        await this.handleStreamingRequest({
          provider,
          branchId,
          upstreamUrl,
          upstreamHeaders,
          initialBody: currentBody,
          compacted,
          shouldInjectTools,
          isGeminiSse: provider === 'gemini' && parsedUrl.searchParams.get('alt') === 'sse',
          abortController,
          res,
        });
      } catch (err) {
        if (!abortController.signal.aborted && !res.destroyed) {
          throw err;
        }
      } finally {
        res.off('close', onClose);
      }
      return;
    }

    // Non-streaming request with Invisible Mid-Flight Demand Page-Fault Resolution
    let faultHops = 0;

    while (true) {
      const upstreamRes = await fetch(upstreamUrl, {
        method: 'POST',
        headers: upstreamHeaders,
        body: JSON.stringify(currentBody),
      });

      const contentType = (upstreamRes.headers.get('content-type') ?? '').toLowerCase();
      if (
        contentType.includes('text/event-stream') ||
        contentType.includes('application/x-ndjson')
      ) {
        this.metrics.streamingRequests++;
        await this.pipeStreamingResponse(upstreamRes, res, compacted, faultHops, provider);
        return;
      }

      const rawText = await upstreamRes.text();
      const ptHeaders = buildPageTableHeaders(compacted, faultHops);

      if (!upstreamRes.ok) {
        const outHeaders = collectUpstreamResponseHeaders(upstreamRes.headers, {
          ...ptHeaders,
          'Content-Length': String(Buffer.byteLength(rawText, 'utf8')),
        });
        res.writeHead(upstreamRes.status, outHeaders);
        res.end(rawText);
        return;
      }

      let responseJson: unknown;
      try {
        responseJson = JSON.parse(rawText);
      } catch {
        const outHeaders = collectUpstreamResponseHeaders(upstreamRes.headers, {
          ...ptHeaders,
          'Content-Length': String(Buffer.byteLength(rawText, 'utf8')),
        });
        res.writeHead(upstreamRes.status, outHeaders);
        res.end(rawText);
        return;
      }

      const virtualCalls =
        shouldInjectTools && faultHops < this.maxFaultHops
          ? extractVirtualMmuToolCalls(provider, responseJson)
          : [];

      if (virtualCalls.length === 0) {
        const finalHeaders = collectUpstreamResponseHeaders(upstreamRes.headers, {
          'Content-Type':
            upstreamRes.headers.get('content-type') ?? 'application/json; charset=utf-8',
          ...ptHeaders,
          'Content-Length': String(Buffer.byteLength(rawText, 'utf8')),
        });
        res.writeHead(upstreamRes.status, finalHeaders);
        res.end(rawText);
        return;
      }

      // Intercept virtual MMU tool calls locally against `this.mmu` and seamlessly continue!
      faultHops++;
      this.metrics.faultHopsTotal++;
      const resolvedResults = this.executeVirtualToolBatch(
        provider,
        branchId,
        virtualCalls,
        faultHops,
      );

      currentBody = appendVirtualToolResults(
        provider,
        currentBody,
        responseJson,
        resolvedResults,
      );
    }
  }

  private executeVirtualToolBatch(
    provider: ProviderKind,
    branchId: string,
    virtualCalls: readonly VirtualMmuToolCall[],
    faultHops: number,
  ): VirtualToolResult[] {
    const resolvedResults: VirtualToolResult[] = [];
    for (const call of virtualCalls) {
      this.metrics.faultIntercepts++;
      const exec = this.executeVirtualMmuTool(call, branchId);

      this.mmu.recordTelemetry({
        type: 'PROXY_FAULT_INTERCEPT',
        branchId,
        pageId: exec.pageId,
        detail: `Intercepted ${provider} ${call.name}(${exec.summary}) -> ${exec.tokens} tok in ${exec.latencyMs}ms (hop ${faultHops}/${this.maxFaultHops})`,
        tokensDelta: exec.tokens,
        severity: exec.isError ? 'warn' : 'info',
      });

      resolvedResults.push({
        id: call.id,
        name: call.name,
        content: exec.content,
      });
    }
    return resolvedResults;
  }

  private async handleStreamingRequest(params: {
    provider: ProviderKind;
    branchId: string;
    upstreamUrl: string;
    upstreamHeaders: Record<string, string>;
    initialBody: Record<string, unknown>;
    compacted: CompactedContext;
    shouldInjectTools: boolean;
    isGeminiSse: boolean;
    abortController: AbortController;
    res: ServerResponse;
  }): Promise<void> {
    const {
      provider,
      branchId,
      upstreamUrl,
      upstreamHeaders,
      compacted,
      shouldInjectTools,
      isGeminiSse,
      abortController,
      res,
    } = params;

    let currentBody = params.initialBody;
    let faultHops = 0;

    while (true) {
      if (abortController.signal.aborted || res.destroyed || res.writableEnded) {
        return;
      }

      const upstreamRes = await fetch(upstreamUrl, {
        method: 'POST',
        headers: upstreamHeaders,
        body: JSON.stringify(currentBody),
        signal: abortController.signal,
      });

      const contentType = (upstreamRes.headers.get('content-type') ?? '').toLowerCase();

      // Upstream HTTP error -> pipe/forward status & body immediately
      if (!upstreamRes.ok) {
        await this.pipeStreamingResponse(upstreamRes, res, compacted, faultHops, provider);
        return;
      }

      // If virtual MMU tool injection is disabled or fault-hop budget is exhausted -> direct passthrough
      const canIntercept = shouldInjectTools && faultHops < this.maxFaultHops;
      if (!canIntercept) {
        await this.pipeStreamingResponse(upstreamRes, res, compacted, faultHops, provider);
        return;
      }

      // Handle unexpected non-streaming JSON response on OpenAI/Anthropic streaming routes
      if (
        (provider === 'openai' || provider === 'anthropic') &&
        contentType.includes('application/json') &&
        !contentType.includes('text/event-stream')
      ) {
        const rawText = await upstreamRes.text();
        const ptHeaders = buildPageTableHeaders(compacted, faultHops);
        let responseJson: unknown = null;
        try {
          responseJson = JSON.parse(rawText);
        } catch {
          responseJson = null;
        }
        const virtualCalls =
          responseJson !== null ? extractVirtualMmuToolCalls(provider, responseJson) : [];
        if (virtualCalls.length === 0) {
          const outHeaders = collectUpstreamResponseHeaders(upstreamRes.headers, {
            'Content-Type':
              upstreamRes.headers.get('content-type') ?? 'application/json; charset=utf-8',
            ...ptHeaders,
            'Content-Length': String(Buffer.byteLength(rawText, 'utf8')),
          });
          res.writeHead(upstreamRes.status, outHeaders);
          res.end(rawText);
          return;
        }

        faultHops++;
        this.metrics.faultHopsTotal++;
        const resolvedResults = this.executeVirtualToolBatch(
          provider,
          branchId,
          virtualCalls,
          faultHops,
        );
        currentBody = appendVirtualToolResults(
          provider,
          currentBody,
          responseJson,
          resolvedResults,
        );
        continue;
      }

      if (!upstreamRes.body) {
        await this.pipeStreamingResponse(upstreamRes, res, compacted, faultHops, provider);
        return;
      }

      const inspector = new ProviderStreamInspector(provider, {
        contentType: isGeminiSse && contentType.length === 0 ? 'text/event-stream' : contentType,
      });

      const bufferedChunks: Uint8Array[] = [];
      let bufferedBytes = 0;
      const reader = upstreamRes.body.getReader();
      let passedThrough = false;

      try {
        while (true) {
          if (abortController.signal.aborted || res.destroyed || res.writableEnded) {
            await reader.cancel().catch(() => undefined);
            return;
          }

          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;

          if (passedThrough) {
            const ok = await writeChunkWithBackpressure(res, value);
            if (!ok) {
              await reader.cancel().catch(() => undefined);
              return;
            }
            continue;
          }

          bufferedChunks.push(value);
          bufferedBytes += value.byteLength;
          const decision = inspector.feed(value);

          // Fast-path passthrough: flush buffered bytes verbatim and pipe remaining chunks with zero lag
          if (
            decision === 'passthrough' ||
            (decision === 'undecided' && bufferedBytes > MAX_STREAM_PEEK_BYTES)
          ) {
            passedThrough = true;
            this.writeStreamingHeaders(upstreamRes, res, compacted, faultHops, provider);
            for (const buf of bufferedChunks) {
              const ok = await writeChunkWithBackpressure(res, buf);
              if (!ok) {
                await reader.cancel().catch(() => undefined);
                return;
              }
            }
            bufferedChunks.length = 0;
            bufferedBytes = 0;
          }
        }
      } finally {
        reader.releaseLock();
      }

      if (passedThrough) {
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
        return;
      }

      if (abortController.signal.aborted || res.destroyed || res.writableEnded) {
        return;
      }

      inspector.finish();
      const syntheticResponse = inspector.buildSyntheticResponse();
      const virtualCalls =
        syntheticResponse !== null
          ? extractVirtualMmuToolCalls(provider, syntheticResponse)
          : [];

      if (virtualCalls.length === 0) {
        // Stream ended with empty/no virtual calls -> flush buffered bytes verbatim
        this.writeStreamingHeaders(upstreamRes, res, compacted, faultHops, provider);
        for (const buf of bufferedChunks) {
          const ok = await writeChunkWithBackpressure(res, buf);
          if (!ok) break;
        }
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
        return;
      }

      // Mid-flight streaming demand page-fault interception -> resolve locally and re-stream next hop
      faultHops++;
      this.metrics.faultHopsTotal++;
      const resolvedResults = this.executeVirtualToolBatch(
        provider,
        branchId,
        virtualCalls,
        faultHops,
      );
      currentBody = appendVirtualToolResults(
        provider,
        currentBody,
        syntheticResponse,
        resolvedResults,
      );
    }
  }

  private writeStreamingHeaders(
    upstreamRes: Response,
    res: ServerResponse,
    compacted: CompactedContext,
    faultHops: number,
    provider?: ProviderKind,
  ): void {
    const ptHeaders = buildPageTableHeaders(compacted, faultHops);
    const upstreamCt = upstreamRes.headers.get('content-type');
    const defaultCt = !upstreamRes.ok
      ? 'application/json; charset=utf-8'
      : provider === 'ollama'
        ? 'application/x-ndjson; charset=utf-8'
        : 'text/event-stream; charset=utf-8';
    const extra: Record<string, string> = {
      'Content-Type': upstreamCt ?? defaultCt,
      ...ptHeaders,
    };
    if (upstreamRes.ok) {
      extra['Cache-Control'] = 'no-cache, no-transform';
    }
    const outHeaders = collectUpstreamResponseHeaders(upstreamRes.headers, extra);

    res.writeHead(upstreamRes.status, outHeaders);
    if (typeof res.flushHeaders === 'function') {
      res.flushHeaders();
    }
  }

  private async pipeStreamingResponse(
    upstreamRes: Response,
    res: ServerResponse,
    compacted: CompactedContext,
    faultHops: number,
    provider?: ProviderKind,
  ): Promise<void> {
    this.writeStreamingHeaders(upstreamRes, res, compacted, faultHops, provider);

    if (!upstreamRes.body) {
      if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
      return;
    }

    const reader = upstreamRes.body.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (res.destroyed || res.writableEnded) {
          await reader.cancel().catch(() => undefined);
          break;
        }
        if (value && value.byteLength > 0) {
          const ok = await writeChunkWithBackpressure(res, value);
          if (!ok) {
            await reader.cancel().catch(() => undefined);
            break;
          }
        }
      }
    } finally {
      reader.releaseLock();
      if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
    }
  }

  // ── Local Virtual MMU Tool Execution (<2ms) ────────────────────────────────

  private executeVirtualMmuTool(
    call: VirtualMmuToolCall,
    branchId: string,
  ): LocalToolExecution {
    const startMs = performance.now();
    const args = call.args;

    if (call.name === 'mmu_page_fault') {
      const pageId = parseOptionalString(args.page_id ?? args.pageId);
      if (!pageId) {
        const latencyMs = Math.max(0.01, Number((performance.now() - startMs).toFixed(2)));
        return {
          summary: 'missing page_id',
          content: '[PAGETABLE FAULT ERROR] Missing required argument "page_id".',
          tokens: 12,
          latencyMs,
          isError: true,
        };
      }

      const query = parseOptionalString(args.query);
      const startLine = parseOptionalInt(args.start_line ?? args.startLine);
      const endLine = parseOptionalInt(args.end_line ?? args.endLine);
      const maxTokens = parseOptionalInt(args.max_tokens ?? args.maxTokens);

      try {
        const fault = this.mmu.pageFault(pageId, {
          branchId,
          query,
          startLine,
          endLine,
          maxTokens,
          wrapNX: true,
        });

        const header = `[PAGETABLE FAULT RESOLVED | page_id=${fault.pageId} | label=${fault.label} | ring=R${fault.ring}${fault.nxBit ? '|NX' : ''}${fault.tainted ? '|TAINTED' : ''} | lines=${fault.returnedLines[0]}-${fault.returnedLines[1]}/${fault.totalLines} | tokens=${fault.tokens} | latency=${fault.faultLatencyMs}ms${fault.truncated ? ' | truncated=true' : ''}]`;
        return {
          pageId: fault.pageId,
          summary: `page_id=${pageId}${query ? `, query="${query}"` : ''}`,
          content: `${header}\n${fault.content}`,
          tokens: fault.tokens,
          latencyMs: fault.faultLatencyMs,
          isError: false,
        };
      } catch (err) {
        const latencyMs = Math.max(0.01, Number((performance.now() - startMs).toFixed(2)));
        const message = err instanceof Error ? err.message : String(err);
        return {
          pageId,
          summary: `page_id=${pageId} ERROR`,
          content: `[PAGETABLE FAULT ERROR | page_id=${pageId}] ${message}`,
          tokens: 24,
          latencyMs,
          isError: true,
        };
      }
    }

    if (call.name === 'mmu_read_lines') {
      const pageId = parseOptionalString(args.page_id ?? args.pageId);
      const startLine = parseOptionalInt(args.start_line ?? args.startLine) ?? 1;
      const endLine = parseOptionalInt(args.end_line ?? args.endLine) ?? startLine + 79;
      const maxTokens = parseOptionalInt(args.max_tokens ?? args.maxTokens);

      if (!pageId) {
        const latencyMs = Math.max(0.01, Number((performance.now() - startMs).toFixed(2)));
        return {
          summary: 'missing page_id',
          content: '[PAGETABLE READ ERROR] Missing required argument "page_id".',
          tokens: 12,
          latencyMs,
          isError: true,
        };
      }

      try {
        const fault = this.mmu.pageFault(pageId, {
          branchId,
          startLine,
          endLine,
          maxTokens,
          wrapNX: true,
        });
        const header = `[PAGETABLE LINES RESOLVED | page_id=${fault.pageId} | label=${fault.label} | lines=${fault.returnedLines[0]}-${fault.returnedLines[1]}/${fault.totalLines} | tokens=${fault.tokens} | latency=${fault.faultLatencyMs}ms]`;
        return {
          pageId: fault.pageId,
          summary: `page_id=${pageId}, lines=${startLine}-${endLine}`,
          content: `${header}\n${fault.content}`,
          tokens: fault.tokens,
          latencyMs: fault.faultLatencyMs,
          isError: false,
        };
      } catch (err) {
        const latencyMs = Math.max(0.01, Number((performance.now() - startMs).toFixed(2)));
        const message = err instanceof Error ? err.message : String(err);
        return {
          pageId,
          summary: `page_id=${pageId} ERROR`,
          content: `[PAGETABLE READ ERROR | page_id=${pageId}] ${message}`,
          tokens: 24,
          latencyMs,
          isError: true,
        };
      }
    }

    // mmu_search_swap
    const query = parseOptionalString(args.query) ?? '';
    const limit = parseOptionalInt(args.limit) ?? 8;
    const hits = query.length > 0 ? this.mmu.search(query, { branchId, limit, includeSwapped: true }) : [];
    const latencyMs = Math.max(0.01, Number((performance.now() - startMs).toFixed(2)));

    if (hits.length === 0) {
      return {
        summary: `query="${query}" -> 0 hits`,
        content: `[PAGETABLE SEARCH | query="${query}" | hits=0 | latency=${latencyMs}ms]\nNo matching admitted pages found in virtual memory.`,
        tokens: 20,
        latencyMs,
        isError: false,
      };
    }

    const lines = [
      `[PAGETABLE SEARCH | query="${query}" | hits=${hits.length} | latency=${latencyMs}ms]`,
      ...hits.map(
        (hit, i) =>
          `${i + 1}. page_id=${hit.pageId} | label=${hit.label} | status=${hit.status} | ring=R${hit.ring} | tokens=${hit.tokens} | snippet=${hit.snippet}`,
      ),
      'Call mmu_page_fault(page_id="...", query="...") to load exact lines.',
    ];
    const text = lines.join('\n');
    return {
      pageId: hits[0]?.pageId,
      summary: `query="${query}" -> ${hits.length} hits`,
      content: text,
      tokens: Math.ceil(text.length / 4),
      latencyMs,
      isError: false,
    };
  }

  // ── Passthrough Proxy for Unknown / Auxiliary Routes ───────────────────────

  private resolvePassthroughTarget(
    pathname: string,
    req: IncomingMessage,
  ): { provider: ProviderKind; upstreamPath: string } {
    if (pathname.startsWith('/anthropic/')) {
      return { provider: 'anthropic', upstreamPath: stripProviderPrefix('anthropic', pathname) };
    }
    if (pathname.startsWith('/gemini/')) {
      return { provider: 'gemini', upstreamPath: stripProviderPrefix('gemini', pathname) };
    }
    if (pathname.startsWith('/ollama/')) {
      return { provider: 'ollama', upstreamPath: stripProviderPrefix('ollama', pathname) };
    }
    if (pathname.startsWith('/openai/')) {
      return { provider: 'openai', upstreamPath: stripProviderPrefix('openai', pathname) };
    }
    if (pathname.startsWith('/v1beta/')) {
      return { provider: 'gemini', upstreamPath: pathname };
    }
    if (pathname.startsWith('/api/')) {
      return { provider: 'ollama', upstreamPath: pathname };
    }
    if (req.headers['anthropic-version'] !== undefined) {
      return { provider: 'anthropic', upstreamPath: pathname };
    }
    return { provider: 'openai', upstreamPath: pathname };
  }

  private async handlePassthrough(
    parsedUrl: URL,
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    this.metrics.passthroughRequests++;
    const method = (req.method ?? 'GET').toUpperCase();
    const { provider, upstreamPath } = this.resolvePassthroughTarget(parsedUrl.pathname, req);
    const upstreamUrl = buildUpstreamUrl(this.upstreams[provider], upstreamPath, parsedUrl.search);
    const headers = buildForwardHeaders(req);

    const hasBody = method !== 'GET' && method !== 'HEAD';
    const body = hasBody ? await readRequestBody(req) : undefined;

    const upstreamRes = await fetch(upstreamUrl, {
      method,
      headers,
      body: body && body.byteLength > 0 ? new Uint8Array(body) : undefined,
    });

    const responseBuf = Buffer.from(await upstreamRes.arrayBuffer());
    const outHeaders = collectUpstreamResponseHeaders(upstreamRes.headers, {
      'Content-Length': String(responseBuf.byteLength),
    });

    res.writeHead(upstreamRes.status, outHeaders);
    res.end(responseBuf);
  }
}
