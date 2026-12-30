/**
 * Model Context Protocol (MCP) Transports for PageTable MMU:
 * - Stdio newline-delimited JSON-RPC transport (`startMcpStdioServer`) for Claude Code,
 *   Cursor, Codex, OpenClaw, and local IDE agent hosts.
 * - Streamable HTTP transport (`McpHttpServer`) on `POST /mcp` (+ `GET /health`,
 *   `OPTIONS /mcp` CORS, `DELETE /mcp` session teardown) per MCP 2025-03-26.
 *
 * Zero external npm dependencies — uses only Node 22 built-ins.
 */

import { randomUUID } from 'node:crypto';
import http, { type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createInterface } from 'node:readline';
import type { PageTableMMU } from '../core/mmu.js';
import {
  JSON_RPC_ERROR_CODES,
  MCP_LATEST_PROTOCOL_VERSION,
  MCPProtocolHandler,
  type JsonRpcResponse,
} from './protocol.js';

export {
  JSON_RPC_ERROR_CODES,
  MCP_LATEST_PROTOCOL_VERSION,
  MCP_PROMPT_DEFINITIONS,
  MCP_RESOURCE_TEMPLATES,
  MCP_STATIC_RESOURCES,
  MCP_SUPPORTED_PROTOCOL_VERSIONS,
  MCP_TOOL_DEFINITIONS,
  MCPProtocolHandler,
  SERVER_INFO,
  type JsonRpcError,
  type JsonRpcId,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type MCPProtocolHandlerOptions,
  type McpPromptArgument,
  type McpPromptDefinition,
  type McpResourceDefinition,
  type McpResourceTemplate,
  type McpTextContent,
  type McpToolCallResult,
  type McpToolDefinition,
} from './protocol.js';

export interface McpStdioOptions {
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  defaultBranchId?: string;
}

export interface McpStdioHandle {
  close: () => void;
  handler: MCPProtocolHandler;
}

/**
 * Starts a newline-delimited JSON-RPC 2.0 MCP server over stdio streams.
 * Defaults to `process.stdin` and `process.stdout`; accepts custom streams
 * (e.g. `PassThrough`) for embedded integrations and deterministic testing.
 */
export function startMcpStdioServer(
  mmu: PageTableMMU,
  opts: McpStdioOptions = {},
): McpStdioHandle {
  const input = opts.input ?? process.stdin;
  const output = opts.output ?? process.stdout;
  const handler = new MCPProtocolHandler(mmu, {
    defaultBranchId: opts.defaultBranchId,
  });

  let closed = false;
  let rl: ReturnType<typeof createInterface> | null = null;

  const close = (): void => {
    if (closed) return;
    closed = true;
    output.off('error', onOutputError);
    rl?.close();
  };

  const onOutputError = (err: NodeJS.ErrnoException): void => {
    if (
      err.code === 'EPIPE' ||
      err.code === 'ERR_STREAM_DESTROYED' ||
      err.code === 'ERR_STREAM_WRITE_AFTER_END'
    ) {
      close();
      return;
    }
    throw err;
  };

  output.on('error', onOutputError);

  const writeFrame = (payload: JsonRpcResponse | JsonRpcResponse[]): void => {
    if (closed) return;
    if ('writableEnded' in output && output.writableEnded) return;
    if ('destroyed' in output && output.destroyed) return;
    try {
      output.write(`${JSON.stringify(payload)}\n`);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (
        code === 'EPIPE' ||
        code === 'ERR_STREAM_DESTROYED' ||
        code === 'ERR_STREAM_WRITE_AFTER_END'
      ) {
        close();
        return;
      }
      throw err;
    }
  };

  rl = createInterface({
    input,
    crlfDelay: Infinity,
    terminal: false,
  });

  rl.on('line', (line: string) => {
    if (closed) return;
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      // Gracefully ignore blank lines
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      writeFrame({
        jsonrpc: '2.0',
        id: null,
        error: {
          code: JSON_RPC_ERROR_CODES.PARSE_ERROR,
          message: `Parse error: ${detail}`,
        },
      });
      return;
    }

    const response = handler.handleRaw(parsed);
    if (response !== null) {
      writeFrame(response);
    }
  });

  return { close, handler };
}

export interface McpHttpServerOptions {
  port?: number;
  host?: string;
  defaultBranchId?: string;
  corsOrigin?: string;
  maxBodyBytes?: number;
}

const DEFAULT_HTTP_PORT = 7333;
const DEFAULT_HTTP_HOST = '127.0.0.1';
const DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024; // 10 MiB

class PayloadTooLargeError extends Error {
  constructor(limitBytes: number) {
    super(`Request body exceeded maximum allowed size of ${limitBytes} bytes`);
    this.name = 'PayloadTooLargeError';
  }
}

function readRequestBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    req.on('data', (chunk: Buffer | string) => {
      if (settled) return;
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        settled = true;
        reject(new PayloadTooLargeError(maxBytes));
        req.resume();
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function isInitializeRequest(payload: unknown): boolean {
  return (
    typeof payload === 'object' &&
    payload !== null &&
    !Array.isArray(payload) &&
    (payload as Record<string, unknown>).method === 'initialize'
  );
}

/**
 * Streamable HTTP MCP Server (MCP 2025-03-26).
 *
 * Endpoints:
 * - `POST /mcp`    — JSON-RPC 2.0 request/batch/notification transport (JSON or SSE response)
 * - `OPTIONS /mcp` — CORS preflight
 * - `DELETE /mcp`  — Streamable HTTP session termination
 * - `GET /health`  — Liveness + live MMU kernel stats
 */
export class McpHttpServer {
  private readonly mmu: PageTableMMU;
  private readonly handler: MCPProtocolHandler;
  private readonly port: number;
  private readonly host: string;
  private readonly defaultBranchId: string;
  private readonly corsOrigin: string;
  private readonly maxBodyBytes: number;
  private readonly sessions = new Set<string>();
  private server: Server | null = null;
  private boundAddress: { url: string; port: number } | null = null;

  constructor(mmu: PageTableMMU, opts: McpHttpServerOptions = {}) {
    this.mmu = mmu;
    this.port = opts.port ?? DEFAULT_HTTP_PORT;
    this.host = opts.host ?? DEFAULT_HTTP_HOST;
    this.defaultBranchId = opts.defaultBranchId ?? 'main';
    this.corsOrigin = opts.corsOrigin ?? '*';
    this.maxBodyBytes = opts.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    this.handler = new MCPProtocolHandler(mmu, {
      defaultBranchId: this.defaultBranchId,
    });
  }

  public getHandler(): MCPProtocolHandler {
    return this.handler;
  }

  public async start(): Promise<{ url: string; port: number }> {
    if (this.server && this.boundAddress) {
      return this.boundAddress;
    }

    const server = http.createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });

    this.server = server;

    return new Promise((resolve, reject) => {
      const onError = (err: Error): void => {
        server.off('listening', onListening);
        this.server = null;
        this.boundAddress = null;
        reject(err);
      };

      const onListening = (): void => {
        server.off('error', onError);
        const addr = server.address();
        const actualPort =
          addr && typeof addr === 'object' ? (addr as AddressInfo).port : this.port;
        const urlHost = this.host === '0.0.0.0' ? '127.0.0.1' : this.host;
        this.boundAddress = {
          url: `http://${urlHost}:${actualPort}`,
          port: actualPort,
        };
        resolve(this.boundAddress);
      };

      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(this.port, this.host);
    });
  }

  public async stop(): Promise<void> {
    const server = this.server;
    this.server = null;
    this.boundAddress = null;
    this.sessions.clear();

    if (!server) return;

    await new Promise<void>((resolve, reject) => {
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      server.close((err) => {
        if (err) {
          reject(err);
          return;
        }
        resolve();
      });
    });
  }

  private applyCorsHeaders(res: ServerResponse): void {
    res.setHeader('Access-Control-Allow-Origin', this.corsOrigin);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Authorization',
    );
    res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id, MCP-Protocol-Version');
  }

  private sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
    const json = JSON.stringify(body);
    res.statusCode = statusCode;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Length', Buffer.byteLength(json, 'utf8'));
    res.end(json);
  }

  private async handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    this.applyCorsHeaders(res);

    const method = (req.method ?? 'GET').toUpperCase();
    let pathname = '/';
    try {
      pathname = new URL(req.url ?? '/', 'http://localhost').pathname;
    } catch {
      this.sendJson(res, 400, { error: 'Malformed request URL' });
      return;
    }

    if (method === 'OPTIONS') {
      res.statusCode = 204;
      res.end();
      return;
    }

    if (method === 'GET' && pathname === '/health') {
      this.sendJson(res, 200, {
        ok: true,
        service: 'pagetable-mcp',
        protocolVersion: MCP_LATEST_PROTOCOL_VERSION,
        stats: this.mmu.getStats(this.defaultBranchId),
      });
      return;
    }

    if (pathname === '/mcp' || pathname === '/mcp/') {
      if (method === 'DELETE') {
        const sessionHeader = req.headers['mcp-session-id'];
        if (typeof sessionHeader === 'string') {
          this.sessions.delete(sessionHeader);
        }
        res.statusCode = 204;
        res.end();
        return;
      }

      if (method === 'GET') {
        res.setHeader('Allow', 'POST, DELETE, OPTIONS');
        this.sendJson(res, 405, {
          error: 'Method Not Allowed: use POST /mcp for JSON-RPC Streamable HTTP messages',
        });
        return;
      }

      if (method !== 'POST') {
        res.setHeader('Allow', 'POST, DELETE, OPTIONS');
        this.sendJson(res, 405, { error: `Method ${method} Not Allowed` });
        return;
      }

      await this.handleMcpPost(req, res);
      return;
    }

    this.sendJson(res, 404, { error: 'Not Found' });
  }

  private async handleMcpPost(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let rawBody: string;
    try {
      rawBody = await readRequestBody(req, this.maxBodyBytes);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        this.sendJson(res, 413, {
          jsonrpc: '2.0',
          id: null,
          error: {
            code: JSON_RPC_ERROR_CODES.INVALID_REQUEST,
            message: err.message,
          },
        });
        return;
      }
      const message = err instanceof Error ? err.message : String(err);
      this.sendJson(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: JSON_RPC_ERROR_CODES.PARSE_ERROR,
          message: `Failed to read request body: ${message}`,
        },
      });
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      this.sendJson(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: JSON_RPC_ERROR_CODES.PARSE_ERROR,
          message: `Parse error: ${detail}`,
        },
      });
      return;
    }

    const response = this.handler.handleRaw(parsed);

    res.setHeader('MCP-Protocol-Version', this.handler.getNegotiatedProtocolVersion());

    if (response === null) {
      // MCP 2025-03-26 Streamable HTTP: pure notifications return 202 Accepted
      res.statusCode = 202;
      res.end();
      return;
    }

    if (
      isInitializeRequest(parsed) &&
      !Array.isArray(response) &&
      response.error === undefined
    ) {
      const sessionId = randomUUID();
      this.sessions.add(sessionId);
      res.setHeader('Mcp-Session-Id', sessionId);
    }

    const acceptHeader = (req.headers.accept ?? '').toLowerCase();
    const wantsSseOnly =
      acceptHeader.includes('text/event-stream') &&
      !acceptHeader.includes('application/json') &&
      !acceptHeader.includes('*/*');

    if (wantsSseOnly) {
      const ssePayload = `event: message\ndata: ${JSON.stringify(response)}\n\n`;
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-transform');
      res.end(ssePayload);
      return;
    }

    this.sendJson(res, 200, response);
  }
}
