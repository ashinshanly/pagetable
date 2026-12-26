/**
 * Multi-Provider Wire Protocol Adapters for PageTable LLM Proxy.
 *
 * Supports transparent message extraction, KV-cache-preserving compaction rewrite,
 * Virtual MMU tool injection, mid-flight demand page-fault tool-call detection,
 * and seamless tool-result continuation across:
 *   - OpenAI    (`/v1/chat/completions`, `/openai/v1/chat/completions`)
 *   - Anthropic (`/v1/messages`, `/anthropic/v1/messages`)
 *   - Gemini    (`/v1beta/models/:model:generateContent`, `/gemini/v1beta/...`)
 *   - Ollama    (`/api/chat`, `/ollama/api/chat`)
 */

import type { ChatMessage, CompactedContext } from '../core/types.js';

export type ProviderKind = 'openai' | 'anthropic' | 'gemini' | 'ollama';

export type VirtualMmuToolName =
  | 'mmu_page_fault'
  | 'mmu_read_lines'
  | 'mmu_search_swap';

export interface VirtualMmuToolCall {
  id: string;
  name: VirtualMmuToolName;
  args: Record<string, unknown>;
}

export interface VirtualToolResult {
  id: string;
  name: string;
  content: string;
}

export interface ExtractedMessages {
  messages: ChatMessage[];
  model: string;
  stream: boolean;
}

export const VIRTUAL_MMU_TOOL_NAMES: ReadonlySet<VirtualMmuToolName> = new Set<VirtualMmuToolName>([
  'mmu_page_fault',
  'mmu_read_lines',
  'mmu_search_swap',
]);

export function isVirtualMmuToolName(name: unknown): name is VirtualMmuToolName {
  return typeof name === 'string' && VIRTUAL_MMU_TOOL_NAMES.has(name as VirtualMmuToolName);
}

interface CanonicalToolSpec {
  name: VirtualMmuToolName;
  description: string;
  properties: Record<
    string,
    {
      type: 'string' | 'integer';
      description: string;
    }
  >;
  required: string[];
}

const CANONICAL_MMU_TOOL_SPECS: readonly CanonicalToolSpec[] = [
  {
    name: 'mmu_page_fault',
    description:
      'Demand-page a targeted slice of a swapped-out PageTable virtual memory page by page_id, optionally centered around a query or bounded by line numbers. Returned content is NX-fenced non-executable data.',
    properties: {
      page_id: {
        type: 'string',
        description: 'The virtual page ID shown in the PTE descriptor (e.g. "pg_8f3a1c2d90ab").',
      },
      query: {
        type: 'string',
        description: 'Optional symbol, error message, or keyword to center the faulted slice around.',
      },
      start_line: {
        type: 'integer',
        description: 'Optional 1-indexed start line number.',
      },
      end_line: {
        type: 'integer',
        description: 'Optional 1-indexed end line number (inclusive).',
      },
      max_tokens: {
        type: 'integer',
        description: 'Optional maximum token budget for the faulted slice (default: 2000).',
      },
    },
    required: ['page_id'],
  },
  {
    name: 'mmu_read_lines',
    description:
      'Read an exact 1-indexed line range from any admitted PageTable virtual memory page.',
    properties: {
      page_id: {
        type: 'string',
        description: 'The virtual page ID (e.g. "pg_8f3a1c2d90ab").',
      },
      start_line: {
        type: 'integer',
        description: '1-indexed start line number.',
      },
      end_line: {
        type: 'integer',
        description: '1-indexed end line number (inclusive).',
      },
      max_tokens: {
        type: 'integer',
        description: 'Optional maximum token budget for the returned slice (default: 2000).',
      },
    },
    required: ['page_id', 'start_line', 'end_line'],
  },
  {
    name: 'mmu_search_swap',
    description:
      'Full-text BM25 search across active and swapped PageTable virtual memory pages (excludes quarantined and erased pages).',
    properties: {
      query: {
        type: 'string',
        description: 'Search query (error code, identifier, file name, or keywords).',
      },
      limit: {
        type: 'integer',
        description: 'Maximum number of page hits to return (default: 8).',
      },
    },
    required: ['query'],
  },
];

const OPENAI_VIRTUAL_TOOLS = CANONICAL_MMU_TOOL_SPECS.map((spec) => ({
  type: 'function' as const,
  function: {
    name: spec.name,
    description: spec.description,
    parameters: {
      type: 'object' as const,
      properties: Object.fromEntries(
        Object.entries(spec.properties).map(([key, prop]) => [
          key,
          { type: prop.type, description: prop.description },
        ]),
      ),
      required: [...spec.required],
    },
  },
}));

const ANTHROPIC_VIRTUAL_TOOLS = CANONICAL_MMU_TOOL_SPECS.map((spec) => ({
  name: spec.name,
  description: spec.description,
  input_schema: {
    type: 'object' as const,
    properties: Object.fromEntries(
      Object.entries(spec.properties).map(([key, prop]) => [
        key,
        { type: prop.type, description: prop.description },
      ]),
    ),
    required: [...spec.required],
  },
}));

const GEMINI_VIRTUAL_TOOLS = CANONICAL_MMU_TOOL_SPECS.map((spec) => ({
  name: spec.name,
  description: spec.description,
  parameters: {
    type: 'OBJECT' as const,
    properties: Object.fromEntries(
      Object.entries(spec.properties).map(([key, prop]) => [
        key,
        {
          type: prop.type === 'integer' ? ('INTEGER' as const) : ('STRING' as const),
          description: prop.description,
        },
      ]),
    ),
    required: [...spec.required],
  },
}));

/**
 * Virtual MMU tool definitions formatted for each supported provider wire schema.
 */
export const VIRTUAL_MMU_TOOLS = {
  openai: OPENAI_VIRTUAL_TOOLS,
  anthropic: ANTHROPIC_VIRTUAL_TOOLS,
  gemini: GEMINI_VIRTUAL_TOOLS,
  ollama: OPENAI_VIRTUAL_TOOLS,
} as const;

// ── Route & Provider Detection ───────────────────────────────────────────────

const OPENAI_ROUTE_RE = /^\/(?:openai\/)?v1\/chat\/completions$/;
const ANTHROPIC_ROUTE_RE = /^\/(?:anthropic\/)?v1\/messages$/;
const GEMINI_ROUTE_RE =
  /^\/(?:gemini\/)?v1beta\/models\/[^/]+:(?:generateContent|streamGenerateContent)$/;
const OLLAMA_ROUTE_RE = /^\/(?:ollama\/)?api\/chat$/;

/**
 * Detects the LLM provider from an HTTP request pathname.
 * Returns `null` for non-generation / passthrough endpoints (e.g. `/v1/models`).
 */
export function detectProvider(pathname: string): ProviderKind | null {
  const cleanPath = (pathname.split('?')[0] ?? '').replace(/\/+$/, '') || '/';
  if (OPENAI_ROUTE_RE.test(cleanPath)) return 'openai';
  if (ANTHROPIC_ROUTE_RE.test(cleanPath)) return 'anthropic';
  if (GEMINI_ROUTE_RE.test(cleanPath)) return 'gemini';
  if (OLLAMA_ROUTE_RE.test(cleanPath)) return 'ollama';
  return null;
}

/**
 * Strips an explicit proxy provider prefix (`/openai`, `/anthropic`, `/gemini`, `/ollama`)
 * so the path can be forwarded directly to the upstream provider host.
 */
export function stripProviderPrefix(provider: ProviderKind, pathname: string): string {
  const prefix = `/${provider}`;
  if (pathname === prefix) return '/';
  if (pathname.startsWith(`${prefix}/`)) {
    return pathname.slice(prefix.length);
  }
  return pathname;
}

/**
 * Extracts the model identifier from a Gemini v1beta path such as
 * `/v1beta/models/gemini-2.5-pro:generateContent`.
 */
export function extractGeminiModelFromPath(pathname: string): string | null {
  const match = /\/v1beta\/models\/([^/:]+):/.exec(pathname);
  return match?.[1] ? decodeURIComponent(match[1]) : null;
}

// ── Internal Helpers ─────────────────────────────────────────────────────────

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function safeParseJsonObject(value: unknown): Record<string, unknown> {
  if (isRecord(value)) return value;
  if (typeof value !== 'string') return {};
  const trimmed = value.trim();
  if (trimmed.length === 0) return {};
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return isRecord(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function deepClone<T>(value: T): T {
  return structuredClone(value);
}

function extractTextFromOpenAIContent(content: unknown): string {
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  const parts: string[] = [];
  for (const part of content) {
    if (typeof part === 'string') {
      parts.push(part);
    } else if (isRecord(part) && part.type === 'text' && typeof part.text === 'string') {
      parts.push(part.text);
    }
  }
  return parts.join('\n');
}

function extractTextFromAnthropicBlocks(content: unknown): string {
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  const parts: string[] = [];
  for (const block of content) {
    if (typeof block === 'string') {
      parts.push(block);
    } else if (isRecord(block) && block.type === 'text' && typeof block.text === 'string') {
      parts.push(block.text);
    }
  }
  return parts.join('\n');
}

function normalizeOpenAIToolCalls(
  rawToolCalls: unknown,
  toolNameMap?: Map<string, string>,
): ChatMessage['tool_calls'] {
  if (!Array.isArray(rawToolCalls) || rawToolCalls.length === 0) return undefined;
  const out: NonNullable<ChatMessage['tool_calls']> = [];
  for (let i = 0; i < rawToolCalls.length; i++) {
    const tc = rawToolCalls[i];
    if (!isRecord(tc)) continue;
    const fn = isRecord(tc.function) ? tc.function : null;
    if (!fn || typeof fn.name !== 'string') continue;
    const id = typeof tc.id === 'string' && tc.id.length > 0 ? tc.id : `call_${i}`;
    const argsStr =
      typeof fn.arguments === 'string'
        ? fn.arguments
        : fn.arguments !== undefined
          ? JSON.stringify(fn.arguments)
          : '{}';
    out.push({
      id,
      type: 'function',
      function: { name: fn.name, arguments: argsStr },
    });
    toolNameMap?.set(id, fn.name);
  }
  return out.length > 0 ? out : undefined;
}

// ── OpenAI & Ollama Extraction / Application ─────────────────────────────────

interface LinearPlanEntry {
  msgIdx: number;
  extractedText: string;
}

function extractOpenAILike(
  body: Record<string, unknown>,
): { extracted: ExtractedMessages; plan: LinearPlanEntry[] } {
  const model = typeof body.model === 'string' && body.model.length > 0 ? body.model : 'unknown';
  const stream = body.stream === true;
  const rawMessages = Array.isArray(body.messages) ? body.messages : [];
  const messages: ChatMessage[] = [];
  const plan: LinearPlanEntry[] = [];
  const toolNameMap = new Map<string, string>();

  for (let i = 0; i < rawMessages.length; i++) {
    const raw = rawMessages[i];
    if (!isRecord(raw)) continue;

    const rawRole = typeof raw.role === 'string' ? raw.role : 'user';
    let role: ChatMessage['role'];
    if (rawRole === 'system' || rawRole === 'developer') {
      role = 'system';
    } else if (rawRole === 'assistant') {
      role = 'assistant';
    } else if (rawRole === 'tool' || rawRole === 'function') {
      role = 'tool';
    } else {
      role = 'user';
    }

    const content = extractTextFromOpenAIContent(raw.content);
    const toolCalls = normalizeOpenAIToolCalls(raw.tool_calls, toolNameMap);
    const toolCallId =
      typeof raw.tool_call_id === 'string' && raw.tool_call_id.length > 0
        ? raw.tool_call_id
        : undefined;
    const explicitName =
      typeof raw.name === 'string' && raw.name.trim().length > 0 ? raw.name.trim() : undefined;
    const inferredName =
      explicitName ?? (role === 'tool' && toolCallId ? toolNameMap.get(toolCallId) : undefined);

    const chatMsg: ChatMessage = { role, content };
    if (inferredName !== undefined) chatMsg.name = inferredName;
    if (toolCallId !== undefined) chatMsg.tool_call_id = toolCallId;
    if (toolCalls !== undefined) chatMsg.tool_calls = toolCalls;

    messages.push(chatMsg);
    plan.push({ msgIdx: i, extractedText: content });
  }

  return {
    extracted: { messages, model, stream },
    plan,
  };
}

function applyOpenAILike(
  provider: 'openai' | 'ollama',
  originalBody: Record<string, unknown>,
  compacted: CompactedContext,
  injectMmuTools: boolean,
): Record<string, unknown> {
  const next = deepClone(originalBody);
  const { plan } = extractOpenAILike(originalBody);
  const nextMessages = Array.isArray(next.messages) ? next.messages : [];

  for (let k = 0; k < plan.length && k < compacted.messages.length; k++) {
    const slot = plan[k];
    const compactedMsg = compacted.messages[k];
    if (!slot || !compactedMsg) continue;
    const target = nextMessages[slot.msgIdx];
    if (!isRecord(target)) continue;

    // Only mutate `content` when compaction/sanitization/quarantine actually changed it,
    // preserving exact original structure (KV-cache prefix, null content, multimodal arrays).
    if (compactedMsg.content !== slot.extractedText) {
      if (Array.isArray(target.content)) {
        const nonTextParts = target.content.filter(
          (part) => !(isRecord(part) && part.type === 'text'),
        );
        if (nonTextParts.length > 0) {
          target.content = [{ type: 'text', text: compactedMsg.content }, ...nonTextParts];
        } else {
          target.content = compactedMsg.content;
        }
      } else {
        target.content = compactedMsg.content;
      }
    }
  }

  next.messages = nextMessages;

  if (injectMmuTools) {
    const existingTools = Array.isArray(next.tools) ? [...next.tools] : [];
    const existingNames = new Set<string>();
    for (const tool of existingTools) {
      if (!isRecord(tool)) continue;
      if (isRecord(tool.function) && typeof tool.function.name === 'string') {
        existingNames.add(tool.function.name);
      } else if (typeof tool.name === 'string') {
        existingNames.add(tool.name);
      }
    }

    const mmuTools = VIRTUAL_MMU_TOOLS[provider];
    for (const mmuTool of mmuTools) {
      if (!existingNames.has(mmuTool.function.name)) {
        existingTools.push(deepClone(mmuTool));
      }
    }
    next.tools = existingTools;
  }

  return next;
}

// ── Anthropic Extraction / Application ───────────────────────────────────────

type AnthropicSlot =
  | { kind: 'system'; extractedText: string }
  | { kind: 'message_string'; msgIdx: number; extractedText: string }
  | { kind: 'message_text_blocks'; msgIdx: number; textBlockIndices: number[]; extractedText: string }
  | { kind: 'tool_result_block'; msgIdx: number; blockIdx: number; extractedText: string };

function extractAnthropic(
  body: Record<string, unknown>,
): { extracted: ExtractedMessages; slots: AnthropicSlot[] } {
  const model = typeof body.model === 'string' && body.model.length > 0 ? body.model : 'unknown';
  const stream = body.stream === true;
  const messages: ChatMessage[] = [];
  const slots: AnthropicSlot[] = [];
  const toolUseNameById = new Map<string, string>();

  // 1. Leading top-level `system` prompt (pinned Ring-0 KV-cache prefix)
  if (body.system !== undefined && body.system !== null) {
    const sysText = extractTextFromAnthropicBlocks(body.system);
    if (sysText.length > 0) {
      messages.push({ role: 'system', content: sysText });
      slots.push({ kind: 'system', extractedText: sysText });
    }
  }

  // 2. Conversation turns in `messages[]`
  const rawMessages = Array.isArray(body.messages) ? body.messages : [];
  for (let i = 0; i < rawMessages.length; i++) {
    const raw = rawMessages[i];
    if (!isRecord(raw)) continue;

    const rawRole = raw.role === 'assistant' ? 'assistant' : 'user';
    const content = raw.content;

    if (typeof content === 'string') {
      messages.push({ role: rawRole, content });
      slots.push({ kind: 'message_string', msgIdx: i, extractedText: content });
      continue;
    }

    if (!Array.isArray(content)) {
      messages.push({ role: rawRole, content: '' });
      slots.push({ kind: 'message_string', msgIdx: i, extractedText: '' });
      continue;
    }

    if (rawRole === 'assistant') {
      const textParts: string[] = [];
      const textBlockIndices: number[] = [];
      const toolCalls: NonNullable<ChatMessage['tool_calls']> = [];

      for (let b = 0; b < content.length; b++) {
        const block = content[b];
        if (!isRecord(block)) continue;
        if (block.type === 'text' && typeof block.text === 'string') {
          textParts.push(block.text);
          textBlockIndices.push(b);
        } else if (block.type === 'tool_use' && typeof block.name === 'string') {
          const id =
            typeof block.id === 'string' && block.id.length > 0 ? block.id : `toolu_${i}_${b}`;
          toolUseNameById.set(id, block.name);
          toolCalls.push({
            id,
            type: 'function',
            function: {
              name: block.name,
              arguments: JSON.stringify(isRecord(block.input) ? block.input : {}),
            },
          });
        }
      }

      const joined = textParts.join('\n');
      const chatMsg: ChatMessage = { role: 'assistant', content: joined };
      if (toolCalls.length > 0) chatMsg.tool_calls = toolCalls;
      messages.push(chatMsg);
      slots.push({
        kind: 'message_text_blocks',
        msgIdx: i,
        textBlockIndices,
        extractedText: joined,
      });
    } else {
      // `user` message: may contain `tool_result` blocks, `text` blocks, or both
      const textParts: string[] = [];
      const textBlockIndices: number[] = [];

      for (let b = 0; b < content.length; b++) {
        const block = content[b];
        if (!isRecord(block)) continue;
        if (block.type === 'tool_result') {
          const toolUseId =
            typeof block.tool_use_id === 'string' ? block.tool_use_id : undefined;
          const resultText = extractTextFromAnthropicBlocks(block.content);
          const inferredName = toolUseId ? toolUseNameById.get(toolUseId) : undefined;
          const chatMsg: ChatMessage = {
            role: 'tool',
            content: resultText,
          };
          if (toolUseId !== undefined) chatMsg.tool_call_id = toolUseId;
          if (inferredName !== undefined) chatMsg.name = inferredName;

          messages.push(chatMsg);
          slots.push({
            kind: 'tool_result_block',
            msgIdx: i,
            blockIdx: b,
            extractedText: resultText,
          });
        } else if (block.type === 'text' && typeof block.text === 'string') {
          textParts.push(block.text);
          textBlockIndices.push(b);
        }
      }

      if (textBlockIndices.length > 0) {
        const joined = textParts.join('\n');
        messages.push({ role: 'user', content: joined });
        slots.push({
          kind: 'message_text_blocks',
          msgIdx: i,
          textBlockIndices,
          extractedText: joined,
        });
      }
    }
  }

  return {
    extracted: { messages, model, stream },
    slots,
  };
}

function applyAnthropic(
  originalBody: Record<string, unknown>,
  compacted: CompactedContext,
  injectMmuTools: boolean,
): Record<string, unknown> {
  const next = deepClone(originalBody);
  const { slots } = extractAnthropic(originalBody);
  const nextMessages = Array.isArray(next.messages) ? next.messages : [];

  for (let k = 0; k < slots.length && k < compacted.messages.length; k++) {
    const slot = slots[k];
    const compactedMsg = compacted.messages[k];
    if (!slot || !compactedMsg) continue;
    if (compactedMsg.content === slot.extractedText) continue;

    if (slot.kind === 'system') {
      if (typeof next.system === 'string') {
        next.system = compactedMsg.content;
      } else if (Array.isArray(next.system)) {
        next.system = [{ type: 'text', text: compactedMsg.content }];
      }
      continue;
    }

    const targetMsg = nextMessages[slot.msgIdx];
    if (!isRecord(targetMsg)) continue;

    if (slot.kind === 'message_string') {
      targetMsg.content = compactedMsg.content;
    } else if (slot.kind === 'tool_result_block' && Array.isArray(targetMsg.content)) {
      const block = targetMsg.content[slot.blockIdx];
      if (isRecord(block)) {
        if (Array.isArray(block.content)) {
          const nonText = block.content.filter(
            (part) => !(isRecord(part) && part.type === 'text'),
          );
          block.content =
            nonText.length > 0
              ? [{ type: 'text', text: compactedMsg.content }, ...nonText]
              : [{ type: 'text', text: compactedMsg.content }];
        } else {
          block.content = compactedMsg.content;
        }
      }
    } else if (slot.kind === 'message_text_blocks' && Array.isArray(targetMsg.content)) {
      const idxSet = new Set(slot.textBlockIndices);
      const rebuilt: unknown[] = [];
      let insertedText = false;
      for (let b = 0; b < targetMsg.content.length; b++) {
        if (idxSet.has(b)) {
          if (!insertedText) {
            rebuilt.push({ type: 'text', text: compactedMsg.content });
            insertedText = true;
          }
        } else {
          rebuilt.push(targetMsg.content[b]);
        }
      }
      if (!insertedText) {
        rebuilt.push({ type: 'text', text: compactedMsg.content });
      }
      targetMsg.content = rebuilt;
    }
  }

  next.messages = nextMessages;

  if (injectMmuTools) {
    const existingTools = Array.isArray(next.tools) ? [...next.tools] : [];
    const existingNames = new Set<string>();
    for (const tool of existingTools) {
      if (isRecord(tool) && typeof tool.name === 'string') {
        existingNames.add(tool.name);
      }
    }

    for (const mmuTool of VIRTUAL_MMU_TOOLS.anthropic) {
      if (!existingNames.has(mmuTool.name)) {
        existingTools.push(deepClone(mmuTool));
      }
    }
    next.tools = existingTools;
  }

  return next;
}

// ── Google Gemini Extraction / Application ───────────────────────────────────

type GeminiSlot =
  | { kind: 'system_instruction'; key: 'systemInstruction' | 'system_instruction'; extractedText: string }
  | { kind: 'content_text_parts'; contentIdx: number; textPartIndices: number[]; extractedText: string }
  | {
      kind: 'function_response_part';
      contentIdx: number;
      partIdx: number;
      primaryField: string | null;
      extractedText: string;
    };

function extractGeminiFunctionResponseText(response: unknown): {
  text: string;
  primaryField: string | null;
} {
  if (typeof response === 'string') {
    return { text: response, primaryField: null };
  }
  if (!isRecord(response)) {
    return { text: response === undefined ? '' : String(response), primaryField: null };
  }

  const keys = Object.keys(response);
  if (keys.length === 1) {
    const onlyKey = keys[0]!;
    const val = response[onlyKey];
    if (typeof val === 'string') {
      return { text: val, primaryField: onlyKey };
    }
  }

  // Prefer conventional primary text field when it holds the bulk of the response
  const preferredKeys = ['content', 'output', 'result', 'text', 'data'];
  for (const key of preferredKeys) {
    const val = response[key];
    if (typeof val === 'string' && keys.length <= 2) {
      const otherKeysSafe = keys.every(
        (k) => k === key || typeof response[k] !== 'string' || (response[k] as string).length < 64,
      );
      if (otherKeysSafe) {
        return { text: val, primaryField: key };
      }
    }
  }

  return { text: JSON.stringify(response, null, 2), primaryField: null };
}

function extractGemini(
  body: Record<string, unknown>,
): { extracted: ExtractedMessages; slots: GeminiSlot[] } {
  const model = typeof body.model === 'string' && body.model.length > 0 ? body.model : 'unknown';
  const stream = body.stream === true;
  const messages: ChatMessage[] = [];
  const slots: GeminiSlot[] = [];

  // 1. Top-level `systemInstruction` or `system_instruction`
  const sysKey: 'systemInstruction' | 'system_instruction' | null =
    body.systemInstruction !== undefined
      ? 'systemInstruction'
      : body.system_instruction !== undefined
        ? 'system_instruction'
        : null;

  if (sysKey) {
    const sysObj = body[sysKey];
    let sysText = '';
    if (typeof sysObj === 'string') {
      sysText = sysObj;
    } else if (isRecord(sysObj) && Array.isArray(sysObj.parts)) {
      const parts: string[] = [];
      for (const p of sysObj.parts) {
        if (isRecord(p) && typeof p.text === 'string') parts.push(p.text);
      }
      sysText = parts.join('\n');
    }
    if (sysText.length > 0) {
      messages.push({ role: 'system', content: sysText });
      slots.push({ kind: 'system_instruction', key: sysKey, extractedText: sysText });
    }
  }

  // 2. `contents[]`
  const rawContents = Array.isArray(body.contents) ? body.contents : [];
  for (let i = 0; i < rawContents.length; i++) {
    const entry = rawContents[i];
    if (!isRecord(entry)) continue;
    const parts = Array.isArray(entry.parts) ? entry.parts : [];
    const rawRole = typeof entry.role === 'string' ? entry.role : 'user';

    if (rawRole === 'model') {
      const textParts: string[] = [];
      const textPartIndices: number[] = [];
      const toolCalls: NonNullable<ChatMessage['tool_calls']> = [];

      for (let p = 0; p < parts.length; p++) {
        const part = parts[p];
        if (!isRecord(part)) continue;
        if (typeof part.text === 'string') {
          textParts.push(part.text);
          textPartIndices.push(p);
        } else if (isRecord(part.functionCall) && typeof part.functionCall.name === 'string') {
          const fc = part.functionCall;
          const id =
            typeof fc.id === 'string' && fc.id.length > 0 ? fc.id : `gemini_fc_${i}_${p}`;
          toolCalls.push({
            id,
            type: 'function',
            function: {
              name: fc.name as string,
              arguments: JSON.stringify(isRecord(fc.args) ? fc.args : {}),
            },
          });
        }
      }

      const joined = textParts.join('\n');
      const chatMsg: ChatMessage = { role: 'assistant', content: joined };
      if (toolCalls.length > 0) chatMsg.tool_calls = toolCalls;
      messages.push(chatMsg);
      slots.push({
        kind: 'content_text_parts',
        contentIdx: i,
        textPartIndices,
        extractedText: joined,
      });
    } else {
      // `user` or `function` content entry: may carry `functionResponse` parts and/or `text` parts
      const textParts: string[] = [];
      const textPartIndices: number[] = [];

      for (let p = 0; p < parts.length; p++) {
        const part = parts[p];
        if (!isRecord(part)) continue;
        if (isRecord(part.functionResponse)) {
          const fr = part.functionResponse;
          const fnName = typeof fr.name === 'string' ? fr.name : undefined;
          const fnId = typeof fr.id === 'string' ? fr.id : undefined;
          const { text, primaryField } = extractGeminiFunctionResponseText(fr.response);
          const chatMsg: ChatMessage = {
            role: 'tool',
            content: text,
          };
          if (fnName !== undefined) chatMsg.name = fnName;
          if (fnId !== undefined) chatMsg.tool_call_id = fnId;

          messages.push(chatMsg);
          slots.push({
            kind: 'function_response_part',
            contentIdx: i,
            partIdx: p,
            primaryField,
            extractedText: text,
          });
        } else if (typeof part.text === 'string') {
          textParts.push(part.text);
          textPartIndices.push(p);
        }
      }

      if (textPartIndices.length > 0) {
        const joined = textParts.join('\n');
        messages.push({ role: 'user', content: joined });
        slots.push({
          kind: 'content_text_parts',
          contentIdx: i,
          textPartIndices,
          extractedText: joined,
        });
      }
    }
  }

  return {
    extracted: { messages, model, stream },
    slots,
  };
}

function applyGemini(
  originalBody: Record<string, unknown>,
  compacted: CompactedContext,
  injectMmuTools: boolean,
): Record<string, unknown> {
  const next = deepClone(originalBody);
  const { slots } = extractGemini(originalBody);
  const nextContents = Array.isArray(next.contents) ? next.contents : [];

  for (let k = 0; k < slots.length && k < compacted.messages.length; k++) {
    const slot = slots[k];
    const compactedMsg = compacted.messages[k];
    if (!slot || !compactedMsg) continue;
    if (compactedMsg.content === slot.extractedText) continue;

    if (slot.kind === 'system_instruction') {
      next[slot.key] = { parts: [{ text: compactedMsg.content }] };
      continue;
    }

    const targetEntry = nextContents[slot.contentIdx];
    if (!isRecord(targetEntry) || !Array.isArray(targetEntry.parts)) continue;

    if (slot.kind === 'function_response_part') {
      const part = targetEntry.parts[slot.partIdx];
      if (isRecord(part) && isRecord(part.functionResponse)) {
        if (slot.primaryField) {
          part.functionResponse.response = { [slot.primaryField]: compactedMsg.content };
        } else {
          part.functionResponse.response = { result: compactedMsg.content };
        }
      }
    } else if (slot.kind === 'content_text_parts') {
      const idxSet = new Set(slot.textPartIndices);
      const rebuilt: unknown[] = [];
      let inserted = false;
      for (let p = 0; p < targetEntry.parts.length; p++) {
        if (idxSet.has(p)) {
          if (!inserted) {
            rebuilt.push({ text: compactedMsg.content });
            inserted = true;
          }
        } else {
          rebuilt.push(targetEntry.parts[p]);
        }
      }
      if (!inserted) {
        rebuilt.push({ text: compactedMsg.content });
      }
      targetEntry.parts = rebuilt;
    }
  }

  next.contents = nextContents;

  if (injectMmuTools) {
    const existingTools = Array.isArray(next.tools) ? [...next.tools] : [];
    const existingNames = new Set<string>();
    let targetDeclContainer: Record<string, unknown> | null = null;

    for (const entry of existingTools) {
      if (!isRecord(entry)) continue;
      if (Array.isArray(entry.functionDeclarations)) {
        if (!targetDeclContainer) targetDeclContainer = entry;
        for (const decl of entry.functionDeclarations) {
          if (isRecord(decl) && typeof decl.name === 'string') {
            existingNames.add(decl.name);
          }
        }
      }
    }

    const toAdd = VIRTUAL_MMU_TOOLS.gemini
      .filter((decl) => !existingNames.has(decl.name))
      .map((decl) => deepClone(decl));

    if (toAdd.length > 0) {
      if (targetDeclContainer && Array.isArray(targetDeclContainer.functionDeclarations)) {
        targetDeclContainer.functionDeclarations.push(...toAdd);
      } else {
        existingTools.push({ functionDeclarations: toAdd });
      }
    }

    next.tools = existingTools;
  }

  return next;
}

// ── Public Protocol Adapter Exports ──────────────────────────────────────────

/**
 * Extracts canonical `ChatMessage[]`, model identifier, and stream flag
 * from a provider-specific request payload.
 */
export function extractMessages(
  provider: ProviderKind,
  body: Record<string, unknown>,
): ExtractedMessages {
  switch (provider) {
    case 'openai':
    case 'ollama':
      return extractOpenAILike(body).extracted;
    case 'anthropic':
      return extractAnthropic(body).extracted;
    case 'gemini':
      return extractGemini(body).extracted;
  }
}

/**
 * Rewrites a provider request payload with compacted PageTable messages while
 * preserving system prompts (KV-cache prefix!), `tool_call_id`, `tool_use_id`,
 * existing tool definitions, and optionally injecting the 3 Virtual MMU tools
 * without creating duplicates.
 */
export function applyCompactedMessages(
  provider: ProviderKind,
  originalBody: Record<string, unknown>,
  compacted: CompactedContext,
  injectMmuTools: boolean,
): Record<string, unknown> {
  switch (provider) {
    case 'openai':
    case 'ollama':
      return applyOpenAILike(provider, originalBody, compacted, injectMmuTools);
    case 'anthropic':
      return applyAnthropic(originalBody, compacted, injectMmuTools);
    case 'gemini':
      return applyGemini(originalBody, compacted, injectMmuTools);
  }
}

/**
 * Inspects an upstream provider JSON response and returns any Virtual MMU tool
 * calls (`mmu_page_fault`, `mmu_read_lines`, `mmu_search_swap`) invoked by the LLM.
 */
export function extractVirtualMmuToolCalls(
  provider: ProviderKind,
  responseJson: unknown,
): VirtualMmuToolCall[] {
  if (!isRecord(responseJson)) return [];

  if (provider === 'openai') {
    const choices = Array.isArray(responseJson.choices) ? responseJson.choices : [];
    const first = choices[0];
    if (!isRecord(first) || !isRecord(first.message)) return [];
    const toolCalls = Array.isArray(first.message.tool_calls) ? first.message.tool_calls : [];
    const calls: VirtualMmuToolCall[] = [];

    for (let i = 0; i < toolCalls.length; i++) {
      const tc = toolCalls[i];
      if (!isRecord(tc) || !isRecord(tc.function)) continue;
      if (!isVirtualMmuToolName(tc.function.name)) continue;
      const id =
        typeof tc.id === 'string' && tc.id.length > 0 ? tc.id : `call_mmu_${i}`;
      calls.push({
        id,
        name: tc.function.name,
        args: safeParseJsonObject(tc.function.arguments),
      });
    }
    return calls;
  }

  if (provider === 'anthropic') {
    const blocks = Array.isArray(responseJson.content) ? responseJson.content : [];
    const calls: VirtualMmuToolCall[] = [];

    for (let i = 0; i < blocks.length; i++) {
      const block = blocks[i];
      if (!isRecord(block) || block.type !== 'tool_use') continue;
      if (!isVirtualMmuToolName(block.name)) continue;
      const id =
        typeof block.id === 'string' && block.id.length > 0 ? block.id : `toolu_mmu_${i}`;
      calls.push({
        id,
        name: block.name,
        args: safeParseJsonObject(block.input),
      });
    }
    return calls;
  }

  if (provider === 'gemini') {
    const candidates = Array.isArray(responseJson.candidates) ? responseJson.candidates : [];
    const first = candidates[0];
    if (!isRecord(first) || !isRecord(first.content)) return [];
    const parts = Array.isArray(first.content.parts) ? first.content.parts : [];
    const calls: VirtualMmuToolCall[] = [];

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (!isRecord(part) || !isRecord(part.functionCall)) continue;
      const fc = part.functionCall;
      if (!isVirtualMmuToolName(fc.name)) continue;
      const id =
        typeof fc.id === 'string' && fc.id.length > 0 ? fc.id : `gemini_fc_${i}`;
      calls.push({
        id,
        name: fc.name,
        args: safeParseJsonObject(fc.args),
      });
    }
    return calls;
  }

  // Ollama `/api/chat`
  const message = isRecord(responseJson.message) ? responseJson.message : null;
  if (!message || !Array.isArray(message.tool_calls)) return [];
  const calls: VirtualMmuToolCall[] = [];

  for (let i = 0; i < message.tool_calls.length; i++) {
    const tc = message.tool_calls[i];
    if (!isRecord(tc) || !isRecord(tc.function)) continue;
    if (!isVirtualMmuToolName(tc.function.name)) continue;
    const id =
      typeof tc.id === 'string' && tc.id.length > 0 ? tc.id : `ollama_tc_${i}`;
    calls.push({
      id,
      name: tc.function.name,
      args: safeParseJsonObject(tc.function.arguments),
    });
  }
  return calls;
}

/**
 * Appends the LLM's virtual MMU tool call turn and the resolved PageTable MMU
 * slice results cleanly onto `requestBody` for the transparent follow-up hop.
 */
export function appendVirtualToolResults(
  provider: ProviderKind,
  requestBody: Record<string, unknown>,
  responseJson: unknown,
  results: VirtualToolResult[],
): Record<string, unknown> {
  const next = deepClone(requestBody);
  const resolvedIds = new Set(results.map((r) => r.id));

  if (provider === 'openai') {
    const messages = Array.isArray(next.messages) ? [...next.messages] : [];
    const resp = isRecord(responseJson) ? responseJson : {};
    const choices = Array.isArray(resp.choices) ? resp.choices : [];
    const first = isRecord(choices[0]) ? choices[0] : {};
    const assistantMsg = isRecord(first.message) ? first.message : {};
    const rawToolCalls = Array.isArray(assistantMsg.tool_calls) ? assistantMsg.tool_calls : [];

    // Filter to only resolved virtual MMU tool calls so OpenAI never rejects an unanswered mixed call
    const keptToolCalls = rawToolCalls.filter((tc, idx) => {
      if (!isRecord(tc) || !isRecord(tc.function)) return false;
      const id =
        typeof tc.id === 'string' && tc.id.length > 0 ? tc.id : `call_mmu_${idx}`;
      return resolvedIds.has(id) && isVirtualMmuToolName(tc.function.name);
    });

    const normalizedCalls =
      keptToolCalls.length > 0
        ? keptToolCalls.map((tc, idx) => {
            const rec = tc as Record<string, unknown>;
            const id =
              typeof rec.id === 'string' && rec.id.length > 0 ? rec.id : `call_mmu_${idx}`;
            return { ...deepClone(rec), id };
          })
        : results.map((r) => ({
            id: r.id,
            type: 'function',
            function: { name: r.name, arguments: '{}' },
          }));

    messages.push({
      role: 'assistant',
      content: assistantMsg.content ?? null,
      tool_calls: normalizedCalls,
    });

    for (const r of results) {
      messages.push({
        role: 'tool',
        tool_call_id: r.id,
        name: r.name,
        content: r.content,
      });
    }

    next.messages = messages;
    return next;
  }

  if (provider === 'anthropic') {
    const messages = Array.isArray(next.messages) ? [...next.messages] : [];
    const resp = isRecord(responseJson) ? responseJson : {};
    const rawBlocks = Array.isArray(resp.content) ? resp.content : [];

    const assistantBlocks: unknown[] = [];
    for (let i = 0; i < rawBlocks.length; i++) {
      const block = rawBlocks[i];
      if (!isRecord(block)) continue;
      if (block.type === 'tool_use') {
        const id =
          typeof block.id === 'string' && block.id.length > 0 ? block.id : `toolu_mmu_${i}`;
        if (resolvedIds.has(id) && isVirtualMmuToolName(block.name)) {
          assistantBlocks.push({ ...deepClone(block), id });
        }
      } else {
        assistantBlocks.push(deepClone(block));
      }
    }

    if (assistantBlocks.length === 0) {
      for (const r of results) {
        assistantBlocks.push({
          type: 'tool_use',
          id: r.id,
          name: r.name,
          input: {},
        });
      }
    }

    messages.push({
      role: 'assistant',
      content: assistantBlocks,
    });

    messages.push({
      role: 'user',
      content: results.map((r) => ({
        type: 'tool_result',
        tool_use_id: r.id,
        content: r.content,
      })),
    });

    next.messages = messages;
    return next;
  }

  if (provider === 'gemini') {
    const contents = Array.isArray(next.contents) ? [...next.contents] : [];
    const resp = isRecord(responseJson) ? responseJson : {};
    const candidates = Array.isArray(resp.candidates) ? resp.candidates : [];
    const first = isRecord(candidates[0]) ? candidates[0] : {};
    const content = isRecord(first.content) ? first.content : {};
    const rawParts = Array.isArray(content.parts) ? content.parts : [];

    const modelParts: unknown[] = [];
    for (let i = 0; i < rawParts.length; i++) {
      const part = rawParts[i];
      if (!isRecord(part)) continue;
      if (isRecord(part.functionCall)) {
        const fc = part.functionCall;
        const id =
          typeof fc.id === 'string' && fc.id.length > 0 ? fc.id : `gemini_fc_${i}`;
        if (resolvedIds.has(id) && isVirtualMmuToolName(fc.name)) {
          modelParts.push(deepClone(part));
        }
      } else {
        modelParts.push(deepClone(part));
      }
    }

    if (modelParts.length === 0) {
      for (const r of results) {
        modelParts.push({ functionCall: { name: r.name, args: {} } });
      }
    }

    contents.push({
      role: 'model',
      parts: modelParts,
    });

    contents.push({
      role: 'user',
      parts: results.map((r) => {
        const fnResp: Record<string, unknown> = {
          name: r.name,
          response: { content: r.content },
        };
        if (r.id && !r.id.startsWith('gemini_fc_')) {
          fnResp.id = r.id;
        }
        return { functionResponse: fnResp };
      }),
    });

    next.contents = contents;
    return next;
  }

  // Ollama `/api/chat`
  const messages = Array.isArray(next.messages) ? [...next.messages] : [];
  const resp = isRecord(responseJson) ? responseJson : {};
  const assistantMsg = isRecord(resp.message) ? resp.message : {};
  const rawToolCalls = Array.isArray(assistantMsg.tool_calls) ? assistantMsg.tool_calls : [];

  const keptToolCalls = rawToolCalls
    .filter((tc, idx) => {
      if (!isRecord(tc) || !isRecord(tc.function)) return false;
      const id =
        typeof tc.id === 'string' && tc.id.length > 0 ? tc.id : `ollama_tc_${idx}`;
      return resolvedIds.has(id) && isVirtualMmuToolName(tc.function.name);
    })
    .map((tc) => deepClone(tc));

  messages.push({
    role: 'assistant',
    content: typeof assistantMsg.content === 'string' ? assistantMsg.content : '',
    tool_calls:
      keptToolCalls.length > 0
        ? keptToolCalls
        : results.map((r) => ({ function: { name: r.name, arguments: {} } })),
  });

  for (const r of results) {
    messages.push({
      role: 'tool',
      name: r.name,
      content: r.content,
    });
  }

  next.messages = messages;
  return next;
}
