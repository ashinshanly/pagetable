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

function buildPreservedAnthropicTextBlock(
  replacedBlocks: readonly unknown[],
  newText: string,
): Record<string, unknown> {
  const metadata: Record<string, unknown> = {};
  for (const block of replacedBlocks) {
    if (!isRecord(block)) continue;
    for (const [key, value] of Object.entries(block)) {
      if (key === 'type' || key === 'text' || value === undefined) continue;
      metadata[key] = deepClone(value);
    }
  }
  return {
    type: 'text',
    text: newText,
    ...metadata,
  };
}

function replaceAnthropicTextBlocks(
  blocks: readonly unknown[],
  isTargetBlock: (item: unknown, index: number) => boolean,
  newText: string,
): unknown[] {
  const replacedBlocks: unknown[] = [];
  for (let i = 0; i < blocks.length; i++) {
    if (isTargetBlock(blocks[i], i)) {
      replacedBlocks.push(blocks[i]);
    }
  }
  const replacement = buildPreservedAnthropicTextBlock(replacedBlocks, newText);
  const rebuilt: unknown[] = [];
  let insertedText = false;
  for (let i = 0; i < blocks.length; i++) {
    if (isTargetBlock(blocks[i], i)) {
      if (!insertedText) {
        rebuilt.push(replacement);
        insertedText = true;
      }
    } else {
      rebuilt.push(blocks[i]);
    }
  }
  if (!insertedText) {
    rebuilt.push(replacement);
  }
  return rebuilt;
}

function isAnthropicTextBlock(item: unknown): boolean {
  return (
    typeof item === 'string' ||
    (isRecord(item) && item.type === 'text' && typeof item.text === 'string')
  );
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
        next.system = replaceAnthropicTextBlocks(
          next.system,
          (item) => isAnthropicTextBlock(item),
          compactedMsg.content,
        );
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
          block.content = replaceAnthropicTextBlocks(
            block.content,
            (part) => isAnthropicTextBlock(part),
            compactedMsg.content,
          );
        } else {
          block.content = compactedMsg.content;
        }
      }
    } else if (slot.kind === 'message_text_blocks' && Array.isArray(targetMsg.content)) {
      const idxSet = new Set(slot.textBlockIndices);
      targetMsg.content = replaceAnthropicTextBlocks(
        targetMsg.content,
        (_item, idx) => idxSet.has(idx),
        compactedMsg.content,
      );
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

// ── Tool Choice Inspection & Streaming Protocol Inspector ────────────────────

/**
 * Returns `true` when the caller explicitly disabled tool calling in the
 * provider request payload (`tool_choice: "none"` on OpenAI/Ollama,
 * `tool_choice: { type: "none" }` on Anthropic, or
 * `toolConfig.functionCallingConfig.mode: "NONE"` on Gemini).
 */
export function isToolCallingDisabled(
  provider: ProviderKind,
  body: Record<string, unknown>,
): boolean {
  if (provider === 'openai' || provider === 'ollama') {
    if (typeof body.tool_choice === 'string' && body.tool_choice.trim().toLowerCase() === 'none') {
      return true;
    }
    if (
      provider === 'openai' &&
      typeof body.function_call === 'string' &&
      body.function_call.trim().toLowerCase() === 'none'
    ) {
      return true;
    }
    return false;
  }

  if (provider === 'anthropic') {
    if (typeof body.tool_choice === 'string' && body.tool_choice.trim().toLowerCase() === 'none') {
      return true;
    }
    if (
      isRecord(body.tool_choice) &&
      typeof body.tool_choice.type === 'string' &&
      body.tool_choice.type.trim().toLowerCase() === 'none'
    ) {
      return true;
    }
    return false;
  }

  // Gemini (`toolConfig.functionCallingConfig.mode` or snake_case `tool_config.function_calling_config.mode`)
  const toolConfig = isRecord(body.toolConfig)
    ? body.toolConfig
    : isRecord(body.tool_config)
      ? body.tool_config
      : null;
  if (!toolConfig) return false;

  const fnConfig = isRecord(toolConfig.functionCallingConfig)
    ? toolConfig.functionCallingConfig
    : isRecord(toolConfig.function_calling_config)
      ? toolConfig.function_calling_config
      : null;
  if (!fnConfig) return false;

  return typeof fnConfig.mode === 'string' && fnConfig.mode.trim().toUpperCase() === 'NONE';
}

export type StreamInspectDecision = 'undecided' | 'passthrough' | 'intercept';

export interface StreamInspectorOptions {
  /** Upstream HTTP `content-type` header value used to pick SSE vs JSON/NDJSON framing. */
  contentType?: string;
}

type StreamFraming = 'sse' | 'ndjson' | 'gemini_json';

interface OpenAIStreamToolCallSlot {
  id: string;
  type: string;
  name: string;
  arguments: string;
}

type AnthropicStreamBlock =
  | { type: 'text'; text: string }
  | { type: 'thinking'; thinking: string; signature: string }
  | { type: 'redacted_thinking'; data: string }
  | {
      type: 'tool_use';
      id: string;
      name: string;
      inputJson: string;
      initialInput: Record<string, unknown>;
    };

/**
 * Incremental streaming wire-protocol inspector and accumulator across OpenAI SSE,
 * Anthropic SSE, Gemini SSE / JSON-array streams, and Ollama NDJSON.
 *
 * Enables low-latency fast-path passthrough the moment definitive non-MMU output
 * arrives, while seamlessly capturing streamed Virtual MMU tool calls
 * (`mmu_page_fault`, `mmu_read_lines`, `mmu_search_swap`) into a synthetic provider
 * response compatible with `extractVirtualMmuToolCalls()` and `appendVirtualToolResults()`.
 */
export class ProviderStreamInspector {
  private readonly provider: ProviderKind;
  private readonly framing: StreamFraming;
  private readonly decoder = new TextDecoder('utf-8');

  private decision: StreamInspectDecision = 'undecided';
  private hasVirtualToolCall = false;

  // Incremental framing buffers
  private lineBuffer = '';
  private sseDataLines: string[] = [];
  private jsonBraceDepth = 0;
  private jsonInString = false;
  private jsonEscaped = false;
  private jsonObjBuffer = '';

  // OpenAI accumulator
  private openaiId = '';
  private openaiContent = '';
  private openaiFinishReason: string | null = null;
  private readonly openaiToolCalls = new Map<number, OpenAIStreamToolCallSlot>();

  // Anthropic accumulator
  private anthropicMessageId = '';
  private anthropicStopReason: string | null = null;
  private readonly anthropicBlocks = new Map<number, AnthropicStreamBlock>();
  private lastAnthropicBlockIndex = 0;

  // Gemini accumulator
  private readonly geminiParts: Record<string, unknown>[] = [];
  private geminiFinishReason: string | null = null;

  // Ollama accumulator
  private ollamaModel = '';
  private ollamaContent = '';
  private readonly ollamaToolCalls: Record<string, unknown>[] = [];

  constructor(provider: ProviderKind, options: StreamInspectorOptions = {}) {
    this.provider = provider;
    const ct = (options.contentType ?? '').toLowerCase();
    if (provider === 'ollama') {
      this.framing = 'ndjson';
    } else if (provider === 'gemini') {
      this.framing =
        ct.includes('application/json') && !ct.includes('text/event-stream')
          ? 'gemini_json'
          : 'sse';
    } else {
      this.framing = 'sse';
    }
  }

  public getDecision(): StreamInspectDecision {
    return this.decision;
  }

  public hasVirtualToolCalls(): boolean {
    return this.hasVirtualToolCall;
  }

  /**
   * Feeds a raw upstream byte chunk into the incremental parser and returns
   * the updated inspection decision.
   */
  public feed(chunk: Uint8Array): StreamInspectDecision {
    if (this.decision === 'passthrough') return this.decision;
    const text = this.decoder.decode(chunk, { stream: true });
    if (text.length > 0) {
      this.feedText(text);
    }
    return this.decision;
  }

  /**
   * Flushes any trailing decoder and line buffers once the upstream stream ends.
   */
  public finish(): StreamInspectDecision {
    if (this.getDecision() === 'passthrough') return this.decision;

    const tail = this.decoder.decode();
    if (tail.length > 0) {
      this.feedText(tail);
    }

    if (this.getDecision() === 'passthrough') return this.decision;

    if (this.framing === 'sse') {
      if (this.lineBuffer.length > 0) {
        const remaining = this.lineBuffer.endsWith('\r')
          ? this.lineBuffer.slice(0, -1)
          : this.lineBuffer;
        this.lineBuffer = '';
        this.processSseLine(remaining);
      }
      if (this.getDecision() !== 'passthrough' && this.sseDataLines.length > 0) {
        this.flushSseEvent();
      }
    } else if (this.framing === 'ndjson') {
      if (this.lineBuffer.trim().length > 0) {
        const remaining = this.lineBuffer;
        this.lineBuffer = '';
        this.processNdjsonLine(remaining);
      }
    }

    return this.decision;
  }

  /**
   * Builds a synthetic provider response JSON object compatible with
   * `extractVirtualMmuToolCalls()` and `appendVirtualToolResults()`.
   * Returns `null` if no virtual MMU tool calls were observed.
   */
  public buildSyntheticResponse(): Record<string, unknown> | null {
    if (!this.hasVirtualToolCall) return null;

    if (this.provider === 'openai') {
      const sorted = Array.from(this.openaiToolCalls.entries()).sort((a, b) => a[0] - b[0]);
      return {
        id: this.openaiId || 'chatcmpl_stream_fault',
        object: 'chat.completion',
        choices: [
          {
            index: 0,
            message: {
              role: 'assistant',
              content: this.openaiContent.length > 0 ? this.openaiContent : null,
              tool_calls: sorted.map(([, tc], idx) => ({
                id: tc.id || `call_mmu_${idx}`,
                type: tc.type || 'function',
                function: {
                  name: tc.name,
                  arguments: tc.arguments.length > 0 ? tc.arguments : '{}',
                },
              })),
            },
            finish_reason: this.openaiFinishReason ?? 'tool_calls',
          },
        ],
      };
    }

    if (this.provider === 'anthropic') {
      const sorted = Array.from(this.anthropicBlocks.entries()).sort((a, b) => a[0] - b[0]);
      const content = sorted.map(([, block], idx) => {
        if (block.type === 'tool_use') {
          const input =
            block.inputJson.trim().length > 0
              ? safeParseJsonObject(block.inputJson)
              : deepClone(block.initialInput);
          return {
            type: 'tool_use',
            id: block.id || `toolu_mmu_${idx}`,
            name: block.name,
            input,
          };
        }
        if (block.type === 'thinking') {
          const out: Record<string, unknown> = {
            type: 'thinking',
            thinking: block.thinking,
          };
          if (block.signature.length > 0) {
            out.signature = block.signature;
          }
          return out;
        }
        if (block.type === 'redacted_thinking') {
          return {
            type: 'redacted_thinking',
            data: block.data,
          };
        }
        return {
          type: 'text',
          text: block.text,
        };
      });

      return {
        id: this.anthropicMessageId || 'msg_stream_fault',
        type: 'message',
        role: 'assistant',
        content,
        stop_reason: this.anthropicStopReason ?? 'tool_use',
      };
    }

    if (this.provider === 'gemini') {
      return {
        candidates: [
          {
            content: {
              role: 'model',
              parts: deepClone(this.geminiParts),
            },
            finishReason: this.geminiFinishReason ?? 'STOP',
          },
        ],
      };
    }

    // Ollama
    return {
      model: this.ollamaModel || 'unknown',
      message: {
        role: 'assistant',
        content: this.ollamaContent,
        tool_calls: deepClone(this.ollamaToolCalls),
      },
      done: true,
    };
  }

  private feedText(text: string): void {
    if (this.framing === 'sse') {
      this.feedSse(text);
    } else if (this.framing === 'ndjson') {
      this.feedNdjson(text);
    } else {
      this.feedGeminiJson(text);
    }
  }

  private feedSse(text: string): void {
    this.lineBuffer += text;
    while (this.decision !== 'passthrough') {
      const nlIdx = this.lineBuffer.indexOf('\n');
      if (nlIdx === -1) break;
      let line = this.lineBuffer.slice(0, nlIdx);
      this.lineBuffer = this.lineBuffer.slice(nlIdx + 1);
      if (line.endsWith('\r')) {
        line = line.slice(0, -1);
      }
      this.processSseLine(line);
    }
  }

  private processSseLine(line: string): void {
    if (line.length === 0) {
      this.flushSseEvent();
      return;
    }
    if (line.startsWith(':')) {
      return;
    }
    if (line.startsWith('data:')) {
      const raw = line.slice(5);
      this.sseDataLines.push(raw.startsWith(' ') ? raw.slice(1) : raw);
      return;
    }
    if (line.startsWith('event:') && this.sseDataLines.length > 0) {
      this.flushSseEvent();
    }
  }

  private flushSseEvent(): void {
    if (this.sseDataLines.length === 0) return;
    const rawLines = this.sseDataLines;
    this.sseDataLines = [];

    const joined = rawLines.join('\n').trim();
    if (joined.length === 0 || joined === '[DONE]') return;

    try {
      const parsed: unknown = JSON.parse(joined);
      if (isRecord(parsed)) {
        this.dispatchPayload(parsed);
        return;
      }
    } catch {
      // Fallback for streams that emit consecutive `data:` lines without blank-line separators
      if (rawLines.length > 1) {
        for (const rawLine of rawLines) {
          const trimmed = rawLine.trim();
          if (trimmed.length === 0 || trimmed === '[DONE]') continue;
          try {
            const parsedLine: unknown = JSON.parse(trimmed);
            if (isRecord(parsedLine)) {
              this.dispatchPayload(parsedLine);
              if (this.decision === 'passthrough') return;
            }
          } catch {
            // Ignore malformed individual line
          }
        }
      }
    }
  }

  private feedNdjson(text: string): void {
    this.lineBuffer += text;
    while (this.decision !== 'passthrough') {
      const nlIdx = this.lineBuffer.indexOf('\n');
      if (nlIdx === -1) break;
      const line = this.lineBuffer.slice(0, nlIdx);
      this.lineBuffer = this.lineBuffer.slice(nlIdx + 1);
      this.processNdjsonLine(line);
    }
  }

  private processNdjsonLine(line: string): void {
    const trimmed = line.trim();
    if (trimmed.length === 0) return;
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (isRecord(parsed)) {
        this.dispatchPayload(parsed);
      }
    } catch {
      // Ignore malformed NDJSON line
    }
  }

  private feedGeminiJson(text: string): void {
    for (let i = 0; i < text.length; i++) {
      if (this.decision === 'passthrough') return;
      const ch = text[i]!;
      if (this.jsonBraceDepth === 0) {
        if (ch === '{') {
          this.jsonBraceDepth = 1;
          this.jsonInString = false;
          this.jsonEscaped = false;
          this.jsonObjBuffer = '{';
        }
        continue;
      }

      this.jsonObjBuffer += ch;
      if (this.jsonInString) {
        if (this.jsonEscaped) {
          this.jsonEscaped = false;
        } else if (ch === '\\') {
          this.jsonEscaped = true;
        } else if (ch === '"') {
          this.jsonInString = false;
        }
      } else if (ch === '"') {
        this.jsonInString = true;
      } else if (ch === '{') {
        this.jsonBraceDepth++;
      } else if (ch === '}') {
        this.jsonBraceDepth--;
        if (this.jsonBraceDepth === 0) {
          const objText = this.jsonObjBuffer;
          this.jsonObjBuffer = '';
          try {
            const parsed: unknown = JSON.parse(objText);
            if (isRecord(parsed)) {
              this.dispatchPayload(parsed);
            }
          } catch {
            // Ignore malformed JSON object
          }
        }
      }
    }
  }

  private dispatchPayload(payload: Record<string, unknown>): void {
    switch (this.provider) {
      case 'openai':
        this.processOpenAIEvent(payload);
        break;
      case 'anthropic':
        this.processAnthropicEvent(payload);
        break;
      case 'gemini':
        this.processGeminiPayload(payload);
        break;
      case 'ollama':
        this.processOllamaPayload(payload);
        break;
    }
  }

  private processOpenAIEvent(payload: Record<string, unknown>): void {
    if (typeof payload.id === 'string' && payload.id.length > 0) {
      this.openaiId = payload.id;
    }

    if (isRecord(payload.error) && !this.hasVirtualToolCall) {
      this.decision = 'passthrough';
      return;
    }

    const choices = Array.isArray(payload.choices) ? payload.choices : [];
    const first = choices[0];
    if (!isRecord(first)) return;

    if (typeof first.finish_reason === 'string' && first.finish_reason.length > 0) {
      this.openaiFinishReason = first.finish_reason;
    }

    const delta = isRecord(first.delta) ? first.delta : null;
    if (!delta) return;

    let sawDefinitiveNonMmu = false;

    if (Array.isArray(delta.tool_calls)) {
      for (let i = 0; i < delta.tool_calls.length; i++) {
        const tc = delta.tool_calls[i];
        if (!isRecord(tc)) continue;
        const idx = typeof tc.index === 'number' && Number.isFinite(tc.index) ? tc.index : i;
        let slot = this.openaiToolCalls.get(idx);
        if (!slot) {
          slot = { id: '', type: 'function', name: '', arguments: '' };
          this.openaiToolCalls.set(idx, slot);
        }

        if (typeof tc.id === 'string' && tc.id.length > 0) {
          slot.id = tc.id;
        }
        if (typeof tc.type === 'string' && tc.type.length > 0) {
          slot.type = tc.type;
        }
        if (isRecord(tc.function)) {
          if (typeof tc.function.name === 'string' && tc.function.name.length > 0) {
            if (slot.name.length === 0) {
              slot.name = tc.function.name;
            }
            if (isVirtualMmuToolName(slot.name)) {
              this.hasVirtualToolCall = true;
              this.decision = 'intercept';
            } else {
              sawDefinitiveNonMmu = true;
            }
          }
          if (typeof tc.function.arguments === 'string') {
            slot.arguments += tc.function.arguments;
          } else if (isRecord(tc.function.arguments)) {
            slot.arguments = JSON.stringify(tc.function.arguments);
          }
        }
      }
    }

    if (
      isRecord(delta.function_call) &&
      typeof delta.function_call.name === 'string' &&
      delta.function_call.name.length > 0 &&
      !isVirtualMmuToolName(delta.function_call.name)
    ) {
      sawDefinitiveNonMmu = true;
    }

    if (typeof delta.refusal === 'string' && delta.refusal.length > 0) {
      sawDefinitiveNonMmu = true;
    }

    if (typeof delta.content === 'string' && delta.content.length > 0) {
      this.openaiContent += delta.content;
      sawDefinitiveNonMmu = true;
    }

    if (!this.hasVirtualToolCall && sawDefinitiveNonMmu) {
      this.decision = 'passthrough';
    }
  }

  private processAnthropicEvent(payload: Record<string, unknown>): void {
    const eventType = typeof payload.type === 'string' ? payload.type : '';

    if (eventType === 'message_start') {
      if (isRecord(payload.message) && typeof payload.message.id === 'string') {
        this.anthropicMessageId = payload.message.id;
      }
      return;
    }

    if (eventType === 'ping' || eventType === 'content_block_stop' || eventType === 'message_stop') {
      return;
    }

    if (eventType === 'error') {
      if (!this.hasVirtualToolCall) {
        this.decision = 'passthrough';
      }
      return;
    }

    if (eventType === 'message_delta') {
      if (isRecord(payload.delta) && typeof payload.delta.stop_reason === 'string') {
        this.anthropicStopReason = payload.delta.stop_reason;
      }
      return;
    }

    if (eventType === 'content_block_start') {
      const idx =
        typeof payload.index === 'number' && Number.isFinite(payload.index)
          ? payload.index
          : this.anthropicBlocks.size;
      this.lastAnthropicBlockIndex = idx;

      const cb = isRecord(payload.content_block) ? payload.content_block : null;
      if (!cb) return;
      const cbType = typeof cb.type === 'string' ? cb.type : '';

      if (cbType === 'thinking') {
        this.anthropicBlocks.set(idx, {
          type: 'thinking',
          thinking: typeof cb.thinking === 'string' ? cb.thinking : '',
          signature: typeof cb.signature === 'string' ? cb.signature : '',
        });
        return;
      }

      if (cbType === 'redacted_thinking') {
        this.anthropicBlocks.set(idx, {
          type: 'redacted_thinking',
          data: typeof cb.data === 'string' ? cb.data : '',
        });
        return;
      }

      if (cbType === 'tool_use') {
        const id = typeof cb.id === 'string' ? cb.id : '';
        const name = typeof cb.name === 'string' ? cb.name : '';
        const initialInput = isRecord(cb.input) ? deepClone(cb.input) : {};
        this.anthropicBlocks.set(idx, {
          type: 'tool_use',
          id,
          name,
          inputJson: '',
          initialInput,
        });
        if (isVirtualMmuToolName(name)) {
          this.hasVirtualToolCall = true;
          this.decision = 'intercept';
        } else if (!this.hasVirtualToolCall) {
          this.decision = 'passthrough';
        }
        return;
      }

      if (cbType === 'text') {
        this.anthropicBlocks.set(idx, {
          type: 'text',
          text: typeof cb.text === 'string' ? cb.text : '',
        });
        if (!this.hasVirtualToolCall) {
          this.decision = 'passthrough';
        }
        return;
      }

      if (!this.hasVirtualToolCall) {
        this.decision = 'passthrough';
      }
      return;
    }

    if (eventType === 'content_block_delta') {
      const idx =
        typeof payload.index === 'number' && Number.isFinite(payload.index)
          ? payload.index
          : this.lastAnthropicBlockIndex;
      const delta = isRecord(payload.delta) ? payload.delta : null;
      const block = this.anthropicBlocks.get(idx);
      if (!delta || !block) return;

      const deltaType = typeof delta.type === 'string' ? delta.type : '';
      if (
        deltaType === 'input_json_delta' &&
        block.type === 'tool_use' &&
        typeof delta.partial_json === 'string'
      ) {
        block.inputJson += delta.partial_json;
      } else if (
        deltaType === 'text_delta' &&
        block.type === 'text' &&
        typeof delta.text === 'string'
      ) {
        block.text += delta.text;
      } else if (
        deltaType === 'thinking_delta' &&
        block.type === 'thinking' &&
        typeof delta.thinking === 'string'
      ) {
        block.thinking += delta.thinking;
      } else if (
        deltaType === 'signature_delta' &&
        block.type === 'thinking' &&
        typeof delta.signature === 'string'
      ) {
        block.signature += delta.signature;
      }
    }
  }

  private processGeminiPayload(payload: Record<string, unknown>): void {
    if (isRecord(payload.error) && !this.hasVirtualToolCall) {
      this.decision = 'passthrough';
      return;
    }

    const candidates = Array.isArray(payload.candidates) ? payload.candidates : [];
    const first = candidates[0];
    if (!isRecord(first)) return;

    if (typeof first.finishReason === 'string' && first.finishReason.length > 0) {
      this.geminiFinishReason = first.finishReason;
    }

    const content = isRecord(first.content) ? first.content : null;
    if (!content || !Array.isArray(content.parts)) return;

    let sawDefinitiveNonMmu = false;

    for (const part of content.parts) {
      if (!isRecord(part)) continue;
      this.geminiParts.push(deepClone(part));

      if (isRecord(part.functionCall) && typeof part.functionCall.name === 'string') {
        if (isVirtualMmuToolName(part.functionCall.name)) {
          this.hasVirtualToolCall = true;
          this.decision = 'intercept';
        } else {
          sawDefinitiveNonMmu = true;
        }
      } else if (typeof part.text === 'string') {
        if (part.thought !== true && part.text.length > 0) {
          sawDefinitiveNonMmu = true;
        }
      } else if (part.thought !== true) {
        sawDefinitiveNonMmu = true;
      }
    }

    if (!this.hasVirtualToolCall && sawDefinitiveNonMmu) {
      this.decision = 'passthrough';
    }
  }

  private processOllamaPayload(payload: Record<string, unknown>): void {
    if (typeof payload.model === 'string' && payload.model.length > 0) {
      this.ollamaModel = payload.model;
    }

    if (typeof payload.error === 'string' && payload.error.length > 0 && !this.hasVirtualToolCall) {
      this.decision = 'passthrough';
      return;
    }

    const msg = isRecord(payload.message) ? payload.message : null;
    if (!msg) return;

    let sawDefinitiveNonMmu = false;

    if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
      for (const tc of msg.tool_calls) {
        if (!isRecord(tc)) continue;
        this.ollamaToolCalls.push(deepClone(tc));
        if (isRecord(tc.function) && typeof tc.function.name === 'string' && tc.function.name.length > 0) {
          if (isVirtualMmuToolName(tc.function.name)) {
            this.hasVirtualToolCall = true;
            this.decision = 'intercept';
          } else {
            sawDefinitiveNonMmu = true;
          }
        }
      }
    }

    if (typeof msg.content === 'string' && msg.content.length > 0) {
      this.ollamaContent += msg.content;
      sawDefinitiveNonMmu = true;
    }

    if (!this.hasVirtualToolCall && sawDefinitiveNonMmu) {
      this.decision = 'passthrough';
    }
  }
}

