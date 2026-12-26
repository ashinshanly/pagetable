/**
 * Zero-LLM deterministic structural page digest generator and compact
 * Page Table Descriptor (PTE) formatter.
 */

import { estimateTokens } from './tokenizer.js';
import type { PageDigest, PageKind, PageTableEntry } from './types.js';

const MAX_KEY_SYMBOLS = 10;
const MAX_ERROR_LINES = 6;
const MAX_SYMBOL_LEN = 48;
const MAX_ERROR_LINE_LEN = 140;
const MAX_SUMMARY_LEN = 180;

const ERROR_LINE_PATTERN =
  /\b(FAIL(?:ED|URE)?|ERROR|Exception|Traceback|AssertionError|panic|FATAL|CRITICAL|TypeError|ReferenceError|SyntaxError|ValueError|KeyError|RuntimeError|SEGFAULT|ECONNREFUSED|ENOENT|ERR_[A-Z0-9_]+)\b|^E\s{2,}/i;

const SYMBOL_PATTERNS: RegExp[] = [
  // TypeScript / JavaScript functions, classes, interfaces, types, enums, exported consts
  /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)/,
  /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\(|function\b|class\b|\{)/,
  // Python defs & classes
  /^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/,
  /^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\s*[:(]/,
  // Go / Rust / Java / C-like
  /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|struct|trait|impl|func)\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)/,
  // Named exceptions & error types anywhere on a line
  /\b([A-Z][A-Za-z0-9]*(?:Error|Exception|Fault|Violation|Failure))\b/,
];

const MARKDOWN_HEADING_RE = /^\s{0,3}#{1,4}\s+(.+?)\s*#*\s*$/;

function cleanInline(text: string, maxLen: number): string {
  const collapsed = text.replace(/\s+/g, ' ').trim();
  if (collapsed.length <= maxLen) return collapsed;
  return `${collapsed.slice(0, Math.max(0, maxLen - 3)).trimEnd()}...`;
}

function pushUnique(target: string[], value: string, maxItems: number, maxLen: number): void {
  if (target.length >= maxItems) return;
  const cleaned = cleanInline(value, maxLen);
  if (cleaned.length === 0) return;
  if (!target.includes(cleaned)) {
    target.push(cleaned);
  }
}

interface JsonAnalysis {
  isJson: boolean;
  shape: 'object' | 'array' | 'primitive';
  topKeys: string[];
  itemCount?: number;
}

function analyzeJson(content: string): JsonAnalysis | null {
  const trimmed = content.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) {
    return null;
  }

  // Fast parse for moderately sized JSON (avoid blocking on tens of MB)
  if (trimmed.length <= 512_000) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        const keys: string[] = [];
        const first: unknown = parsed[0];
        if (first && typeof first === 'object' && !Array.isArray(first)) {
          for (const k of Object.keys(first as Record<string, unknown>)) {
            pushUnique(keys, k, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
          }
        }
        return { isJson: true, shape: 'array', topKeys: keys, itemCount: parsed.length };
      }
      if (parsed !== null && typeof parsed === 'object') {
        const keys: string[] = [];
        for (const k of Object.keys(parsed as Record<string, unknown>)) {
          pushUnique(keys, k, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
        }
        return { isJson: true, shape: 'object', topKeys: keys };
      }
      return { isJson: true, shape: 'primitive', topKeys: [] };
    } catch {
      // Fall through to lightweight regex extraction for truncated/large JSON
    }
  }

  // Heuristic top-level key extraction for truncated or very large JSON
  const keys: string[] = [];
  const keyRe = /^\s{0,4}"([A-Za-z0-9_.-]{1,48})"\s*:/gm;
  let match: RegExpExecArray | null;
  while ((match = keyRe.exec(trimmed.slice(0, 16_384))) !== null && keys.length < MAX_KEY_SYMBOLS) {
    const key = match[1];
    if (key) pushUnique(keys, key, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
  }
  if (keys.length > 0) {
    return {
      isJson: true,
      shape: trimmed.startsWith('[') ? 'array' : 'object',
      topKeys: keys,
    };
  }
  return null;
}

function extractMarkdownHeadings(lines: string[]): string[] {
  const headings: string[] = [];
  let inFence = false;

  for (const line of lines) {
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    const match = MARKDOWN_HEADING_RE.exec(line);
    if (match && match[1]) {
      pushUnique(headings, match[1], MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
    }
    if (headings.length >= MAX_KEY_SYMBOLS) break;
  }
  return headings;
}

/**
 * Deterministic zero-LLM structural digest of a virtual memory page.
 */
export function buildPageDigest(content: string, kind: PageKind, label: string): PageDigest {
  const byteLength = Buffer.byteLength(content, 'utf8');
  const lines = content.length === 0 ? [] : content.split(/\r?\n/);
  const lineCount = lines.length;

  const keySymbols: string[] = [];
  const errorLines: string[] = [];

  // 1. Inspect JSON structure if applicable
  const jsonInfo = analyzeJson(content);
  if (jsonInfo) {
    for (const k of jsonInfo.topKeys) {
      pushUnique(keySymbols, k, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
    }
  }

  // 2. Inspect Markdown headings if present
  const headings = extractMarkdownHeadings(lines);
  if (headings.length > 0) {
    for (const h of headings) {
      pushUnique(keySymbols, h, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
    }
  }

  // 3. Scan lines for errors/failures and code symbols (bound scan for huge inputs)
  const scanLimit = Math.min(lines.length, 4000);
  for (let i = 0; i < scanLimit; i++) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;

    if (errorLines.length < MAX_ERROR_LINES && ERROR_LINE_PATTERN.test(trimmed)) {
      pushUnique(errorLines, trimmed, MAX_ERROR_LINES, MAX_ERROR_LINE_LEN);
    }

    if (keySymbols.length < MAX_KEY_SYMBOLS) {
      for (const pattern of SYMBOL_PATTERNS) {
        const m = pattern.exec(line);
        if (m && m[1]) {
          pushUnique(keySymbols, m[1], MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
          break;
        }
      }
    }
  }

  // 4. Construct crisp 1-2 line deterministic summary
  let summary: string;
  if (errorLines.length > 0) {
    const firstErr = cleanInline(errorLines[0] ?? '', 105);
    const errWord = errorLines.length === 1 ? 'error/failure' : 'errors/failures';
    summary = cleanInline(
      `${errorLines.length} ${errWord} in ${label} (${lineCount} lines): ${firstErr}`,
      MAX_SUMMARY_LEN,
    );
  } else if (jsonInfo) {
    const keysPreview =
      jsonInfo.topKeys.length > 0 ? `keys: ${jsonInfo.topKeys.slice(0, 6).join(', ')}` : 'no keys';
    const desc =
      jsonInfo.shape === 'array'
        ? `JSON array${jsonInfo.itemCount !== undefined ? ` (${jsonInfo.itemCount} items)` : ''}`
        : `JSON ${jsonInfo.shape}`;
    summary = cleanInline(`${desc} (${keysPreview}); ${lineCount} lines`, MAX_SUMMARY_LEN);
  } else if (headings.length > 0) {
    summary = cleanInline(
      `Document with ${headings.length} section${headings.length === 1 ? '' : 's'} (${headings.slice(0, 4).join(' / ')}); ${lineCount} lines`,
      MAX_SUMMARY_LEN,
    );
  } else {
    // Extract first 1-2 informative non-empty, non-border lines
    const snippets: string[] = [];
    for (let i = 0; i < Math.min(lines.length, 40) && snippets.length < 2; i++) {
      const candidate = (lines[i] ?? '').trim();
      if (candidate.length === 0) continue;
      if (/^[-=*#_~]{3,}$/.test(candidate)) continue;
      snippets.push(candidate);
    }
    const lead = snippets.length > 0 ? snippets.join(' | ') : `${kind} page "${label}" (empty)`;
    const symNote =
      keySymbols.length > 0 ? ` [symbols: ${keySymbols.slice(0, 4).join(', ')}]` : '';
    summary = cleanInline(`${lead}${symNote}`, MAX_SUMMARY_LEN);
  }

  // Estimate baseline PTE descriptor token size (refined once full PTE ID/ring/tokens are known)
  const previewDescriptor = [
    `[PAGETABLE PTE | id=pg_000000000000 | status=SWAPPED | kind=${kind} | ring=R2|NX | ${estimateTokens(content)} tok -> 65 tok | ${lineCount} lines]`,
    `Label: ${label} | Origin: local`,
    `Summary: ${summary}`,
    `Symbols: ${keySymbols.slice(0, 8).join(', ') || '(none)'}`,
    `Fault: call mmu_page_fault(page_id="pg_000000000000", query="...") or mmu_read_lines(page_id="pg_000000000000", start_line=1, end_line=80)`,
  ].join('\n');

  return {
    summary,
    keySymbols,
    lineCount,
    byteLength,
    errorLines,
    descriptorTokens: estimateTokens(previewDescriptor),
  };
}

/**
 * Formats the compact (~50-75 token) Page Table Descriptor (PTE) injected into
 * the active LLM context window in place of a swapped-out virtual memory page.
 */
export function formatPageDescriptor(entry: PageTableEntry): string {
  const nxFlag = entry.nxBit ? '|NX' : '';
  const taintFlag = entry.tainted ? '|TAINTED' : '';
  const statusLabel =
    entry.status === 'quarantined'
      ? 'QUARANTINED'
      : entry.status === 'erased'
        ? 'ERASED'
        : 'SWAPPED';

  const summary = cleanInline(entry.digest.summary, 150);
  const symbols =
    entry.digest.keySymbols.length > 0
      ? entry.digest.keySymbols.slice(0, 6).join(', ')
      : '(none)';

  return [
    `[PAGETABLE PTE | id=${entry.id} | status=${statusLabel} | kind=${entry.kind} | ring=R${entry.ring}${nxFlag}${taintFlag} | ${entry.tokens} tok -> ${entry.descriptorTokens} tok | ${entry.digest.lineCount} lines]`,
    `Label: ${entry.label} | Origin: ${entry.origin}`,
    `Summary: ${summary}`,
    `Symbols: ${symbols}`,
    `Fault: call mmu_page_fault(page_id="${entry.id}", query="...") or mmu_read_lines(page_id="${entry.id}", start_line=1, end_line=80)`,
  ].join('\n');
}
