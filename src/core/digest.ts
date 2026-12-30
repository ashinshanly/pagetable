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

const MARKDOWN_EXTENSIONS = new Set([
  '.md',
  '.mdx',
  '.markdown',
  '.mdown',
  '.mkd',
  '.mkdn',
]);

const LOG_EXTENSIONS = new Set(['.log', '.err', '.out']);

const CODE_CONFIG_EXTENSIONS = new Set([
  // Source code (including `#`-comment languages)
  '.ts', '.tsx', '.mts', '.cts',
  '.js', '.jsx', '.mjs', '.cjs',
  '.py', '.pyi', '.pyw',
  '.sh', '.bash', '.zsh', '.fish', '.ksh', '.csh',
  '.rb', '.pl', '.pm', '.r', '.jl', '.tcl', '.awk', '.sed', '.ps1',
  '.go', '.rs', '.java', '.kt', '.kts', '.scala', '.groovy', '.gradle',
  '.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx', '.cs', '.swift', '.m', '.mm',
  '.php', '.lua', '.dart', '.zig', '.nim', '.cr', '.ex', '.exs', '.erl', '.hrl',
  '.hs', '.ml', '.mli', '.clj', '.cljs', '.nix', '.tf', '.tfvars', '.hcl', '.cmake', '.mk',
  '.html', '.htm', '.css', '.scss', '.sass', '.less', '.vue', '.svelte', '.astro',
  '.xml', '.svg', '.sql', '.graphql', '.gql', '.proto',
  // Config & structured data
  '.json', '.jsonc', '.json5',
  '.yml', '.yaml', '.toml', '.ini', '.conf', '.cfg', '.cnf', '.env', '.properties',
  '.csv', '.tsv', '.lock', '.diff', '.patch',
]);

const CODE_CONFIG_BASENAMES = new Set([
  'makefile',
  'dockerfile',
  'containerfile',
  'gemfile',
  'rakefile',
  'vagrantfile',
  'procfile',
  'justfile',
  'jenkinsfile',
  'cmakelists.txt',
]);

// Passing test lines & TAP summary lines that must never be flagged as failures
const PASSING_LOG_LINE_PATTERN =
  /^\s*(?:ok\s+\d+\b|✓|✔|PASS\b|---\s+PASS:|#\s*Subtest:|#\s*(?:pass|tests|suites|skipped|todo|duration_ms)\b|#\s*(?:fail|cancelled)\s+0\b|test\s+\S+\s+\.\.\.\s+ok\s*$)|\[[^\]]+\]\s+PASS\b|\bPASSED(?:\s*\[\s*\d+%\s*\])?\s*$|\bstatus=PASS\b/;

const ZERO_ERRORS_LOG_PATTERN = /\b0\s+(?:failed|errors?|ERR_[A-Z0-9_]+)\b/i;

// Genuine diagnostic error/failure lines (case-sensitive where log level / test runner tokens matter)
const ERROR_LINE_PATTERN =
  /Traceback \(most recent call last\):|\b(?:AssertionError|TypeError:|ReferenceError:|SyntaxError:|ValueError:|KeyError:|RuntimeError:|AttributeError:|ImportError:|ModuleNotFoundError:|IndexError:|ZeroDivisionError:|FileNotFoundError:|PermissionError:|TimeoutError:|ConnectionError:|OSError:|RangeError:|URIError:|[A-Z][A-Za-z0-9]*(?:Error|Exception):)|\bERR_[A-Z0-9_]+\b|\b(?:ECONNREFUSED|ECONNRESET|ETIMEDOUT|EADDRINUSE|ENOENT|EACCES|SEGFAULT|SIGSEGV|SIGABRT)\b|\bpanic:|\bpanicked at\b|(?:^|[\s\[])(?:FATAL|CRITICAL)(?:\b|:|\])|(?:^|\s)FAIL(?:\s+|:)|(?:^|\s)FAILED\b|^\s*not\s+ok\s+\d+\b|^E\s{2,}|\berror\s+TS\d+\b|(?:^|[\s\[])ERROR(?::|\s*\]|\s+-|\s+(?=[A-Za-z0-9_./-]))/;

// Tier 1A: Exported / public top-level classes, functions, structs, traits, and const functions
const TIER1A_SYMBOL_PATTERNS: RegExp[] = [
  /^\s*export\s+(?:default\s+)?(?:abstract\s+)?(?:async\s+)?function\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*[<(]/,
  /^\s*export\s+(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b(?:\s*[<\{]|\s+(?:extends|implements)\b)/,
  /^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\(|function\b|class\b)/,
  // Python top-level public classes & functions
  /^(?:async\s+)?def\s+([A-Za-z][A-Za-z0-9_]*)\s*\(/,
  /^class\s+([A-Za-z][A-Za-z0-9_]*)\s*[:(]/,
  // Rust public top-level items
  /^pub(?:\([^)]*\))?\s+(?:async\s+)?(?:fn|struct|trait|enum)\s+([A-Za-z_][A-Za-z0-9_]*)/,
  // Go exported top-level functions & structs
  /^func\s+(?:\([^)]*\)\s+)?([A-Z][A-Za-z0-9_]*)\s*[(\[]/,
  /^type\s+([A-Z][A-Za-z0-9_]*)\s+struct\b/,
  // Java / C# public classes & records
  /^\s*public\s+(?:(?:abstract|final|static|sealed)\s+)*(?:class|record)\s+([A-Za-z_][A-Za-z0-9_]*)/,
];

// Tier 1B: Exported / public top-level interfaces, types, enums, and exported const objects
const TIER1B_SYMBOL_PATTERNS: RegExp[] = [
  /^\s*export\s+(?:default\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)\b(?:\s*[<\{]|\s+extends\b)/,
  /^\s*export\s+(?:default\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>\s*)?=/,
  /^\s*export\s+(?:default\s+)?(?:const\s+)?enum\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{/,
  /^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*\{/,
  /^pub(?:\([^)]*\))?\s+type\s+([A-Za-z_][A-Za-z0-9_]*)/,
  /^type\s+([A-Z][A-Za-z0-9_]*)\s+interface\b/,
  /^\s*public\s+(?:(?:abstract|final|static|sealed)\s+)*(?:interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)/,
];

// Tier 2A: Unexported / private top-level classes & functions
const TIER2A_SYMBOL_PATTERNS: RegExp[] = [
  /^(?:abstract\s+)?(?:async\s+)?function\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*[<(]/,
  /^(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b(?:\s*[<\{]|\s+(?:extends|implements)\b)/,
  /^(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)\s*(?::[^=]+)?=>|function\b|class\b)/,
  /^(?:async\s+)?def\s+(_[A-Za-z0-9_]*)\s*\(/,
  /^class\s+(_[A-Za-z0-9_]*)\s*[:(]/,
  /^(?:async\s+)?(?:fn|struct|trait|enum|impl|func)\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)/,
];

// Tier 2B: Unexported top-level interfaces, types, and enums
const TIER2B_SYMBOL_PATTERNS: RegExp[] = [
  /^interface\s+([A-Za-z_$][A-Za-z0-9_$]*)\b(?:\s*[<\{]|\s+extends\b)/,
  /^type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>\s*)?=/,
  /^(?:const\s+)?enum\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{/,
];

// Tier 3: Indented / nested code declarations
const TIER3_SYMBOL_PATTERNS: RegExp[] = [
  /^\s+(?:abstract\s+)?(?:async\s+)?function\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*[<(]/,
  /^\s+(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b(?:\s*[<\{(:]|\s+(?:extends|implements)\b)/,
  /^\s+interface\s+([A-Za-z_$][A-Za-z0-9_$]*)\b(?:\s*[<\{]|\s+extends\b)/,
  /^\s+type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>\s*)?=/,
  /^\s+(?:const\s+)?enum\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{/,
  /^\s+(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/,
  /^\s+(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|struct|trait|impl|func)\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)/,
];

// Tier 4: Named exceptions & error types anywhere on a line (fallback)
const EXCEPTION_SYMBOL_PATTERN =
  /\b([A-Z][A-Za-z0-9]*(?:Error|Exception|Fault|Violation|Failure))\b/;

const MARKDOWN_HEADING_RE = /^\s{0,3}#{1,4}\s+(.+?)\s*#*\s*$/;

const TAP_LINE_RE =
  /^\s*(?:TAP\s+version\s+\d+|#\s*Subtest:|(?:not\s+)?ok\s+\d+\s*(?:-|—|$)|1\.\.\d+\s*$|#\s*(?:tests|suites|pass|fail|cancelled|skipped|todo|duration_ms)\s+\d+)/i;

const CODE_SYNTAX_LINE_RE =
  /^\s*(?:(?:async\s+)?def\s+[A-Za-z_][A-Za-z0-9_]*\s*\(|class\s+[A-Za-z_][A-Za-z0-9_]*\s*[:({]|from\s+[A-Za-z0-9_.]+\s+import\s+|(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|interface|enum)\s+[A-Za-z_$]|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|struct|trait|impl|func)\s+|set\s+-[euo]|export\s+[A-Z_][A-Z0-9_]*=)/;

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

function normalizeLabelPath(label: string): string {
  return label
    .trim()
    .replace(/(?:\s*(?:\([^)]*\)|\[[^\]]*\]))+\s*$/, '')
    .trim()
    .replace(/[?#].*$/, '')
    .replace(/:\d+(?:-\d+)?$/, '')
    .trim();
}

function extractLabelExtension(label: string): string | null {
  const stripped = normalizeLabelPath(label);
  if (stripped.length === 0) return null;
  const match = /\.([A-Za-z0-9]{1,12})$/.exec(stripped);
  return match && match[1] ? `.${match[1].toLowerCase()}` : null;
}

function extractLabelBasename(label: string): string {
  const stripped = normalizeLabelPath(label);
  const lastSlash = Math.max(stripped.lastIndexOf('/'), stripped.lastIndexOf('\\'));
  const afterSlash = lastSlash >= 0 ? stripped.slice(lastSlash + 1) : stripped;
  const colonIdx = afterSlash.lastIndexOf(':');
  return (colonIdx >= 0 ? afterSlash.slice(colonIdx + 1) : afterSlash).toLowerCase();
}

function looksLikeCodeOrTap(lines: string[]): boolean {
  if (lines.length === 0) return false;
  if (/^#!/.test(lines[0] ?? '')) return true;

  let inFence = false;
  const limit = Math.min(lines.length, 150);
  for (let i = 0; i < limit; i++) {
    const line = lines[i] ?? '';
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    if (TAP_LINE_RE.test(line) || CODE_SYNTAX_LINE_RE.test(line)) {
      return true;
    }
  }
  return false;
}

function shouldExtractMarkdownHeadings(
  lines: string[],
  kind: PageKind,
  label: string,
  hasJson: boolean,
): boolean {
  if (hasJson) return false;
  const ext = extractLabelExtension(label);
  const base = extractLabelBasename(label);
  const kindStr: string = kind;

  if (CODE_CONFIG_BASENAMES.has(base)) return false;
  if (ext !== null && (CODE_CONFIG_EXTENSIONS.has(ext) || LOG_EXTENSIONS.has(ext))) {
    return false;
  }
  if (ext !== null && MARKDOWN_EXTENSIONS.has(ext)) {
    return true;
  }

  const isDocKind =
    kindStr === 'document' ||
    kindStr === 'web' ||
    kindStr === 'memory' ||
    kindStr === 'summary' ||
    kindStr === 'external';
  const isTxt = ext === '.txt';

  if (!isTxt && !isDocKind) {
    return false;
  }

  return !looksLikeCodeOrTap(lines);
}

function shouldScanErrorLines(kind: PageKind, label: string): boolean {
  const ext = extractLabelExtension(label);
  const base = extractLabelBasename(label);
  const kindStr: string = kind;

  // Explicit log/error file extensions always scan for diagnostic failures
  if (ext !== null && LOG_EXTENSIONS.has(ext)) {
    return true;
  }

  const isSourceOrDocExt =
    CODE_CONFIG_BASENAMES.has(base) ||
    (ext !== null && (CODE_CONFIG_EXTENSIONS.has(ext) || MARKDOWN_EXTENSIONS.has(ext)));

  // Tool execution outputs scan for diagnostic errors unless clearly labeled as a source/doc file
  if (kindStr === 'tool_result' || kindStr === 'tool_output') {
    return !isSourceOrDocExt;
  }

  // Ordinary source/doc/extensionless/annotated files, memory, summary, web, and chat pages
  // do not run log error-line classification.
  return false;
}

function isBenignLogLine(trimmedLine: string): boolean {
  if (PASSING_LOG_LINE_PATTERN.test(trimmedLine)) {
    return true;
  }
  if (
    ZERO_ERRORS_LOG_PATTERN.test(trimmedLine) &&
    !/^E\s{2,}/.test(trimmedLine) &&
    !/\bAssertionError\b/.test(trimmedLine)
  ) {
    return true;
  }
  return false;
}

function extractPythonAllExports(lines: string[]): Map<string, number> {
  const order = new Map<string, number>();
  const scanLimit = Math.min(lines.length, 250);

  for (let i = 0; i < scanLimit; i++) {
    const line = lines[i] ?? '';
    const startMatch = /^__all__\s*=\s*([\[(])/.exec(line);
    if (!startMatch) continue;

    const closeChar = startMatch[1] === '[' ? ']' : ')';
    const chunks: string[] = [line];
    if (!line.includes(closeChar)) {
      for (let j = i + 1; j < Math.min(lines.length, i + 60); j++) {
        const nextLine = lines[j] ?? '';
        chunks.push(nextLine);
        if (nextLine.includes(closeChar)) break;
      }
    }

    const block = chunks.join('\n');
    const identRe = /['"]([A-Za-z_][A-Za-z0-9_]*)['"]/g;
    let m: RegExpExecArray | null;
    while ((m = identRe.exec(block)) !== null) {
      const name = m[1];
      if (name && !order.has(name)) {
        order.set(name, order.size);
      }
    }
    break;
  }

  return order;
}

function matchFirstSymbol(line: string, patterns: readonly RegExp[]): string | null {
  for (const pattern of patterns) {
    const m = pattern.exec(line);
    if (m && m[1]) return m[1];
  }
  return null;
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
      const candidate = match[1].trim();
      // Skip pure separator headings like `# ======`, `## ------`, `### ###`
      if (!/[\p{L}\p{N}]/u.test(candidate)) continue;
      pushUnique(headings, candidate, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
    }
    if (headings.length >= MAX_KEY_SYMBOLS) break;
  }
  return headings;
}

/**
 * Deterministic zero-LLM structural digest of a virtual memory page.
 */
export function buildPageDigest(content: string, kind: PageKind, label: string): PageDigest {
  const byteLength =
    typeof Buffer !== 'undefined'
      ? Buffer.byteLength(content, 'utf8')
      : new TextEncoder().encode(content).byteLength;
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

  // 2. Inspect Markdown headings only on actual Markdown / documentation pages
  const isMarkdownDoc = shouldExtractMarkdownHeadings(lines, kind, label, jsonInfo !== null);
  const headings = isMarkdownDoc ? extractMarkdownHeadings(lines) : [];
  if (headings.length > 0) {
    for (const h of headings) {
      pushUnique(keySymbols, h, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
    }
  }

  // 3. Scan lines for genuine errors/failures (on logs/tool outputs only) and tiered code symbols
  const scanErrors = shouldScanErrorLines(kind, label);
  const pyAllOrder = isMarkdownDoc || jsonInfo ? new Map<string, number>() : extractPythonAllExports(lines);
  const tier1aCap = pyAllOrder.size > 0 ? 128 : MAX_KEY_SYMBOLS;
  const tier1aSymbols: string[] = [];
  const tier1bSymbols: string[] = [];
  const tier2aSymbols: string[] = [];
  const tier2bSymbols: string[] = [];
  const tier3Symbols: string[] = [];
  const tier4Symbols: string[] = [];

  let inFence = false;
  const scanLimit = Math.min(lines.length, 4000);
  for (let i = 0; i < scanLimit; i++) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;

    if (isMarkdownDoc && /^\s*```/.test(line)) {
      inFence = !inFence;
      continue;
    }

    if (
      scanErrors &&
      errorLines.length < MAX_ERROR_LINES &&
      !isBenignLogLine(trimmed) &&
      ERROR_LINE_PATTERN.test(trimmed)
    ) {
      pushUnique(errorLines, trimmed, MAX_ERROR_LINES, MAX_ERROR_LINE_LEN);
    }

    if (isMarkdownDoc && inFence) continue;
    if (jsonInfo !== null) continue;

    if (tier1aSymbols.length < tier1aCap) {
      const sym1a = matchFirstSymbol(line, TIER1A_SYMBOL_PATTERNS);
      if (sym1a) {
        pushUnique(tier1aSymbols, sym1a, tier1aCap, MAX_SYMBOL_LEN);
        continue;
      }
    }

    if (tier1bSymbols.length < MAX_KEY_SYMBOLS) {
      const sym1b = matchFirstSymbol(line, TIER1B_SYMBOL_PATTERNS);
      if (sym1b) {
        pushUnique(tier1bSymbols, sym1b, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
        continue;
      }
    }

    if (tier2aSymbols.length < MAX_KEY_SYMBOLS) {
      const sym2a = matchFirstSymbol(line, TIER2A_SYMBOL_PATTERNS);
      if (sym2a) {
        pushUnique(tier2aSymbols, sym2a, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
        continue;
      }
    }

    if (tier2bSymbols.length < MAX_KEY_SYMBOLS) {
      const sym2b = matchFirstSymbol(line, TIER2B_SYMBOL_PATTERNS);
      if (sym2b) {
        pushUnique(tier2bSymbols, sym2b, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
        continue;
      }
    }

    if (tier3Symbols.length < MAX_KEY_SYMBOLS) {
      const sym3 = matchFirstSymbol(line, TIER3_SYMBOL_PATTERNS);
      if (sym3) {
        pushUnique(tier3Symbols, sym3, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
        continue;
      }
    }

    if (tier4Symbols.length < MAX_KEY_SYMBOLS) {
      const excMatch = EXCEPTION_SYMBOL_PATTERN.exec(line);
      if (excMatch && excMatch[1]) {
        pushUnique(tier4Symbols, excMatch[1], MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
      }
    }
  }

  // Prioritize Python `__all__` declarations first within Tier 1A when present
  if (pyAllOrder.size > 0 && tier1aSymbols.length > 1) {
    const inAll: string[] = [];
    const others: string[] = [];
    for (const sym of tier1aSymbols) {
      if (pyAllOrder.has(sym)) {
        inAll.push(sym);
      } else {
        others.push(sym);
      }
    }
    inAll.sort((a, b) => (pyAllOrder.get(a) ?? 0) - (pyAllOrder.get(b) ?? 0));
    tier1aSymbols.splice(0, tier1aSymbols.length, ...inAll, ...others);
  }

  // Merge tiered declarations into keySymbols (code declarations ahead of generic exception matches)
  for (const bucket of [
    tier1aSymbols,
    tier1bSymbols,
    tier2aSymbols,
    tier2bSymbols,
    tier3Symbols,
    tier4Symbols,
  ]) {
    if (keySymbols.length >= MAX_KEY_SYMBOLS) break;
    for (const sym of bucket) {
      pushUnique(keySymbols, sym, MAX_KEY_SYMBOLS, MAX_SYMBOL_LEN);
      if (keySymbols.length >= MAX_KEY_SYMBOLS) break;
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
      if (!/[\p{L}\p{N}]/u.test(candidate)) continue;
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
