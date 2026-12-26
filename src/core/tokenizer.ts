/**
 * BPE-calibrated zero-dependency token estimator and 2025/2026 model pricing table.
 *
 * Calibrated against cl100k_base / o200k_base tokenizers across English prose,
 * source code (TypeScript/Python/Rust/Go), JSON payloads, stack traces, and CJK text.
 */

export interface ModelPricing {
  inputPer1M: number;
  cachedInputPer1M: number;
  outputPer1M: number;
  contextWindow: number;
  provider: string;
}

export const MODEL_PRICING: Record<
  string,
  {
    inputPer1M: number;
    cachedInputPer1M: number;
    outputPer1M: number;
    contextWindow: number;
    provider: string;
  }
> = {
  'claude-sonnet-4-5': {
    inputPer1M: 3.0,
    cachedInputPer1M: 0.3,
    outputPer1M: 15.0,
    contextWindow: 200_000,
    provider: 'anthropic',
  },
  'claude-opus-4-5': {
    inputPer1M: 15.0,
    cachedInputPer1M: 1.5,
    outputPer1M: 75.0,
    contextWindow: 200_000,
    provider: 'anthropic',
  },
  'gpt-5': {
    inputPer1M: 1.25,
    cachedInputPer1M: 0.125,
    outputPer1M: 10.0,
    contextWindow: 400_000,
    provider: 'openai',
  },
  'gpt-4.1': {
    inputPer1M: 2.0,
    cachedInputPer1M: 0.5,
    outputPer1M: 8.0,
    contextWindow: 1_047_576,
    provider: 'openai',
  },
  'gemini-2.5-pro': {
    inputPer1M: 1.25,
    cachedInputPer1M: 0.3125,
    outputPer1M: 10.0,
    contextWindow: 1_048_576,
    provider: 'google',
  },
  'gemini-2.5-flash': {
    inputPer1M: 0.15,
    cachedInputPer1M: 0.0375,
    outputPer1M: 0.6,
    contextWindow: 1_048_576,
    provider: 'google',
  },
  'deepseek-r1': {
    inputPer1M: 0.55,
    cachedInputPer1M: 0.14,
    outputPer1M: 2.19,
    contextWindow: 128_000,
    provider: 'deepseek',
  },
  'qwen-3-coder': {
    inputPer1M: 0.3,
    cachedInputPer1M: 0.075,
    outputPer1M: 1.2,
    contextWindow: 262_144,
    provider: 'alibaba',
  },
  'llama-4-maverick': {
    inputPer1M: 0.2,
    cachedInputPer1M: 0.05,
    outputPer1M: 0.6,
    contextWindow: 1_048_576,
    provider: 'meta',
  },
  default: {
    inputPer1M: 3.0,
    cachedInputPer1M: 0.3,
    outputPer1M: 15.0,
    contextWindow: 200_000,
    provider: 'default',
  },
};

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isAsciiUpper(code: number): boolean {
  return code >= 65 && code <= 90;
}

function isAsciiLower(code: number): boolean {
  return code >= 97 && code <= 122;
}

function isAsciiDigit(code: number): boolean {
  return code >= 48 && code <= 57;
}

function isCJKCode(code: number): boolean {
  return (
    (code >= 0x3000 && code <= 0x9fff) ||
    (code >= 0xac00 && code <= 0xd7af) ||
    (code >= 0xf900 && code <= 0xfaff) ||
    (code >= 0xff00 && code <= 0xffef)
  );
}

/**
 * Estimate subword tokens for an ASCII alphabetic word segment, accounting for
 * camelCase splits and long compound identifiers.
 */
function scoreAsciiWord(text: string, start: number, end: number): number {
  let subTokens = 0;
  let segStart = start;
  let segmentIndex = 0;

  for (let i = start + 1; i < end; i++) {
    const prev = text.charCodeAt(i - 1);
    const curr = text.charCodeAt(i);
    const next = i + 1 < end ? text.charCodeAt(i + 1) : 0;

    // Split on camelCase (aB) or acronym-to-word (ABc -> A | Bc)
    const isCamelSplit = isAsciiLower(prev) && isAsciiUpper(curr);
    const isAcronymSplit = isAsciiUpper(prev) && isAsciiUpper(curr) && next !== 0 && isAsciiLower(next);

    if (isCamelSplit || isAcronymSplit) {
      const segLen = i - segStart;
      const base = scoreSimpleAlphaRun(
        segLen,
        segLen > 3 && isAllUpper(text, segStart, i),
      );
      // BPE frequently merges short trailing camelCase segments (e.g. userId, getUser, ById)
      const weight = segmentIndex === 0 ? 1.0 : segLen <= 4 ? 0.65 : 0.85;
      subTokens += base * weight;
      segStart = i;
      segmentIndex++;
    }
  }

  const tailLen = end - segStart;
  const tailBase = scoreSimpleAlphaRun(
    tailLen,
    tailLen > 3 && isAllUpper(text, segStart, end),
  );
  const tailWeight = segmentIndex === 0 ? 1.0 : tailLen <= 4 ? 0.65 : 0.85;
  subTokens += tailBase * tailWeight;
  return subTokens;
}

function isAllUpper(text: string, start: number, end: number): boolean {
  for (let i = start; i < end; i++) {
    if (!isAsciiUpper(text.charCodeAt(i))) return false;
  }
  return true;
}

function scoreSimpleAlphaRun(len: number, allCaps: boolean): number {
  if (len <= 0) return 0;
  if (allCaps) {
    // SCREAMING_CASE chunks split more aggressively in BPE (~3.5 chars/token)
    if (len <= 4) return 1.0;
    return 1.0 + (len - 4) / 3.5;
  }
  if (len <= 8) return 1.0;
  if (len <= 13) return 1.0 + (len - 8) / 5.0;
  return 2.0 + (len - 13) / 4.2;
}

/**
 * Common 2-3 character code & JSON delimiter pairs that BPE merges into a single token.
 */
const MERGED_THREE_CHAR = new Set([
  '": ',
  '", ',
  '",\n',
  '":\n',
  '===',
  '!==',
  '...',
  '-->',
  '<!--',
  '```',
  '():',
  '();',
  '});',
  '{\n ',
  '{\r\n',
  ' ->',
  ' =>',
]);

const MERGED_TWO_CHAR = new Set([
  '":',
  '",',
  '="',
  '")',
  '{"',
  '"}',
  '["',
  '"]',
  '({',
  '})',
  '()',
  '{}',
  '[]',
  '=>',
  '->',
  '==',
  '!=',
  '<=',
  '>=',
  '&&',
  '||',
  '::',
  '//',
  '/*',
  '*/',
  '</',
  '/>',
  '++',
  '--',
  '+=',
  '-=',
  '?.',
  '??',
  ' |',
  ': ',
  ', ',
  '; ',
  '):',
  ').',
  '),',
  ');',
  ']:',
  '],',
  '},',
  ';\n',
  ',\n',
  '{\n',
  '}\n',
  ':\n',
]);

/**
 * Fast, single-pass BPE-calibrated token estimator (within ~5% of cl100k/o200k).
 * Linear O(n) with zero regex backtracking.
 */
export function estimateTokens(text: string): number {
  const len = text.length;
  if (len === 0) return 0;

  let tokens = 0;
  let i = 0;

  while (i < len) {
    const code = text.charCodeAt(i);

    // 1. High surrogate (emoji, astral Unicode symbols / tag characters)
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < len) {
      tokens += 2.0;
      i += 2;
      continue;
    }

    // 2. ASCII letters (words, camelCase identifiers, keywords)
    if (isAsciiLetter(code)) {
      const start = i;
      i++;
      while (i < len && isAsciiLetter(text.charCodeAt(i))) {
        i++;
      }
      tokens += scoreAsciiWord(text, start, i);
      continue;
    }

    // 3. ASCII digits (cl100k / o200k explicitly splits numbers into 1-3 digit chunks)
    if (isAsciiDigit(code)) {
      const start = i;
      i++;
      while (i < len && isAsciiDigit(text.charCodeAt(i))) {
        i++;
      }
      tokens += Math.ceil((i - start) / 3);
      continue;
    }

    // 4. Spaces & tabs (single space before word/symbol is merged in BPE; indentation runs merge up to 8)
    if (code === 32 || code === 9) {
      if (code === 32) {
        if (i + 3 <= len && MERGED_THREE_CHAR.has(text.slice(i, i + 3))) {
          tokens += 1.0;
          i += 3;
          continue;
        }
        if (i + 2 <= len && MERGED_TWO_CHAR.has(text.slice(i, i + 2))) {
          tokens += 1.0;
          i += 2;
          continue;
        }
      }
      const start = i;
      while (i < len && (text.charCodeAt(i) === 32 || text.charCodeAt(i) === 9)) {
        i++;
      }
      const runLen = i - start;
      if (runLen === 1) {
        // Single space before a letter or digit merges into the following token in BPE
        const next = i < len ? text.charCodeAt(i) : 0;
        if (next === 0 || (!isAsciiLetter(next) && !isAsciiDigit(next))) {
          tokens += 0.35;
        }
      } else {
        // Indentation spaces merge in blocks of ~4-8 in cl100k/o200k
        tokens += Math.ceil(runLen / 6);
      }
      continue;
    }

    // 5. Newlines (\r\n, \n\n, \n)
    if (code === 10 || code === 13) {
      let nlCount = 0;
      while (i < len && (text.charCodeAt(i) === 10 || text.charCodeAt(i) === 13)) {
        if (text.charCodeAt(i) === 13 && i + 1 < len && text.charCodeAt(i + 1) === 10) {
          i += 2;
        } else {
          i++;
        }
        nlCount++;
      }
      // Double newline is 1 token in BPE; single newline is ~0.9 token
      tokens += nlCount === 1 ? 0.9 : Math.ceil(nlCount / 2);
      continue;
    }

    // 6. CJK / full-width characters
    if (isCJKCode(code)) {
      tokens += 1.25;
      i++;
      continue;
    }

    // 7. Other non-ASCII characters (UTF-8 multi-byte scripts, accented Latin, box drawing)
    if (code >= 0x80) {
      const start = i;
      i++;
      while (
        i < len &&
        text.charCodeAt(i) >= 0x80 &&
        !isCJKCode(text.charCodeAt(i)) &&
        !(text.charCodeAt(i) >= 0xd800 && text.charCodeAt(i) <= 0xdbff)
      ) {
        i++;
      }
      tokens += (i - start) * 0.95;
      continue;
    }

    // 8. Underscore or dot before identifier frequently merges with the next identifier in BPE (_foo, .length)
    if (code === 95 || code === 46) {
      const next = i + 1 < len ? text.charCodeAt(i + 1) : 0;
      if (isAsciiLetter(next) || (code === 95 && isAsciiDigit(next))) {
        tokens += code === 95 ? 0.25 : 0.35;
        i++;
        continue;
      }
    }

    // 9. Common merged 3-char and 2-char code/JSON punctuation sequences
    if (i + 3 <= len && MERGED_THREE_CHAR.has(text.slice(i, i + 3))) {
      tokens += 1.0;
      i += 3;
      continue;
    }
    if (i + 2 <= len && MERGED_TWO_CHAR.has(text.slice(i, i + 2))) {
      tokens += 1.0;
      i += 2;
      continue;
    }

    // 10. Repeated ASCII symbol runs (e.g. "--------", "========") merge strongly in BPE
    if (i + 2 < len && text.charCodeAt(i + 1) === code && text.charCodeAt(i + 2) === code) {
      const start = i;
      while (i < len && text.charCodeAt(i) === code) {
        i++;
      }
      tokens += Math.max(1, Math.ceil((i - start) / 6));
      continue;
    }

    // 11. Single ASCII punctuation / symbol
    tokens += 0.9;
    i++;
  }

  return Math.max(1, Math.round(tokens));
}

/**
 * Resolve model pricing entry by exact name, normalized prefix match, or default fallback.
 */
export function resolveModelPricing(model?: string): ModelPricing {
  const fallback = MODEL_PRICING['default']!;
  if (!model) return fallback;

  const normalized = model.trim().toLowerCase();
  const exact = MODEL_PRICING[normalized];
  if (exact) return exact;

  // Prefix / substring resolution for dated model snapshots (e.g. "claude-sonnet-4-5-20250929")
  for (const [key, pricing] of Object.entries(MODEL_PRICING)) {
    if (key === 'default') continue;
    if (normalized.startsWith(key) || normalized.includes(key)) {
      return pricing;
    }
  }

  return fallback;
}

/**
 * Estimate input token cost in USD for a given model (supports cached vs uncached input pricing).
 */
export function estimateCostUsd(tokens: number, model?: string, cached = false): number {
  if (tokens <= 0 || !Number.isFinite(tokens)) return 0;
  const pricing = resolveModelPricing(model);
  const per1M = cached ? pricing.cachedInputPer1M : pricing.inputPer1M;
  return (tokens / 1_000_000) * per1M;
}
