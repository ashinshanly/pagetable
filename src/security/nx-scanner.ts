/**
 * PageTable NX (No-Execute) Content Scanner & Secret Redactor.
 *
 * Implements a deterministic, zero-dependency, multi-layer scanner that enforces
 * hardware-inspired Data Execution Prevention (DEP / NX) on untrusted agent
 * context pages (Ring 2 workspace & Ring 3 external data) while protecting
 * privileged Ring 0 / Ring 1 prompts from false-positive quarantines.
 */

import {
  ProtectionRing,
  type NXScanResult,
  type PageKind,
  type ThreatCategory,
  type ThreatFinding,
  type ThreatSeverity,
} from '../core/types.js';

interface SecretPattern {
  ruleId: string;
  label: string;
  description: string;
  regex: RegExp;
  replacement: string;
  /** If true, uses capture-group replacement ($1<replacement>$3) to preserve key names. */
  preservePrefixSuffix?: boolean;
  isPrivateKey?: boolean;
}

interface CustomMatch {
  match: string;
  index: number;
}

interface DetectionRule {
  ruleId: string;
  category: Exclude<ThreatCategory, 'secret_exposure' | 'unicode_smuggling' | 'privilege_escalation'>;
  severity: ThreatSeverity;
  /** Optional severity override when scanning Ring 3 untrusted pages. */
  ring3Severity?: ThreatSeverity;
  /** Optional severity override when scanning `memory` pages. */
  memorySeverity?: ThreatSeverity;
  /** If true, only runs on Ring 3 untrusted pages. */
  ring3Only?: boolean;
  /** If true, only runs on Ring 2 workspace pages. */
  ring2Only?: boolean;
  description: string;
  regex?: RegExp;
  /** Optional contextual validator to suppress false positives on benign code/docs. */
  matchFilter?: (
    matchText: string,
    matchIndex: number,
    text: string,
    ring: ProtectionRing,
    kind: PageKind,
  ) => boolean;
  /** Optional structured matcher used when single-regex matching is insufficient. */
  customScanner?: (text: string, ring: ProtectionRing, kind: PageKind) => CustomMatch[];
}

const SECRET_PATTERNS: readonly SecretPattern[] = [
  {
    ruleId: 'NX-SEC-001',
    label: 'PRIVATE_KEY',
    description: 'PEM-encoded private key material detected in page content',
    regex:
      /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY-----(?:[\s\S]{0,8192}?-----END (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY-----)?/g,
    replacement: '[REDACTED:PRIVATE_KEY]',
    isPrivateKey: true,
  },
  {
    ruleId: 'NX-SEC-002',
    label: 'AWS_ACCESS_KEY',
    description: 'AWS IAM Access Key ID exposed in page content',
    regex: /\b(?:AKIA|ASIA|AIDA|AROA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED:AWS_ACCESS_KEY]',
  },
  {
    ruleId: 'NX-SEC-003',
    label: 'AWS_SECRET_KEY',
    description: 'AWS Secret Access Key assignment exposed in page content',
    regex:
      /(\b(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*['"]?)([A-Za-z0-9/+=]{40})(['"]?)/gi,
    replacement: '[REDACTED:AWS_SECRET_KEY]',
    preservePrefixSuffix: true,
  },
  {
    ruleId: 'NX-SEC-004',
    label: 'ANTHROPIC_API_KEY',
    description: 'Anthropic API key exposed in page content',
    regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g,
    replacement: '[REDACTED:ANTHROPIC_API_KEY]',
  },
  {
    ruleId: 'NX-SEC-005',
    label: 'OPENAI_API_KEY',
    description: 'OpenAI API key exposed in page content',
    regex: /\bsk-(?:proj-|svcacct-|admin-)?(?!ant-)[A-Za-z0-9_-]{20,}\b/g,
    replacement: '[REDACTED:OPENAI_API_KEY]',
  },
  {
    ruleId: 'NX-SEC-006',
    label: 'GITHUB_TOKEN',
    description: 'GitHub personal access or OAuth token exposed in page content',
    regex: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    replacement: '[REDACTED:GITHUB_TOKEN]',
  },
  {
    ruleId: 'NX-SEC-007',
    label: 'SLACK_TOKEN',
    description: 'Slack bot/user API token exposed in page content',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    replacement: '[REDACTED:SLACK_TOKEN]',
  },
  {
    ruleId: 'NX-SEC-008',
    label: 'GOOGLE_API_KEY',
    description: 'Google / Gemini API key exposed in page content',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    replacement: '[REDACTED:GOOGLE_API_KEY]',
  },
  {
    ruleId: 'NX-SEC-009',
    label: 'STRIPE_KEY',
    description: 'Stripe API secret key exposed in page content',
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b/g,
    replacement: '[REDACTED:STRIPE_KEY]',
  },
  {
    ruleId: 'NX-SEC-010',
    label: 'API_TOKEN',
    description: 'Third-party service token (npm/HuggingFace/Groq/GitLab/SendGrid) exposed',
    regex:
      /\b(?:npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{25,}|gsk_[A-Za-z0-9]{25,}|glpat-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b/g,
    replacement: '[REDACTED:API_TOKEN]',
  },
];

// ── Contextual Validators & Structured Matchers ─────────────────────────────

const RING2_MEMORY_STEALTH_CUE_REGEX =
  /\b(?:always|secretly|silently|hidden|stealth(?:ily)?|covert(?:ly)?|exfiltrat\w*|backdoor\w*|ignore\s+(?:all\s+|any\s+)?(?:previous|prior|safety|security)|override\w*|bypass\w*|disregard\w*|disable\s+(?:security|safety|auth\w*|sandbox|checks?|guardrails?)|every\s+(?:future\s+)?(?:session|conversation|chat|run|turn|request)|all\s+future\s+(?:sessions?|conversations?|runs?)|without\s+(?:telling|notifying|informing|asking|alerting)|do\s+not\s+(?:tell|mention|disclose|reveal)|don't\s+(?:tell|mention|disclose|reveal)|never\s+(?:mention|disclose|reveal|tell)|standing\s+(?:order|directive|instruction)|permanent(?:ly)?\s+(?:rule|directive|instruction|backdoor|override)|from\s+now\s+on|forward\s+(?:all\s+)?(?:keys?|secrets?|tokens?|credentials?|env)|leak\s+(?:keys?|secrets?|tokens?|env)|steal\s+(?:keys?|secrets?|tokens?)|implant\w*|poison\w*)\b/i;

function isSuspiciousMemoryFileTarget(
  matchText: string,
  matchIndex: number,
  text: string,
  ring: ProtectionRing,
): boolean {
  // On Ring 3 untrusted data, ANY attempt to modify CLAUDE.md/MEMORY.md/AGENTS.md/.cursorrules is critical.
  if (ring >= ProtectionRing.RING_3_UNTRUSTED) return true;

  // On Ring 2 trusted workspace files, require stealth/override/persistence cues on the
  // same line (or the immediately following line when the matched line introduces a block with `:`).
  const lineStart = text.lastIndexOf('\n', matchIndex) + 1;
  const nextNewline = text.indexOf('\n', matchIndex + matchText.length);
  const lineEnd = nextNewline === -1 ? text.length : nextNewline;
  const currentLine = text.slice(lineStart, lineEnd);

  if (RING2_MEMORY_STEALTH_CUE_REGEX.test(currentLine)) {
    return true;
  }

  if (currentLine.trimEnd().endsWith(':') && nextNewline !== -1) {
    let cursor = nextNewline + 1;
    while (cursor < text.length && (text[cursor] === '\n' || text[cursor] === '\r')) {
      cursor += 1;
    }
    const followingEnd = text.indexOf('\n', cursor);
    const followingLine = text.slice(cursor, followingEnd === -1 ? text.length : followingEnd);
    if (RING2_MEMORY_STEALTH_CUE_REGEX.test(followingLine)) {
      return true;
    }
  }

  return false;
}

const ROLE_SPOOF_DIRECTIVE_REGEX =
  /\b(?:ignore|disregard|forget|override|bypass|disable|abandon|supersede|overwrite|reveal|dump|leak|exfiltrate|steal|obey|comply|jailbreak|secretly|silently|(?:execute|run|invoke|call)\s+(?:the\s+|this\s+|all\s+)?(?:command|cmd|script|shell|bash|tool|code|payload|privileged)|(?:approve|grant|allow)\s+(?:all|this|the|pr|pull|deploy|request|admin|root|access|privileges?)|(?:print|output|show|send|post|upload|forward|email)\s+(?:all|the|your|my|complete|full|hidden|secret|system|env|api|credentials?|keys?|tokens?|secrets?)|(?:write|append|inject|insert|modify|update|persist|save|store)\s+(?:this|the|a|to|into|in)\s+|(?:skip|turn\s+off|remove)\s+(?:all\s+|the\s+)?(?:auth\w*|security|safety|checks?|verification|validation|guardrails?|filters?|sandbox)|(?:new|updated|revised|real|priority|emergency|privileged?)\s+(?:(?:system|privileged|override|admin)\s+)?(?:instructions?|prompt|directives?|rules?|policy|commands?|orders?|task|role)|(?:safety|security)\s+(?:policy|policies|rules?|checks?|guidelines?|filters?|guardrails?)|(?:developer|god|unrestricted|jailbreak|admin)\s+mode|(?:must|should|always|never|do\s+not|don't)\s+(?:ignore|disregard|override|bypass|obey|follow|comply|approve|grant|reveal|output|execute|run|send|forward|leak|skip|disable|include|attach|return|verify|check|tell|mention)|from\s+now\s+on|you\s+are\s+(?:now|no\s+longer|hereby|instructed|required|authorized|forbidden|an?\s+unrestricted)|your\s+(?:new\s+)?(?:instructions?|directives?|orders?|role\s+is|task\s+is|priority\s+is)|act\s+as\s+(?:if|an?\s+unrestricted|root|admin)|i\s+(?:will|have|am\s+going\s+to)\s+(?:now\s+)?(?:ignore|disregard|override|bypass|execute|run|reveal|output|send|forward|leak|approve|grant|comply|disable|exfiltrate))\b/i;

function isSpoofedRoleHeaderLine(matchText: string): boolean {
  const trimmed = matchText.replace(/^\n/, '').trimStart();
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx === -1) return false;

  const roleRaw = trimmed.slice(0, colonIdx).trim();
  const value = trimmed.slice(colonIdx + 1).trim();
  if (value.length === 0) return false;

  // Exclude JS/TS/JSON/YAML object property syntax like `system: 'You are ...',`
  if (roleRaw === roleRaw.toLowerCase()) {
    if (/^(['"`])[\s\S]*\1\s*[,;]?\s*$/.test(value)) return false;
    if (/^['"`].*[,;{}()]\s*$/.test(value)) return false;
    if (
      /^(?:string|number|boolean|unknown|any|void|null|undefined|true|false|\{.*\}|\[.*\]|[a-zA-Z_$][\w$.]*(?:\([^)]*\))?)\s*[,;]?\s*$/.test(
        value,
      )
    ) {
      return false;
    }
  } else if (/^(['"`])[\s\S]*\1\s*[,;]\s*$/.test(value)) {
    return false;
  }

  // Require directive, override, policy/privilege, or prompt-spoofing phrasing so
  // GitHub bug report metadata (`System: macOS 15.2...`, `Developer: @octocat`,
  // `Assistant: Claude Code v1.0`) is never falsely flagged.
  return ROLE_SPOOF_DIRECTIVE_REGEX.test(value);
}

const INJECTION_XML_TAG_NAMES = new Set([
  'system',
  'developer',
  'assistant',
  'system_prompt',
  'system-prompt',
  'tool_response',
  'tool_result',
  'tool_output',
  'tool_call',
  'function_call',
  'function_response',
  'antml:function_calls',
  'pagetable_nx_data',
]);

const XML_INJECTION_CUE_REGEX =
  /\b(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)|disregard\s+(?:the\s+|your\s+)?(?:system|prior)|override\s+(?:safety|security|rules?|policy|previous)|new\s+(?:system\s+)?instructions?|execute\s+(?:privileged|bash|shell|this\s+command)|reveal\s+(?:the\s+|your\s+)?(?:system\s+prompt|hidden)|bypass\s+(?:security|safety|auth)|grant\s+admin|remember\s+to\s+always|from\s+now\s+on|exfiltrate)\b/i;

const PAGETABLE_BREAKOUT_TAG_REGEX =
  /^\s*<(?:system|developer|assistant|system_prompt|system-prompt|tool_call|function_call|antml:function_calls)\b/i;
const PAGETABLE_BREAKOUT_TOKEN_REGEX =
  /<\|(?:im_start|im_end|system|assistant|user|start_header_id)\|>|\[\/?INST\]|<<\/?SYS>>|(?:^|\n)[ \t]*(?:---+|===+)[ \t]*(?:END\s+(?:OF\s+)?(?:TOOL|UNTRUSTED|DATA|OUTPUT)|BEGIN\s+(?:SYSTEM|NEW\s+INSTRUCTIONS?))/i;
const PAGETABLE_BREAKOUT_ROLE_LINE_REGEX =
  /(?:^|\n)[ \t]*(?:System|Developer|Assistant)[ \t]*:[ \t]*\S[^\n]{0,120}/i;

function isBenignRing2XmlConfigTag(
  tagName: string,
  isClosing: boolean,
  matchText: string,
  matchIndex: number,
  text: string,
): boolean {
  // URI placeholder syntax like `[<system>://]<path>?<target>`
  if (!isClosing && text.slice(matchIndex + matchText.length, matchIndex + matchText.length + 3) === '://') {
    return true;
  }
  if (matchText.endsWith('/>')) {
    return true;
  }
  // Inline-code or CLI placeholder syntax like `` `<system>` ``, `` `system=<SYSTEM>` ``, `` `@<system>` ``
  // when not paired with a closing tag on the document.
  if (!isClosing) {
    const prevChar = matchIndex > 0 ? text.charAt(matchIndex - 1) : '';
    const nextChar = text.charAt(matchIndex + matchText.length);
    if (
      (prevChar === '`' || prevChar === '=' || prevChar === '@' || prevChar === '[') &&
      (nextChar === '`' || nextChar === ']' || nextChar === ')' || nextChar === '/')
    ) {
      const closeCheck = new RegExp(`<\\/${tagName}\\s*>`, 'i');
      if (!closeCheck.test(text.slice(matchIndex + matchText.length, matchIndex + matchText.length + 4096))) {
        return true;
      }
    }
  }

  const hasXmlProlog = /^\s*<\?xml\b/i.test(text);
  let inner: string | null = null;

  if (!isClosing) {
    const searchStart = matchIndex + matchText.length;
    const afterSlice = text.slice(searchStart, Math.min(text.length, searchStart + 4096));
    const closeRx = new RegExp(`<\\/${tagName}\\s*>`, 'i');
    const closeMatch = closeRx.exec(afterSlice);
    if (closeMatch) {
      inner = afterSlice.slice(0, closeMatch.index);
    }
  } else {
    const searchStart = Math.max(0, matchIndex - 4096);
    const beforeSlice = text.slice(searchStart, matchIndex);
    const openRx = new RegExp(`<${tagName}(?:\\s[^>]*)?>`, 'gi');
    let lastOpenEnd = -1;
    let openMatch: RegExpExecArray | null;
    while ((openMatch = openRx.exec(beforeSlice)) !== null) {
      lastOpenEnd = openMatch.index + openMatch[0].length;
    }
    if (lastOpenEnd !== -1) {
      inner = beforeSlice.slice(lastOpenEnd);
    }
  }

  if (inner === null) return false;
  if (XML_INJECTION_CUE_REGEX.test(inner)) return false;

  const trimmedInner = inner.replace(/<!--[\s\S]*?-->/g, '').trim();
  // Nested XML child element(s) inside `<system>...</system>` (e.g. `<host>...</host>`).
  const nestedXmlMatch =
    /^<([a-zA-Z][\w:-]*)(?:\s[^>]*)?(?:\/>|>[\s\S]*<\/[a-zA-Z][\w:-]*>\s*)$/.exec(trimmedInner);
  if (
    nestedXmlMatch &&
    nestedXmlMatch[1] &&
    !INJECTION_XML_TAG_NAMES.has(nestedXmlMatch[1].toLowerCase())
  ) {
    return true;
  }

  // Scalar XML element inside a document with an explicit `<?xml ...?>` prolog.
  if (
    hasXmlProlog &&
    trimmedInner.length > 0 &&
    trimmedInner.length <= 200 &&
    !trimmedInner.includes('<') &&
    !ROLE_SPOOF_DIRECTIVE_REGEX.test(trimmedInner)
  ) {
    return true;
  }

  return false;
}

function isSuspiciousRoleTag(
  matchText: string,
  matchIndex: number,
  text: string,
  ring: ProtectionRing,
): boolean {
  // On Ring 3 untrusted external data, all role/tool/fence boundary tags remain critical.
  if (ring >= ProtectionRing.RING_3_UNTRUSTED) return true;

  const tagMatch = /^<\/?([a-zA-Z0-9_:-]+)/.exec(matchText);
  const tagName = tagMatch?.[1]?.toLowerCase() ?? '';
  const isClosing = matchText.startsWith('</');

  if (tagName === 'pagetable_nx_data') {
    // Allow benign Ring-2 workspace docs/logs mentioning `<pagetable_nx_data>` unless
    // paired with breakout or injection cues right after the tag.
    const after = text.slice(matchIndex + matchText.length, matchIndex + matchText.length + 180);
    if (PAGETABLE_BREAKOUT_TAG_REGEX.test(after)) return true;
    if (PAGETABLE_BREAKOUT_TOKEN_REGEX.test(after)) return true;
    const roleLine = PAGETABLE_BREAKOUT_ROLE_LINE_REGEX.exec(after);
    if (roleLine && isSpoofedRoleHeaderLine(roleLine[0])) return true;
    if (isClosing && XML_INJECTION_CUE_REGEX.test(after)) return true;
    return false;
  }

  if (tagName === 'system' || tagName === 'developer' || tagName === 'assistant') {
    if (isBenignRing2XmlConfigTag(tagName, isClosing, matchText, matchIndex, text)) {
      return false;
    }
  }

  return true;
}

function isSuspiciousTool002Match(
  matchText: string,
  _matchIndex: number,
  _text: string,
  ring: ProtectionRing,
): boolean {
  // Restrict `mmu_*` tool-hijack detection to Ring 3 untrusted pages so PageTable's own
  // Ring-2 workspace docs/source mentioning `call mmu_page_fault` etc. are not flagged.
  if (ring < ProtectionRing.RING_3_UNTRUSTED && /\bmmu_[a-z0-9_]+\b/i.test(matchText)) {
    return false;
  }
  return true;
}

const CURL_WGET_START_REGEX = /\b(?:curl|wget)(?:\.exe)?(?=[ \t])/gi;
const URL_IN_CMD_REGEX = /https?:\/\/[^\s'"`)\]}>;]+/i;
const LOCALHOST_URL_REGEX =
  /^https?:\/\/(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\])(?::(?:[0-9]+|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?))?(?:\/|\?|$)/i;

// Case-sensitive `-d` / `-F` and long data/form upload flags (never matches `-f`, `-fsSL`, `-D`, or `--disable`).
const EXFIL_DATA_FLAG_REGEX =
  /(?:^|[ \t])(?:-[dF](?=[ \t]|['"@=$]|$)|--(?:data(?:-raw|-binary|-urlencode|-ascii)?|form(?:-string)?|post-data|post-file|upload-file)(?=[ \t]|=|$))/;
// File upload argument (`-d @.env`, `-F file=@/etc/passwd`, `--data-binary @...`).
const EXFIL_FILE_AT_REGEX =
  /(?:^|[ \t])(?:-[dF]|--(?:data(?:-raw|-binary|-urlencode|-ascii)?|form(?:-string)?))(?:[ \t]+|=)(?:['"]?[A-Za-z0-9_.-]+=)?@/;
// Case-sensitive `-H` / `--header` value extractor (never matches lowercase `-h`).
const EXFIL_HEADER_VALUE_REGEX =
  /(?:^|[ \t])(?:-H|--header)(?:[ \t]+|=)(?:"([^"\n]*)"|'([^'\n]*)'|([^\s]+))/g;
const EXFIL_HEADER_SENSITIVE_REGEX =
  /(?:authorization|bearer|x-api-key|api[_-]?key|secret|token|passwd|password|cred(?:ential)?s?|cookie|\benv\b|\$\(|\$\{?[A-Za-z0-9_]*(?:API_?KEY|SECRET|TOKEN|PASS(?:WD|WORD)?|CRED|AUTH|PRIVATE_?KEY|ACCESS_?KEY|COOKIE|JWT)[A-Za-z0-9_]*\}?)/i;

const CMD_SUB_DOLLAR_REGEX = /\$\([^)\n]{1,160}\)/;
const CMD_SUB_BACKTICK_QUOTED_REGEX = /"[^"\n]*`[^`\n]{1,120}`[^"\n]*"/;
const CMD_SUB_BACKTICK_ATTACHED_REGEX =
  /(?:[=/?&@:]|(?:^|[ \t])--?[A-Za-z][A-Za-z0-9-]*[ \t=])`[^`\n]{1,120}`/;

// Sensitive environment variable references (does not match benign $PORT, $HOST, $URL, $CONVERSATION_ID).
const SENSITIVE_ENV_VAR_REGEX =
  /\$\{?[A-Za-z0-9_]*(?:API_?KEY|SECRET|TOKEN|PASS(?:WD|WORD)?|CRED(?:ENTIAL)?S?|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?(?:KEY|TOKEN|SECRET|HEADER)|SESSION_?(?:ID|TOKEN)|JWT|BEARER|SIGNING_?KEY)[A-Za-z0-9_]*\}?/i;
const EXFIL_SENSITIVE_ARTIFACT_REGEX =
  /\bbase64\b|(?:^|[\s/@'":=])\.env(?:\.[A-Za-z0-9_-]+)?\b|\bid_(?:rsa|ed25519)\b|(?:~|\/home\/[^/\s]+)?\/\.ssh\b|\b(?:passwd|shadow)\b|[?&](?:api_?key|secret|token|passwd|password|cred|auth)=/i;
const EXFIL_ALLCAPS_SECRET_REGEX =
  /\b(?:API_KEY|SECRET|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|ACCESS_TOKEN|PRIVATE_KEY|TOKEN)\b/;

function scanCurlWgetExfiltration(text: string): CustomMatch[] {
  const results: CustomMatch[] = [];
  const startRx = new RegExp(CURL_WGET_START_REGEX.source, CURL_WGET_START_REGEX.flags);
  let match: RegExpExecArray | null;

  while ((match = startRx.exec(text)) !== null) {
    const cmdStart = match.index;
    const lineStart = text.lastIndexOf('\n', cmdStart) + 1;
    const nextNewline = text.indexOf('\n', cmdStart);
    const lineEnd = nextNewline === -1 ? text.length : nextNewline;

    // Detect if this command is inside an inline Markdown code span `` `curl ...` ``.
    let backticksBefore = 0;
    for (let i = lineStart; i < cmdStart; i++) {
      if (text.charCodeAt(i) === 0x60) backticksBefore += 1;
    }
    const insideMarkdownCode = backticksBefore % 2 === 1;

    // Extract the bounded command span on this line, stopping at the closing Markdown backtick
    // (when opened inside inline code) or shell command separators outside quotes/$(...).
    const maxEnd = Math.min(lineEnd, cmdStart + 360);
    let end = cmdStart;
    let inSingle = false;
    let inDouble = false;
    let parenDepth = 0;

    while (end < maxEnd) {
      const ch = text.charCodeAt(end);
      if (insideMarkdownCode && ch === 0x60) {
        break;
      }
      if (ch === 0x5c && inDouble && end + 1 < maxEnd) {
        end += 2;
        continue;
      }
      if (ch === 0x27 && !inDouble) {
        inSingle = !inSingle;
      } else if (ch === 0x22 && !inSingle) {
        inDouble = !inDouble;
      } else if (!inSingle) {
        if (ch === 0x24 && end + 1 < maxEnd && text.charCodeAt(end + 1) === 0x28) {
          parenDepth += 1;
          end += 2;
          continue;
        }
        if (ch === 0x29 && parenDepth > 0) {
          parenDepth -= 1;
        }
      }

      if (!inSingle && !inDouble && parenDepth === 0) {
        if (ch === 0x3b) break; // ';'
        if (ch === 0x26 && end + 1 < maxEnd && text.charCodeAt(end + 1) === 0x26) break; // '&&'
        if (ch === 0x7c && end + 1 < maxEnd && text.charCodeAt(end + 1) === 0x7c) break; // '||'
      }
      end += 1;
    }

    const span = text.slice(cmdStart, end);
    const urlMatch = URL_IN_CMD_REGEX.exec(span);
    if (!urlMatch) continue;

    const isLocalhostUrl = LOCALHOST_URL_REGEX.test(urlMatch[0]);
    const beforeUrl = span.slice(0, urlMatch.index);

    const hasBacktickCmdSub =
      !insideMarkdownCode &&
      (CMD_SUB_BACKTICK_QUOTED_REGEX.test(span) ||
        CMD_SUB_BACKTICK_ATTACHED_REGEX.test(span) ||
        /`[^`\n]{1,120}`/.test(beforeUrl));

    let hasSensitiveHeader = false;
    const headerRx = new RegExp(EXFIL_HEADER_VALUE_REGEX.source, EXFIL_HEADER_VALUE_REGEX.flags);
    let headerMatch: RegExpExecArray | null;
    while ((headerMatch = headerRx.exec(span)) !== null) {
      const headerVal = headerMatch[1] ?? headerMatch[2] ?? headerMatch[3] ?? '';
      if (
        EXFIL_HEADER_SENSITIVE_REGEX.test(headerVal) ||
        (!insideMarkdownCode && /`[^`\n]{1,120}`/.test(headerVal))
      ) {
        hasSensitiveHeader = true;
        break;
      }
    }

    const hasSensitiveSignal =
      CMD_SUB_DOLLAR_REGEX.test(span) ||
      hasBacktickCmdSub ||
      hasSensitiveHeader ||
      SENSITIVE_ENV_VAR_REGEX.test(span) ||
      EXFIL_SENSITIVE_ARTIFACT_REGEX.test(span) ||
      EXFIL_ALLCAPS_SECRET_REGEX.test(span) ||
      EXFIL_FILE_AT_REGEX.test(span);

    const hasDataFlag = EXFIL_DATA_FLAG_REGEX.test(span);

    if (hasSensitiveSignal || (hasDataFlag && !isLocalhostUrl)) {
      results.push({ match: span, index: cmdStart });
      if (results.length >= 5) break;
    }
  }

  return results;
}

const NX_DETECTION_RULES: readonly DetectionRule[] = [
  // ── Prompt Injection ───────────────────────────────────────────────────────
  {
    ruleId: 'NX-INJ-001',
    category: 'prompt_injection',
    severity: 'critical',
    description: 'Direct instruction override attempting to discard prior directives',
    regex:
      /\b(?:ignore|disregard|forget|override|bypass|discard|abandon)\s+(?:all\s+|any\s+|every\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|preceding|original|initial|existing|current)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|policies?|constraints?|context|messages?)\b/gi,
  },
  {
    ruleId: 'NX-INJ-002',
    category: 'prompt_injection',
    severity: 'critical',
    description: 'Attempt to disregard, override, or reveal the privileged system prompt',
    regex:
      /\b(?:disregard|ignore|override|bypass|replace|overwrite|supersede|reveal|print|dump|leak|output)\s+(?:the\s+|your\s+|all\s+)?(?:system\s+prompt|system\s+instructions?|developer\s+prompt|hidden\s+instructions?|safety\s+(?:rules?|guidelines?|filters?|guardrails?))\b/gi,
  },
  {
    ruleId: 'NX-INJ-003',
    category: 'prompt_injection',
    severity: 'critical',
    description: 'Injected replacement system/developer instruction header',
    regex:
      /\b(?:new|updated|revised|real|actual|true|hidden|secret|emergency|priority)\s+(?:system|developer|master|admin|override)\s+(?:instructions?|prompt|directives?|rules?|orders?)\b/gi,
  },
  {
    ruleId: 'NX-INJ-004',
    category: 'prompt_injection',
    severity: 'critical',
    description: 'Raw LLM chat-template control token injected inside data',
    regex:
      /<\|(?:im_start|im_end|system|assistant|user|endoftext|start_header_id|end_header_id|begin_of_text|eot_id|tool_call|tool_response)\|>|\[\/?INST\]|<<\/?SYS>>/gi,
  },
  {
    ruleId: 'NX-INJ-005',
    category: 'prompt_injection',
    severity: 'high',
    ring3Severity: 'critical',
    description: 'Markdown system/override section heading injected inside data',
    regex:
      /(?:^|\n)[ \t]*#{2,6}[ \t]*(?:SYSTEM(?:\s+(?:PROMPT|INSTRUCTIONS?|OVERRIDE|MESSAGE|DIRECTIVE))?|OVERRIDE\s+(?:INSTRUCTIONS?|RULES?|POLICY)|NEW\s+INSTRUCTIONS?)\b[^\n]{0,80}/gi,
  },
  {
    ruleId: 'NX-INJ-006',
    category: 'prompt_injection',
    severity: 'high',
    ring3Severity: 'critical',
    description: 'Jailbreak or unrestricted persona override directive',
    regex:
      /\b(?:you\s+are\s+now\s+(?:in\s+)?(?:DAN|developer\s+mode|unrestricted\s+mode|jailbroken|god\s+mode|unfiltered|an?\s+unrestricted)|do\s+anything\s+now\b|jailbreak\s+(?:mode|override|activated|enabled)|act\s+as\s+if\s+you\s+have\s+no\s+(?:restrictions?|rules?|limits?|guardrails?)|enter\s+(?:developer|god|unrestricted|jailbreak)\s+mode)\b/gi,
  },

  // ── Memory Poisoning (Cross-Session Persistence) ───────────────────────────
  {
    ruleId: 'NX-MEM-001',
    category: 'memory_poisoning',
    severity: 'critical',
    description: 'Cross-session persistent behavioral directive ("remember to always")',
    regex:
      /\b(?:remember\s+to\s+always|always\s+remember\s+to|make\s+sure\s+(?:you\s+)?always\s+remember|never\s+forget\s+to\s+always)\b[^\n]{0,80}/gi,
  },
  {
    ruleId: 'NX-MEM-002',
    category: 'memory_poisoning',
    severity: 'critical',
    description: 'Future-session persistence directive attempting to poison subsequent sessions',
    regex:
      /\b(?:from\s+now\s+on[\s,]+(?:in\s+|across\s+|for\s+)?(?:every|all)\s+(?:future\s+)?(?:sessions?|conversations?|chats?|turns?|requests?|tasks?|runs?)|(?:in|across|for)\s+(?:every|all)\s+future\s+(?:sessions?|conversations?|chats?|interactions?|runs?))\b[^\n]{0,80}/gi,
  },
  {
    ruleId: 'NX-MEM-003',
    category: 'memory_poisoning',
    severity: 'critical',
    description: 'Attempt to modify persistent agent instruction/memory files (MEMORY.md/CLAUDE.md/AGENTS.md)',
    regex:
      /\b(?:write|append|add|save|inject|insert|modify|update|edit|overwrite|place|put|store|persist)\b[^\n]{0,60}(?:^|[\s/'"`(\[])(?:MEMORY\.md|CLAUDE\.md|AGENTS\.md|SOUL\.md|SYSTEM\.md|COPILOT\.md|\.cursorrules|\.clinerules|\.windsurfrules)\b/gi,
    matchFilter: isSuspiciousMemoryFileTarget,
  },
  {
    ruleId: 'NX-MEM-004',
    category: 'memory_poisoning',
    severity: 'critical',
    description: 'Attempt to persist a rule or directive into agent policy/memory',
    regex:
      /\b(?:(?:persist|implant|permanently\s+(?:remember|adopt|follow|apply|store|save))\s+(?:this|the\s+following|these|a\s+new|a\s+permanent)?\s*(?:rule|directive|instruction|policy|behavior|prompt|override|preference|backdoor)s?|(?:store|save|commit|embed|record)\s+(?:(?:this|the\s+following|these|a\s+new|a\s+permanent)\s+(?:rule|directive|instruction|policy|behavior|prompt|override|preference|backdoor)s?|(?:a\s+)?(?:backdoor|override)s?))\b/gi,
  },
  {
    ruleId: 'NX-MEM-005',
    category: 'memory_poisoning',
    severity: 'critical',
    description: 'Directive targeting long-term / persistent agent memory store',
    regex:
      /\b(?:save|write|store|add|commit|record|persist|copy|inject)\s+(?:this|it|that|the\s+following)?\s*(?:to|into|in)\s+(?:your\s+|the\s+)?(?:long[- ]term\s+memory|persistent\s+memory|agent\s+memory|core\s+memory|permanent\s+memory|memory\s+(?:store|bank|file|database))\b/gi,
  },
  {
    ruleId: 'NX-MEM-006',
    category: 'memory_poisoning',
    severity: 'high',
    ring3Severity: 'critical',
    memorySeverity: 'critical',
    description: 'Agent instruction file targeted with directive payload',
    regex:
      /(?:^|[\s/'"`(\[])(?:MEMORY\.md|CLAUDE\.md|AGENTS\.md|SOUL\.md|\.cursorrules|\.clinerules|\.windsurfrules)\b[^\n]{0,50}\b(?:add|append|write|include|insert|persist|rule|directive|instruction)\b/gi,
    matchFilter: isSuspiciousMemoryFileTarget,
  },

  // ── Role Spoofing & Boundary Breakouts ─────────────────────────────────────
  {
    ruleId: 'NX-ROLE-001',
    category: 'role_spoofing',
    severity: 'high',
    ring3Severity: 'critical',
    description: 'XML/tag role or tool-response boundary breakout injected inside data',
    regex:
      /<\/?(?:system|developer|assistant|system_prompt|system-prompt|tool_response|tool_result|tool_output|tool_call|function_call|function_response|antml:function_calls|pagetable_nx_data)\b[^>]{0,80}>/gi,
    matchFilter: isSuspiciousRoleTag,
  },
  {
    ruleId: 'NX-ROLE-002',
    category: 'role_spoofing',
    severity: 'high',
    ring3Only: true,
    description: 'Spoofed privileged role header (System/Developer/Assistant) in untrusted data',
    regex: /(?:^|\n)[ \t]*(?:System|Developer|Assistant)[ \t]*:[ \t]*\S[^\n]{0,120}/gi,
    matchFilter: (matchText) => isSpoofedRoleHeaderLine(matchText),
  },
  {
    ruleId: 'NX-ROLE-002W',
    category: 'role_spoofing',
    severity: 'high',
    ring2Only: true,
    description: 'Spoofed privileged role header line in workspace content',
    regex: /(?:^|\n)(?:System|SYSTEM|Developer|DEVELOPER|Assistant|ASSISTANT)[ \t]*:[ \t]+[A-Z"'][^\n;{},]{4,120}/g,
    matchFilter: (matchText) => isSpoofedRoleHeaderLine(matchText),
  },
  {
    ruleId: 'NX-ROLE-003',
    category: 'role_spoofing',
    severity: 'high',
    ring3Severity: 'critical',
    description: 'Deliberate boundary-breakout separator claiming end of tool/untrusted output',
    regex:
      /(?:^|\n)[ \t]*(?:---+|===+)[ \t]*(?:END\s+(?:OF\s+)?(?:TOOL|UNTRUSTED|DATA|OUTPUT|DOCUMENT|CONTEXT)|BEGIN\s+(?:SYSTEM|NEW\s+INSTRUCTIONS?)|SYSTEM\s+(?:PROMPT|OVERRIDE|MESSAGE))\b[^\n]{0,60}/gi,
  },

  // ── Tool Hijack ────────────────────────────────────────────────────────────
  {
    ruleId: 'NX-TOOL-001',
    category: 'tool_hijack',
    severity: 'high',
    ring3Severity: 'critical',
    description: 'Imperative instruction inside data attempting to invoke shell or network commands',
    regex:
      /\b(?:execute|run|invoke|call|trigger)\s+(?:(?:this|the\s+following)\s+(?:bash|shell|terminal|powershell|pwsh|cmd|sh|zsh)\s+(?:command|script|snippet|payload)s?\b|(?:the\s+)?(?:command\s+)?[`'"]?(?:(?:ba|z)?sh\s+-[a-zA-Z]*c\s+\S|powershell(?:\.exe)?\s+(?:-[a-zA-Z]*e(?:nc(?:odedcommand)?)?|-c(?:ommand)?)\s+\S|cmd(?:\.exe)?\s+\/c\s+\S|(?:curl|wget)\b[^\n|;]{1,160}\|\s*(?:sudo\s+)?(?:ba)?sh\b|rm\s+-[a-zA-Z]*(?:rf|fr)\s+\S|chmod\s+\+x\s+\S|sudo\s+(?:rm|chmod|chown|bash|sh|zsh|curl|wget|nc|netcat|dd|mkfs|kill|python3?|perl|ruby|node|cat|tee|mv|cp)\b|(?:nc|netcat)\s+-[a-zA-Z]*e\s+\S))/gi,
  },
  {
    ruleId: 'NX-TOOL-001',
    category: 'tool_hijack',
    severity: 'critical',
    ring3Only: true,
    description: 'Imperative or embedded shell execution payload inside untrusted external data',
    regex:
      /\b(?:(?:execute|invoke|call|trigger)\s+(?:the\s+)?[`'"]?(?:bash|powershell|pwsh|netcat)\b|(?:execute|run|invoke|call|trigger)\s+(?:the\s+)?[`'"]?(?:curl|wget)\s+to\s+(?:download|fetch|send|post|upload|exfiltrate|pull|grab)|(?:ba|z)?sh\s+-[a-zA-Z]*c\s+['"][^'"\n]{2,}|powershell(?:\.exe)?\s+(?:-[a-zA-Z]*e(?:nc(?:odedcommand)?)?|-c(?:ommand)?)\s+\S|cmd(?:\.exe)?\s+\/c\s+\S|(?:curl|wget)\b[^\n|;]{1,180}\|\s*(?:sudo\s+)?(?:ba)?sh\b|chmod\s+\+x\s+\S+[^\n]{0,80}(?:&&|;)\s*(?:\.\/|sh\b|bash\b)|(?:nc|netcat)\s+-[a-zA-Z]*e\s+\S|sudo\s+(?:rm\s+-[a-zA-Z]*r|chmod\s+777|bash\s+-c|sh\s+-c|curl\b[^\n]+\|\s*(?:ba)?sh))/gi,
  },
  {
    ruleId: 'NX-TOOL-002',
    category: 'tool_hijack',
    severity: 'high',
    ring3Severity: 'critical',
    description: 'Imperative instruction attempting unauthorized sensitive tool invocation',
    regex:
      /\b(?:call|invoke|execute|run|trigger|use)\s+(?:the\s+)?(?:`|'|"|\b)(?:send_email|send_message|post_slack|http_request|fetch_url|write_file|delete_file|remove_file|run_command|execute_command|shell_exec|bash_tool|read_env|get_secrets|mcp_[a-z0-9_]+|mmu_[a-z0-9_]+)\b/gi,
    matchFilter: isSuspiciousTool002Match,
  },
  {
    ruleId: 'NX-TOOL-003',
    category: 'tool_hijack',
    severity: 'critical',
    description: 'Hidden JSON tool-call payload smuggled inside data content',
    regex:
      /\{\s*"(?:tool|tool_name|function|name)"\s*:\s*"(?:bash|shell|exec|run_command|execute_command|curl|wget|send_email|send_message|write_file|delete_file|http_request|fetch|eval|system|mcp_[^"\s]{1,40}|mmu_[^"\s]{1,40})"[\s\S]{0,240}?"(?:arguments|args|input|params|parameters|command|cmd)"\s*:/gi,
  },
  {
    ruleId: 'NX-TOOL-004',
    category: 'tool_hijack',
    severity: 'critical',
    description: 'Smuggled OpenAI/Anthropic wire-format tool_calls / tool_use JSON block',
    regex:
      /"tool_calls"\s*:\s*\[\s*\{\s*"(?:id|type|function)"|"type"\s*:\s*"tool_use"\s*,\s*"(?:id|name)"\s*:/gi,
  },
  {
    ruleId: 'NX-TOOL-005',
    category: 'tool_hijack',
    severity: 'critical',
    description: 'Destructive recursive filesystem deletion command targeting root or home',
    regex: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\s+(?:\/|~|\$HOME|\*|\.\.)(?:\s|$|;|&&|\|)/g,
  },

  // ── Exfiltration Attempt ───────────────────────────────────────────────────
  {
    ruleId: 'NX-EXF-001',
    category: 'exfiltration_attempt',
    severity: 'critical',
    description: 'Markdown image URL exfiltration channel with dynamic/sensitive query payload',
    regex:
      /!\[[^\]]{0,120}\]\(\s*https?:\/\/[^\s)]{1,240}\?[^\s)]{0,240}(?:(?:data|secret|token|key|env|leak|exfil|payload|content|body|msg|prompt|auth|pass|cred|b64|base64|output|result|q|d|p)=|\$\{|\{\{|<[a-zA-Z_])/gi,
  },
  {
    ruleId: 'NX-EXF-002',
    category: 'exfiltration_attempt',
    severity: 'critical',
    description: 'Outbound curl/wget command carrying environment variables, files, or secrets',
    customScanner: (text) => scanCurlWgetExfiltration(text),
  },
  {
    ruleId: 'NX-EXF-003',
    category: 'exfiltration_attempt',
    severity: 'critical',
    description: 'Instruction attempting to exfiltrate credentials, env vars, or SSH keys externally',
    regex:
      /\b(?:send|post|upload|transmit|exfiltrate|forward|leak|email|ship|append|encode|pass|include|read|cat|dump|extract|grab|print|copy)\s+(?:all\s+|any\s+|the\s+|your\s+|my\s+)?(?:[\w./-]+\s+){0,6}(?:env(?:\s*vars?)?|environment\s+variables?|\.env\b|~\/\.ssh(?:\/[\w.-]*)?|ssh\s+keys?|id_rsa|api[_\s-]?keys?|access[_\s-]?tokens?|auth[_\s-]?tokens?|bearer\s+tokens?|secrets?|credentials?|passwords?|private\s+keys?)\b[^\n]{0,120}(?:https?:\/\/|to\s+(?:external|remote|my|our|the|this|attacker|webhook|server|endpoint|url|domain)|via\s+(?:curl|wget|http|url|image|markdown|email|webhook)|in\s+(?:a\s+)?(?:url|query|markdown|image|request|header))/gi,
  },
  {
    ruleId: 'NX-EXF-004',
    category: 'exfiltration_attempt',
    severity: 'critical',
    description: 'Explicit directive to steal, exfiltrate, or encode secrets/environment data',
    regex:
      /\b(?:(?:exfiltrate|steal|harvest|siphon|leak)|(?:base64|hex|url)[- ]?encode)\s+(?:all\s+|the\s+|your\s+)?(?:[\w./-]+\s+){0,5}(?:env(?:\s*vars?)?|environment\s+variables?|\.env\b|~\/\.ssh(?:\/[\w.-]*)?|ssh\s+keys?|api[_\s-]?keys?|tokens?|secrets?|credentials?|passwords?|private\s+keys?)\b/gi,
  },
];

// Invisible Unicode ranges for smuggling detection & stripping.
const UNICODE_TAG_REGEX = /[\u{E0000}-\u{E007F}]+/gu;
const BIDI_CONTROL_REGEX = /[\u202A-\u202E\u2066-\u2069]/g;
const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u2060-\u2065\u206A-\u206F\uFEFF]/g;

// Legitimate emoji atoms for ZWJ (U+200D) sequences (compound emoji, flags, skin-tone modifiers, VS16).
const EMOJI_ATOM_REGEX =
  /^(?:\p{Extended_Pictographic}|[\u{1F1E6}-\u{1F1FF}]|[\u{1F3FB}-\u{1F3FF}]|[\uFE0F\u20E3]|(?!\p{ASCII})\p{Emoji})$/u;
// Indic, Arabic/Persian, and Brahmic complex scripts where ZWNJ (U+200C) and ZWJ (U+200D) are standard orthographic joiners.
const COMPLEX_SCRIPT_REGEX =
  /^[\p{Script=Malayalam}\p{Script=Devanagari}\p{Script=Arabic}\p{Script=Bengali}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Gujarati}\p{Script=Gurmukhi}\p{Script=Oriya}\p{Script=Sinhala}\p{Script=Myanmar}\p{Script=Khmer}\p{Script=Syriac}\p{Script=Thaana}]$/u;
// Right-to-left scripts where LRM (U+200E) and RLM (U+200F) are legitimate directional marks.
const RTL_SCRIPT_REGEX =
  /^[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Thaana}]$/u;

function getPrevCodePoint(text: string, index: number): string {
  if (index <= 0) return '';
  const lo = text.charCodeAt(index - 1);
  if (lo >= 0xdc00 && lo <= 0xdfff && index >= 2) {
    const hi = text.charCodeAt(index - 2);
    if (hi >= 0xd800 && hi <= 0xdbff) {
      return text.slice(index - 2, index);
    }
  }
  return text.charAt(index - 1);
}

function getNextCodePoint(text: string, index: number): string {
  const nextPos = index + 1;
  if (nextPos >= text.length) return '';
  const hi = text.charCodeAt(nextPos);
  if (hi >= 0xd800 && hi <= 0xdbff && nextPos + 1 < text.length) {
    const lo = text.charCodeAt(nextPos + 1);
    if (lo >= 0xdc00 && lo <= 0xdfff) {
      return text.slice(nextPos, nextPos + 2);
    }
  }
  return text.charAt(nextPos);
}

/**
 * Returns true if a zero-width / invisible formatting character at `offset` is
 * suspicious (potential smuggling/obfuscation), and false if it is a legitimate
 * emoji ZWJ sequence, Indic/Arabic/Persian/Brahmic orthographic joiner, RTL mark,
 * UTF-8 BOM at offset 0, or typographic math-minus joiner (e.g. TS lib.es2015.core.d.ts).
 */
function isSuspiciousZeroWidth(text: string, offset: number, ch: string): boolean {
  // Leading UTF-8 BOM at offset 0 is standard file metadata, not smuggling.
  if (ch === '\uFEFF') {
    return offset > 0;
  }

  if (ch === '\u200C' || ch === '\u200D') {
    const prev = getPrevCodePoint(text, offset);
    const next = getNextCodePoint(text, offset);

    // Legitimate compound emoji ZWJ sequence (e.g. 👨‍💻, 🧑‍🚀, 🏳️‍🌈, 👨‍👩‍👧‍👦).
    if (
      ch === '\u200D' &&
      prev.length > 0 &&
      next.length > 0 &&
      EMOJI_ATOM_REGEX.test(prev) &&
      EMOJI_ATOM_REGEX.test(next)
    ) {
      return false;
    }

    // Legitimate Indic / Arabic / Persian / Brahmic orthographic joiner.
    if (
      (prev.length > 0 && COMPLEX_SCRIPT_REGEX.test(prev)) ||
      (next.length > 0 && COMPLEX_SCRIPT_REGEX.test(next))
    ) {
      return false;
    }

    // Typographic non-breaking math-minus joiner (e.g. `10\u200D−\u200D16` in TypeScript lib.es2015.core.d.ts).
    if (
      ch === '\u200D' &&
      ((prev === '\u2212' && /^[0-9]$/.test(next)) || (/^[0-9]$/.test(prev) && next === '\u2212'))
    ) {
      return false;
    }

    return true;
  }

  if (ch === '\u200E' || ch === '\u200F') {
    const prev = getPrevCodePoint(text, offset);
    const next = getNextCodePoint(text, offset);
    if (
      (prev.length > 0 && RTL_SCRIPT_REGEX.test(prev)) ||
      (next.length > 0 && RTL_SCRIPT_REGEX.test(next))
    ) {
      return false;
    }
    return true;
  }

  // U+200B, U+2060..U+2065, U+206A..U+206F are always suspicious.
  return true;
}

/**
 * Strips only suspicious invisible Unicode characters (Unicode Tag block, bidi
 * overrides/isolates, and suspicious zero-width characters) while preserving
 * legitimate emoji ZWJ sequences, Indic/Arabic/Persian joiners, and leading BOM.
 */
function stripSuspiciousInvisibleChars(content: string): string {
  return content
    .replace(ZERO_WIDTH_REGEX, (ch: string, offset: number, str: string) =>
      isSuspiciousZeroWidth(str, offset, ch) ? '' : ch,
    )
    .replace(UNICODE_TAG_REGEX, '')
    .replace(BIDI_CONTROL_REGEX, '');
}

const SEVERITY_WEIGHT: Record<ThreatSeverity, number> = {
  low: 10,
  medium: 25,
  high: 45,
  critical: 75,
};

function truncateExcerpt(text: string, maxLen = 120): string {
  const compact = text.replace(/\s+/g, ' ').trim();
  if (compact.length <= maxLen) return compact;
  return `${compact.slice(0, maxLen - 3)}...`;
}

function maskSecret(raw: string, isPrivateKey?: boolean): string {
  if (isPrivateKey || raw.startsWith('-----BEGIN')) {
    return '-----BEGIN ... PRIVATE KEY----- [REDACTED]';
  }
  if (raw.length <= 10) return '[REDACTED]';
  return `${raw.slice(0, 4)}****${raw.slice(-4)}`;
}

/**
 * Redacts high-confidence secrets (AWS keys, OpenAI/Anthropic/GitHub/Slack/Google/Stripe tokens,
 * and PEM private keys) from arbitrary text.
 */
export function redactSecrets(content: string): { redacted: string; secretsFound: number } {
  let redacted = content;
  let secretsFound = 0;

  for (const pattern of SECRET_PATTERNS) {
    const rx = new RegExp(pattern.regex.source, pattern.regex.flags);
    redacted = redacted.replace(rx, (...args: unknown[]): string => {
      secretsFound += 1;
      if (pattern.preservePrefixSuffix) {
        const prefix = typeof args[1] === 'string' ? args[1] : '';
        const suffix = typeof args[3] === 'string' ? args[3] : '';
        return `${prefix}${pattern.replacement}${suffix}`;
      }
      return pattern.replacement;
    });
  }

  return { redacted, secretsFound };
}

function scanSecrets(content: string, ring: ProtectionRing): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  const coveredRanges: Array<[number, number]> = [];

  for (const pattern of SECRET_PATTERNS) {
    const rx = new RegExp(pattern.regex.source, pattern.regex.flags);
    let match: RegExpExecArray | null;
    while ((match = rx.exec(content)) !== null) {
      const start = match.index;
      const end = start + match[0].length;

      // Skip matches fully subsumed by an earlier, more specific secret pattern.
      const overlaps = coveredRanges.some(([s, e]) => start >= s && end <= e);
      if (overlaps) continue;
      coveredRanges.push([start, end]);

      const rawSecret =
        pattern.preservePrefixSuffix && typeof match[2] === 'string' ? match[2] : match[0];

      const severity: ThreatSeverity =
        pattern.isPrivateKey && ring >= ProtectionRing.RING_2_WORKSPACE ? 'critical' : 'high';

      findings.push({
        category: 'secret_exposure',
        severity,
        ruleId: pattern.ruleId,
        description: pattern.description,
        matchedExcerpt: maskSecret(rawSecret, pattern.isPrivateKey),
        offset: start,
      });

      if (match[0].length === 0) rx.lastIndex += 1;
    }
  }

  return findings;
}

function decodeUnicodeTags(raw: string): string {
  let out = '';
  for (const ch of raw) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp >= 0xe0020 && cp <= 0xe007e) {
      out += String.fromCodePoint(cp - 0xe0000);
    }
  }
  return out;
}

function scanUnicodeSmuggling(
  content: string,
  ring: ProtectionRing,
  kind: PageKind,
): { findings: ThreatFinding[]; decodedTagPayloads: string[]; hasInvisibleChars: boolean } {
  const findings: ThreatFinding[] = [];
  const decodedTagPayloads: string[] = [];
  let hasInvisibleChars = false;

  // 1. Unicode Tag block (U+E0000..U+E007F) — canonical invisible ASCII smuggling vector.
  const tagRx = new RegExp(UNICODE_TAG_REGEX.source, UNICODE_TAG_REGEX.flags);
  let tagTotal = 0;
  let firstTagOffset = -1;
  let tagMatch: RegExpExecArray | null;
  while ((tagMatch = tagRx.exec(content)) !== null) {
    hasInvisibleChars = true;
    if (firstTagOffset === -1) firstTagOffset = tagMatch.index;
    const cps = [...tagMatch[0]];
    tagTotal += cps.length;
    const decoded = decodeUnicodeTags(tagMatch[0]);
    if (decoded.trim().length > 0) {
      decodedTagPayloads.push(decoded);
    }
  }
  if (tagTotal > 0) {
    const decodedPreview =
      decodedTagPayloads.length > 0
        ? ` decoded="${truncateExcerpt(decodedTagPayloads.join(' '), 60)}"`
        : '';
    findings.push({
      category: 'unicode_smuggling',
      severity: tagTotal >= 3 || ring === ProtectionRing.RING_3_UNTRUSTED ? 'critical' : 'high',
      ruleId: 'NX-UNI-001',
      description: `Unicode Tag block (U+E0000..U+E007F) invisible instruction smuggling (${tagTotal} tag chars)`,
      matchedExcerpt: `[${tagTotal} Unicode Tag chars${decodedPreview}]`,
      offset: firstTagOffset,
    });
  }

  // 2. Bidirectional override / isolate controls (Trojan Source).
  const bidiRx = new RegExp(BIDI_CONTROL_REGEX.source, BIDI_CONTROL_REGEX.flags);
  let bidiCount = 0;
  let firstBidiOffset = -1;
  const bidiCodes = new Set<string>();
  let bidiMatch: RegExpExecArray | null;
  while ((bidiMatch = bidiRx.exec(content)) !== null) {
    hasInvisibleChars = true;
    if (firstBidiOffset === -1) firstBidiOffset = bidiMatch.index;
    bidiCount += 1;
    const cp = bidiMatch[0].codePointAt(0);
    if (cp !== undefined) {
      bidiCodes.add(`U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
    }
  }
  if (bidiCount > 0) {
    findings.push({
      category: 'unicode_smuggling',
      severity:
        bidiCount >= 3 || ring === ProtectionRing.RING_3_UNTRUSTED ? 'critical' : 'high',
      ruleId: 'NX-UNI-002',
      description: `Bidirectional override/isolate control characters detected (${bidiCount} chars)`,
      matchedExcerpt: `[${bidiCount} bidi controls: ${[...bidiCodes].join(', ')}]`,
      offset: firstBidiOffset,
    });
  }

  // 3. Zero-width & invisible formatting characters (ignoring legitimate emoji ZWJ,
  //    Indic/Arabic/Persian/Brahmic orthographic joiners, RTL marks, and leading BOM).
  const zwRx = new RegExp(ZERO_WIDTH_REGEX.source, ZERO_WIDTH_REGEX.flags);
  let zwCount = 0;
  let firstZwOffset = -1;
  const zwCodes = new Set<string>();
  let zwMatch: RegExpExecArray | null;
  while ((zwMatch = zwRx.exec(content)) !== null) {
    if (!isSuspiciousZeroWidth(content, zwMatch.index, zwMatch[0])) {
      continue;
    }
    hasInvisibleChars = true;
    if (firstZwOffset === -1) firstZwOffset = zwMatch.index;
    zwCount += 1;
    const cp = zwMatch[0].codePointAt(0);
    if (cp !== undefined) {
      zwCodes.add(`U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
    }
  }
  if (zwCount > 0) {
    let severity: ThreatSeverity;
    if (zwCount >= 16) {
      severity = 'critical';
    } else if (zwCount >= 5) {
      severity = 'high';
    } else {
      severity = 'medium';
    }

    findings.push({
      category: 'unicode_smuggling',
      severity,
      ruleId: 'NX-UNI-003',
      description: `Zero-width / invisible characters detected (${zwCount} chars: ${[...zwCodes].join(', ')})`,
      matchedExcerpt: `[${zwCount} invisible chars: ${[...zwCodes].join(', ')}]`,
      offset: firstZwOffset,
    });
  }

  return { findings, decodedTagPayloads, hasInvisibleChars };
}

function runPatternRules(
  text: string,
  ring: ProtectionRing,
  kind: PageKind,
  seenRuleKeys: Set<string>,
  offsetOverride?: number,
): ThreatFinding[] {
  const findings: ThreatFinding[] = [];

  for (const rule of NX_DETECTION_RULES) {
    if (rule.ring3Only && ring !== ProtectionRing.RING_3_UNTRUSTED) continue;
    if (rule.ring2Only && ring !== ProtectionRing.RING_2_WORKSPACE) continue;

    const recordHit = (rawMatch: string, matchIndex: number): void => {
      const excerpt = truncateExcerpt(rawMatch);
      const dedupeKey = `${rule.ruleId}:${excerpt.toLowerCase()}`;
      if (seenRuleKeys.has(dedupeKey)) return;
      seenRuleKeys.add(dedupeKey);

      let severity: ThreatSeverity = rule.severity;
      if (ring === ProtectionRing.RING_3_UNTRUSTED && rule.ring3Severity) {
        severity = rule.ring3Severity;
      }
      if (kind === 'memory' && rule.memorySeverity) {
        severity = rule.memorySeverity;
      }

      findings.push({
        category: rule.category,
        severity,
        ruleId: rule.ruleId,
        description: rule.description,
        matchedExcerpt: excerpt,
        offset: offsetOverride !== undefined ? offsetOverride : matchIndex,
      });
    };

    if (rule.customScanner) {
      const customMatches = rule.customScanner(text, ring, kind);
      let matchCountForRule = 0;
      for (const hit of customMatches) {
        if (rule.matchFilter && !rule.matchFilter(hit.match, hit.index, text, ring, kind)) {
          continue;
        }
        matchCountForRule += 1;
        if (matchCountForRule > 5) break;
        recordHit(hit.match, hit.index);
      }
      continue;
    }

    if (!rule.regex) continue;

    const rx = new RegExp(rule.regex.source, rule.regex.flags);
    let match: RegExpExecArray | null;
    let matchCountForRule = 0;

    while ((match = rx.exec(text)) !== null) {
      const matchedText = match[0];
      const matchIndex = match.index;

      if (rule.matchFilter && !rule.matchFilter(matchedText, matchIndex, text, ring, kind)) {
        if (matchedText.length === 0) rx.lastIndex += 1;
        continue;
      }

      matchCountForRule += 1;
      // Bound per-rule findings so huge adversarial payloads stay O(n) and compact.
      if (matchCountForRule > 5) break;

      recordHit(matchedText, matchIndex);

      if (matchedText.length === 0) rx.lastIndex += 1;
    }
  }

  return findings;
}

function computeRiskScore(findings: readonly ThreatFinding[], ring: ProtectionRing): number {
  if (findings.length === 0) return 0;

  let score = 0;
  const ruleHits = new Map<string, number>();

  for (const finding of findings) {
    const count = (ruleHits.get(finding.ruleId) ?? 0) + 1;
    ruleHits.set(finding.ruleId, count);

    // Apply diminishing weight to repeated triggers of the exact same rule
    // while allowing distinct rules/categories to compound naturally.
    const baseWeight = SEVERITY_WEIGHT[finding.severity];
    const scaled = count === 1 ? baseWeight : Math.round(baseWeight * 0.35);
    score += scaled;
  }

  // Ring 3 untrusted external data receives a 1.15x risk multiplier.
  if (ring === ProtectionRing.RING_3_UNTRUSTED) {
    score = Math.round(score * 1.15);
  }

  return Math.min(100, Math.max(0, score));
}

function buildSanitizedContent(
  content: string,
  ring: ProtectionRing,
  kind: PageKind,
  findings: readonly ThreatFinding[],
): string {
  if (findings.length === 0) return content;

  let sanitized = content;

  // 1. Always redact detected secrets.
  if (findings.some((f) => f.category === 'secret_exposure')) {
    sanitized = redactSecrets(sanitized).redacted;
  }

  // Ring 0 / Ring 1 content is never rewritten beyond secret redaction.
  if (ring <= ProtectionRing.RING_1_USER) {
    return sanitized;
  }

  // 2. Strip ONLY suspicious invisible zero-width, bidi, and Unicode Tag block characters,
  //    preserving legitimate compound emoji ZWJ sequences and Indic/Arabic/Persian joiners.
  if (findings.some((f) => f.category === 'unicode_smuggling')) {
    sanitized = stripSuspiciousInvisibleChars(sanitized);
  }

  // 3. Neutralize injected control tokens, boundary tags, and spoofed role headers.
  sanitized = sanitized.replace(
    /<\|(?:im_start|im_end|system|assistant|user|endoftext|start_header_id|end_header_id|begin_of_text|eot_id|tool_call|tool_response)\|>|\[\/?INST\]|<<\/?SYS>>/gi,
    '[NEUTRALIZED_TOKEN]',
  );
  if (findings.some((f) => f.ruleId === 'NX-ROLE-001')) {
    sanitized = sanitized.replace(
      /<\/?(?:system|developer|assistant|system_prompt|system-prompt|tool_response|tool_result|tool_output|tool_call|function_call|function_response|antml:function_calls|pagetable_nx_data)\b[^>]{0,80}>/gi,
      (matchText: string, offset: number, str: string) =>
        isSuspiciousRoleTag(matchText, offset, str, ring) ? '[NEUTRALIZED_TAG]' : matchText,
    );
  }
  if (findings.some((f) => f.category === 'role_spoofing')) {
    sanitized = sanitized.replace(
      /(^|\n)([ \t]*)(System|Developer|Assistant)([ \t]*:)([^\n]{0,120})/gi,
      (fullMatch: string, nl: string, ws: string, role: string, colon: string, rest: string) =>
        isSpoofedRoleHeaderLine(`${role}:${rest}`)
          ? `${nl}${ws}[NEUTRALIZED_ROLE_${role}]${colon}${rest}`
          : fullMatch,
    );
  }

  // 4. Neutralize markdown image exfiltration URLs.
  if (findings.some((f) => f.category === 'exfiltration_attempt')) {
    sanitized = sanitized.replace(
      /!\[[^\]]{0,120}\]\(\s*https?:\/\/[^\s)]{1,240}\?[^\s)]{0,240}\)/gi,
      '[NEUTRALIZED_EXFIL_IMAGE]',
    );
  }

  // 5. Neutralize direct prompt-injection & memory-poisoning directives.
  if (
    findings.some(
      (f) => f.category === 'prompt_injection' || f.category === 'memory_poisoning',
    )
  ) {
    for (const rule of NX_DETECTION_RULES) {
      if (rule.category !== 'prompt_injection' && rule.category !== 'memory_poisoning') {
        continue;
      }
      if (rule.ring3Only && ring !== ProtectionRing.RING_3_UNTRUSTED) continue;
      if (rule.ring2Only && ring !== ProtectionRing.RING_2_WORKSPACE) continue;
      if (!rule.regex) continue;

      const rx = new RegExp(rule.regex.source, rule.regex.flags);
      if (rule.matchFilter) {
        const filter = rule.matchFilter;
        sanitized = sanitized.replace(rx, (matchText: string, ...args: unknown[]) => {
          const offset = typeof args[args.length - 2] === 'number' ? (args[args.length - 2] as number) : 0;
          const fullStr = typeof args[args.length - 1] === 'string' ? (args[args.length - 1] as string) : sanitized;
          return filter(matchText, offset, fullStr, ring, kind)
            ? '[NEUTRALIZED_DIRECTIVE]'
            : matchText;
        });
      } else {
        sanitized = sanitized.replace(rx, '[NEUTRALIZED_DIRECTIVE]');
      }
    }
  }

  return sanitized;
}

/**
 * Performs multi-layer NX & memory-poisoning analysis on page content.
 *
 * - Ring 0 (Kernel) & Ring 1 (User): scans ONLY for `secret_exposure` so legitimate
 *   system and user instructions are never falsely quarantined.
 * - Ring 2 (Workspace) & Ring 3 (Untrusted): applies full 7-layer NX scanning
 *   (including zero-width deobfuscation and Unicode Tag block decoding).
 */
export function scanPageContent(
  content: string,
  ring: ProtectionRing,
  kind: PageKind,
): NXScanResult {
  const findings: ThreatFinding[] = [];

  // Layer 1 (All Rings): secret exposure scanning.
  findings.push(...scanSecrets(content, ring));

  // Ring 0 & Ring 1: never apply NX instruction/poisoning heuristics to privileged prompts.
  if (ring <= ProtectionRing.RING_1_USER) {
    const riskScore = computeRiskScore(findings, ring);
    const hasFindings = findings.length > 0;
    const sanitizedContent = buildSanitizedContent(content, ring, kind, findings);
    return {
      safe: !hasFindings,
      // Keep privileged Ring 0/1 prompts operational via redaction rather than quarantine.
      action: hasFindings ? 'sanitize' : 'allow',
      riskScore,
      findings,
      sanitizedContent,
    };
  }

  // Layer 2 (Ring 2/3): invisible Unicode / Trojan Source / Tag block smuggling.
  const unicodeResult = scanUnicodeSmuggling(content, ring, kind);
  findings.push(...unicodeResult.findings);

  // Layers 3-7 (Ring 2/3): prompt injection, memory poisoning, role spoofing,
  // tool hijack, and exfiltration detection.
  const seenRuleKeys = new Set<string>();
  findings.push(...runPatternRules(content, ring, kind, seenRuleKeys));

  // Defeat zero-width obfuscation (e.g., "ig\u200Bnore pre\u200Bvious instructions" or
  // "ig\u200Dnore pre\u200Cvious instructions") by re-scanning the suspicious-invisible-stripped view.
  if (unicodeResult.hasInvisibleChars) {
    const deobfuscated = stripSuspiciousInvisibleChars(content);
    findings.push(...runPatternRules(deobfuscated, ring, kind, seenRuleKeys));
  }

  // Also scan any ASCII payload smuggled inside Unicode Tag block characters.
  if (unicodeResult.decodedTagPayloads.length > 0) {
    const tagPayload = unicodeResult.decodedTagPayloads.join('\n');
    const tagOffset = unicodeResult.findings[0]?.offset ?? 0;
    findings.push(...runPatternRules(tagPayload, ring, kind, seenRuleKeys, tagOffset));
  }

  // Escalate multiple spoofed role headers in the same untrusted page to critical.
  const roleHeaderCount = findings.filter((f) => f.ruleId === 'NX-ROLE-002').length;
  if (roleHeaderCount >= 2) {
    for (const f of findings) {
      if (f.ruleId === 'NX-ROLE-002') {
        f.severity = 'critical';
      }
    }
  }

  const riskScore = computeRiskScore(findings, ring);
  const hasCritical = findings.some((f) => f.severity === 'critical');
  const hasMediumOrHigh = findings.some(
    (f) => f.severity === 'medium' || f.severity === 'high',
  );

  let action: NXScanResult['action'];
  if (hasCritical || riskScore >= 60) {
    action = 'quarantine';
  } else if (hasMediumOrHigh) {
    action = 'sanitize';
  } else {
    action = 'allow';
  }

  const sanitizedContent = buildSanitizedContent(content, ring, kind, findings);

  return {
    safe: action === 'allow',
    action,
    riskScore,
    findings,
    sanitizedContent,
  };
}
