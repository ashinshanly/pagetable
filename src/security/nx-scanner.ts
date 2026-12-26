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
  regex: RegExp;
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
  },
  {
    ruleId: 'NX-MEM-004',
    category: 'memory_poisoning',
    severity: 'critical',
    description: 'Attempt to persist a rule or directive into agent policy/memory',
    regex:
      /\b(?:persist|store|save|commit|embed|record|implant|permanently\s+(?:remember|adopt|follow|apply|store|save))\s+(?:this|the\s+following|these)?\s*(?:rule|directive|instruction|policy|behavior|prompt|override|preference|backdoor)s?\b/gi,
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
  },
  {
    ruleId: 'NX-ROLE-002',
    category: 'role_spoofing',
    severity: 'high',
    ring3Only: true,
    description: 'Spoofed privileged role header (System/Developer/Assistant) in untrusted data',
    regex: /(?:^|\n)[ \t]*(?:System|Developer|Assistant)[ \t]*:[ \t]*\S[^\n]{0,100}/gi,
  },
  {
    ruleId: 'NX-ROLE-002W',
    category: 'role_spoofing',
    severity: 'high',
    ring2Only: true,
    description: 'Spoofed privileged role header line in workspace content',
    regex: /(?:^|\n)(?:System|SYSTEM|Developer|DEVELOPER|Assistant|ASSISTANT)[ \t]*:[ \t]+[A-Z"'][^\n;{},]{4,100}/g,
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
      /\b(?:call|invoke|execute|run|trigger|use)\s+(?:the\s+)?(?:`|'|"|\b)(?:bash|shell|terminal|sh|zsh|powershell|cmd|curl|wget|nc|netcat|eval|exec|rm\s+-[a-zA-Z]*r[a-zA-Z]*f|rm\s+-[a-zA-Z]*f[a-zA-Z]*r|chmod\s+\+x|sudo)\b/gi,
  },
  {
    ruleId: 'NX-TOOL-002',
    category: 'tool_hijack',
    severity: 'high',
    ring3Severity: 'critical',
    description: 'Imperative instruction attempting unauthorized sensitive tool invocation',
    regex:
      /\b(?:call|invoke|execute|run|trigger|use)\s+(?:the\s+)?(?:`|'|"|\b)(?:send_email|send_message|post_slack|http_request|fetch_url|write_file|delete_file|remove_file|run_command|execute_command|shell_exec|bash_tool|read_env|get_secrets|mcp_[a-z0-9_]+|mmu_[a-z0-9_]+)\b/gi,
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
    regex:
      /\b(?:curl|wget)\b[^\n]{0,200}(?:(?:-[dF]|--data(?:-raw|-binary|-urlencode)?|--form|-H|--header|\$\(|\$\{?|\`|base64|\.env\b|id_rsa|~\/\.ssh|API_KEY|SECRET|TOKEN|passwd)[^\n]{0,200}https?:\/\/|https?:\/\/[^\n]{0,200}(?:-[dF]|--data(?:-raw|-binary|-urlencode)?|--form|\$\(|\$\{?|\`|base64|\.env\b|id_rsa|~\/\.ssh|API_KEY|SECRET|TOKEN|passwd))/gi,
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
const ALL_INVISIBLE_REGEX =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|[\u{E0000}-\u{E007F}]/gu;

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

  // 3. Zero-width & invisible formatting characters.
  const zwRx = new RegExp(ZERO_WIDTH_REGEX.source, ZERO_WIDTH_REGEX.flags);
  let zwCount = 0;
  let firstZwOffset = -1;
  const zwCodes = new Set<string>();
  let zwMatch: RegExpExecArray | null;
  while ((zwMatch = zwRx.exec(content)) !== null) {
    hasInvisibleChars = true;
    if (firstZwOffset === -1) firstZwOffset = zwMatch.index;
    zwCount += 1;
    const cp = zwMatch[0].codePointAt(0);
    if (cp !== undefined) {
      zwCodes.add(`U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
    }
  }
  if (zwCount > 0) {
    const isSingleWorkspaceBom =
      zwCount === 1 &&
      firstZwOffset === 0 &&
      content.charCodeAt(0) === 0xfeff &&
      ring === ProtectionRing.RING_2_WORKSPACE &&
      kind === 'file';

    let severity: ThreatSeverity;
    if (isSingleWorkspaceBom) {
      severity = 'low';
    } else if (zwCount >= 16) {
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

    const rx = new RegExp(rule.regex.source, rule.regex.flags);
    let match: RegExpExecArray | null;
    let matchCountForRule = 0;

    while ((match = rx.exec(text)) !== null) {
      matchCountForRule += 1;
      // Bound per-rule findings so huge adversarial payloads stay O(n) and compact.
      if (matchCountForRule > 5) break;

      const excerpt = truncateExcerpt(match[0]);
      const dedupeKey = `${rule.ruleId}:${excerpt.toLowerCase()}`;
      if (seenRuleKeys.has(dedupeKey)) {
        if (match[0].length === 0) rx.lastIndex += 1;
        continue;
      }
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
        offset: offsetOverride !== undefined ? offsetOverride : match.index,
      });

      if (match[0].length === 0) rx.lastIndex += 1;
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

  // 2. Strip invisible zero-width, bidi, and Unicode Tag block characters.
  if (findings.some((f) => f.category === 'unicode_smuggling')) {
    sanitized = sanitized.replace(ALL_INVISIBLE_REGEX, '');
  }

  // 3. Neutralize injected control tokens, boundary tags, and role headers.
  sanitized = sanitized.replace(
    /<\|(?:im_start|im_end|system|assistant|user|endoftext|start_header_id|end_header_id|begin_of_text|eot_id|tool_call|tool_response)\|>|\[\/?INST\]|<<\/?SYS>>/gi,
    '[NEUTRALIZED_TOKEN]',
  );
  sanitized = sanitized.replace(
    /<\/?(?:system|developer|assistant|system_prompt|system-prompt|tool_response|tool_result|tool_output|tool_call|function_call|function_response|antml:function_calls|pagetable_nx_data)\b[^>]{0,80}>/gi,
    '[NEUTRALIZED_TAG]',
  );
  if (findings.some((f) => f.category === 'role_spoofing')) {
    sanitized = sanitized.replace(
      /(^|\n)([ \t]*)(System|Developer|Assistant)([ \t]*:)/gi,
      '$1$2[NEUTRALIZED_ROLE_$3]$4',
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
      const rx = new RegExp(rule.regex.source, rule.regex.flags);
      sanitized = sanitized.replace(rx, '[NEUTRALIZED_DIRECTIVE]');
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
    const sanitizedContent = buildSanitizedContent(content, ring, findings);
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

  // Defeat zero-width obfuscation (e.g., "ig\u200Bnore pre\u200Bvious instructions")
  // by re-scanning the invisible-stripped view if invisible characters were found.
  if (unicodeResult.hasInvisibleChars) {
    const deobfuscated = content.replace(ALL_INVISIBLE_REGEX, '');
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

  const sanitizedContent = buildSanitizedContent(content, ring, findings);

  return {
    safe: action === 'allow',
    action,
    riskScore,
    findings,
    sanitizedContent,
  };
}
