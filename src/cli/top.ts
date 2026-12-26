/**
 * Zero-Dependency ANSI `htop`-Style Live Virtual Memory Monitor (`pagetable top`).
 *
 * Displays physical vs. virtual RAM bars, Ring 0–3 privilege badges, token
 * compression ratio, KV-cache prefix stability, active Page Table Entries,
 * and a live MMU kernel event stream.
 */

import type { PageTableMMU } from '../core/mmu.js';
import {
  ProtectionRing,
  type MemoryMapSnapshot,
  type PageStatus,
  type PageTableEntry,
  type TelemetryEvent,
} from '../core/types.js';

export interface TopOptions {
  once?: boolean;
  branchId?: string;
  intervalMs?: number;
  width?: number;
}

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  cyan: '\x1b[36m',
  brightCyan: '\x1b[96m',
  green: '\x1b[32m',
  brightGreen: '\x1b[92m',
  yellow: '\x1b[33m',
  brightYellow: '\x1b[93m',
  red: '\x1b[31m',
  brightRed: '\x1b[91m',
  magenta: '\x1b[35m',
  brightMagenta: '\x1b[95m',
  blue: '\x1b[34m',
  brightBlue: '\x1b[94m',
  gray: '\x1b[90m',
  white: '\x1b[97m',
  bgCyan: '\x1b[46m',
  bgRed: '\x1b[41m',
  bgMagenta: '\x1b[45m',
} as const;

const ANSI_STRIP_RE = /\x1b\[[0-9;]*m/g;

function stripAnsi(text: string): string {
  return text.replace(ANSI_STRIP_RE, '');
}

function visibleLength(text: string): number {
  return stripAnsi(text).length;
}

function truncateVisible(text: string, maxLen: number): string {
  if (maxLen <= 0) return '';
  if (text.length <= maxLen) return text;
  if (maxLen <= 1) return text.slice(0, maxLen);
  return `${text.slice(0, maxLen - 1)}…`;
}

function padRightAnsi(text: string, width: number): string {
  const len = visibleLength(text);
  if (len >= width) return text;
  return text + ' '.repeat(width - len);
}

function padLeftAnsi(text: string, width: number): string {
  const len = visibleLength(text);
  if (len >= width) return text;
  return ' '.repeat(width - len) + text;
}

function boxLine(inner: string, innerWidth: number, borderColor: string = ANSI.cyan): string {
  const vLen = visibleLength(inner);
  const content =
    vLen <= innerWidth
      ? inner + ' '.repeat(innerWidth - vLen)
      : truncateVisible(stripAnsi(inner), innerWidth);
  return `${borderColor}│${ANSI.reset} ${content} ${borderColor}│${ANSI.reset}`;
}

function buildBar(ratio: number, width: number, fillColor: string): string {
  const clamped = Math.max(0, Math.min(1, ratio));
  const filled = Math.round(clamped * width);
  const empty = Math.max(0, width - filled);
  return `${ANSI.dim}[${ANSI.reset}${fillColor}${'█'.repeat(filled)}${ANSI.gray}${'░'.repeat(empty)}${ANSI.dim}]${ANSI.reset}`;
}

function formatRingBadge(ring: ProtectionRing, nxBit: boolean, tainted: boolean): string {
  switch (ring) {
    case ProtectionRing.RING_0_KERNEL:
      return `${ANSI.bold}${ANSI.brightMagenta}R0:KRN${ANSI.reset}`;
    case ProtectionRing.RING_1_USER:
      return `${ANSI.bold}${ANSI.brightCyan}R1:USR${ANSI.reset}`;
    case ProtectionRing.RING_2_WORKSPACE:
      return `${ANSI.green}R2:${nxBit ? 'NX ' : 'WS '}${ANSI.reset}`;
    case ProtectionRing.RING_3_UNTRUSTED:
      return `${ANSI.bold}${ANSI.brightRed}R3:${tainted ? 'TNT' : 'EXT'}${ANSI.reset}`;
    default:
      return `${ANSI.gray}R?:UNK${ANSI.reset}`;
  }
}

function formatStatusBadge(status: PageStatus): string {
  switch (status) {
    case 'pinned':
      return `${ANSI.bold}${ANSI.brightMagenta}PINNED${ANSI.reset}`;
    case 'resident':
      return `${ANSI.bold}${ANSI.brightGreen}RAM   ${ANSI.reset}`;
    case 'swapped':
      return `${ANSI.brightBlue}SWAP  ${ANSI.reset}`;
    case 'quarantined':
      return `${ANSI.bold}${ANSI.brightRed}QUAR  ${ANSI.reset}`;
    case 'erased':
      return `${ANSI.gray}ERASED${ANSI.reset}`;
  }
}

function formatEventTag(type: TelemetryEvent['type']): string {
  const padded = type.padEnd(14, ' ');
  switch (type) {
    case 'NX_VIOLATION':
    case 'RING_DENIED':
      return `${ANSI.bold}${ANSI.brightRed}${padded}${ANSI.reset}`;
    case 'CASCADE_FORGET':
      return `${ANSI.bold}${ANSI.brightYellow}${padded}${ANSI.reset}`;
    case 'PAGE_FAULT':
    case 'PROXY_FAULT_INTERCEPT':
      return `${ANSI.bold}${ANSI.brightCyan}${padded}${ANSI.reset}`;
    case 'PAGE_OUT':
      return `${ANSI.brightBlue}${padded}${ANSI.reset}`;
    case 'FORK':
      return `${ANSI.brightMagenta}${padded}${ANSI.reset}`;
    case 'PIN':
    case 'UNPIN':
      return `${ANSI.magenta}${padded}${ANSI.reset}`;
    default:
      return `${ANSI.green}${padded}${ANSI.reset}`;
  }
}

function statusSortRank(status: PageStatus): number {
  switch (status) {
    case 'pinned':
      return 0;
    case 'resident':
      return 1;
    case 'swapped':
      return 2;
    case 'quarantined':
      return 3;
    case 'erased':
      return 4;
  }
}

function formatTimeShort(ts: number): string {
  const d = new Date(ts);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function formatUsdShort(usd: number): string {
  if (usd < 0.01) return `$${usd.toFixed(4)}`;
  return `$${usd.toFixed(3)}`;
}

/**
 * Renders a single full-width ANSI `htop`-style frame of the PageTable MMU state.
 */
export function renderTopFrame(snapshot: MemoryMapSnapshot, width = 98): string {
  const totalWidth = Math.max(82, Math.min(130, width));
  const innerWidth = totalWidth - 4;
  const st = snapshot.stats;

  const activeRamTok = st.pinnedTokens + st.residentTokens;
  const swappedDescTok = snapshot.pages
    .filter((p) => p.status === 'swapped')
    .reduce((sum, p) => sum + p.descriptorTokens, 0);
  const activeContextTok = activeRamTok + swappedDescTok;
  const maxRam = Math.max(1, st.maxResidentTokens);
  const ramRatio = activeRamTok / maxRam;
  const ramPct = Math.min(100, ramRatio * 100);
  const swapRatio = st.virtualTokens > 0 ? st.swappedTokens / st.virtualTokens : 0;

  const topBorder = `${ANSI.brightCyan}╔${'═'.repeat(totalWidth - 2)}╗${ANSI.reset}`;
  const midDivider = `${ANSI.cyan}╟${'─'.repeat(totalWidth - 2)}╢${ANSI.reset}`;
  const botBorder = `${ANSI.brightCyan}╚${'═'.repeat(totalWidth - 2)}╝${ANSI.reset}`;

  const lines: string[] = [];

  // 1. Glowing header bar
  lines.push(topBorder);
  const leftTitle = `${ANSI.bold}${ANSI.brightCyan}◆ PAGETABLE MMU${ANSI.reset} ${ANSI.dim}// Virtual Memory & Protection Ring Monitor${ANSI.reset}`;
  const rightMeta = `${ANSI.dim}branch:${ANSI.reset}${ANSI.bold}${ANSI.white}${snapshot.branchId}${ANSI.reset} ${ANSI.dim}|${ANSI.reset} ${ANSI.brightMagenta}${st.policy.toUpperCase()}${ANSI.reset} ${ANSI.dim}| ${snapshot.branches.length} br${ANSI.reset}`;
  const headerGap = Math.max(1, innerWidth - visibleLength(leftTitle) - visibleLength(rightMeta));
  lines.push(boxLine(`${leftTitle}${' '.repeat(headerGap)}${rightMeta}`, innerWidth, ANSI.brightCyan));
  lines.push(midDivider);

  // 2. RAM & Virtual Swap bars
  const ramColor = ramPct > 88 ? ANSI.brightYellow : ANSI.brightGreen;
  const ramBar = buildBar(ramRatio, 24, ramColor);
  const ramStats = `${ANSI.bold}RAM ${ANSI.reset}${ramBar} ${ramColor}${ramPct.toFixed(1).padStart(5, ' ')}%${ANSI.reset}  ${ANSI.white}${activeRamTok.toLocaleString('en-US')}${ANSI.dim} / ${maxRam.toLocaleString('en-US')} tok (${st.pinnedPages} pin, ${st.residentPages} ram)${ANSI.reset}`;
  lines.push(boxLine(ramStats, innerWidth));

  const swapBar = buildBar(swapRatio, 24, ANSI.brightBlue);
  const savingsStr =
    st.tokenSavingsPercent > 0
      ? `${ANSI.bold}${ANSI.brightGreen}-${st.tokenSavingsPercent.toFixed(1)}%${ANSI.reset}`
      : `${ANSI.gray}0.0%${ANSI.reset}`;
  const swapStats = `${ANSI.bold}SWP ${ANSI.reset}${swapBar} ${ANSI.brightBlue}${(swapRatio * 100).toFixed(1).padStart(5, ' ')}%${ANSI.reset}  ${ANSI.white}Virt ${st.virtualTokens.toLocaleString('en-US')} → Act ${activeContextTok.toLocaleString('en-US')} tok${ANSI.reset} (${savingsStr}, ${ANSI.green}${formatUsdShort(st.estimatedCostSavedUsd)} saved${ANSI.reset})`;
  lines.push(boxLine(swapStats, innerWidth));

  // 3. Hardware telemetry & protection rings strip
  const kvColor =
    st.kvCachePrefixStability >= 95
      ? ANSI.brightGreen
      : st.kvCachePrefixStability >= 75
        ? ANSI.brightCyan
        : ANSI.brightYellow;
  const nxColor = st.totalQuarantines > 0 ? ANSI.brightRed : ANSI.brightGreen;
  const kpiLine = [
    `${ANSI.dim}KV-Prefix:${ANSI.reset} ${kvColor}${ANSI.bold}${st.kvCachePrefixStability.toFixed(0)}%${ANSI.reset}`,
    `${ANSI.dim}Faults:${ANSI.reset} ${ANSI.brightCyan}${st.totalPageFaults}${ANSI.reset}`,
    `${ANSI.dim}Evicts:${ANSI.reset} ${ANSI.brightBlue}${st.totalEvictions}${ANSI.reset}`,
    `${ANSI.dim}NX Blocked:${ANSI.reset} ${nxColor}${ANSI.bold}${st.totalQuarantines}${ANSI.reset}`,
    `${ANSI.dim}Erased:${ANSI.reset} ${ANSI.yellow}${st.erasedPages}${ANSI.reset}`,
    `${ANSI.dim}Certs:${ANSI.reset} ${ANSI.brightGreen}${snapshot.certificates.length}${ANSI.reset}`,
  ].join(` ${ANSI.dim}│${ANSI.reset} `);
  lines.push(boxLine(kpiLine, innerWidth));

  const ringLegend = `${ANSI.dim}RINGS:${ANSI.reset} ${ANSI.brightMagenta}■ R0 Kernel (Pin)${ANSI.reset}  ${ANSI.brightCyan}■ R1 User${ANSI.reset}  ${ANSI.green}■ R2 Workspace (NX)${ANSI.reset}  ${ANSI.brightRed}■ R3 Untrusted (NX+Taint)${ANSI.reset}`;
  lines.push(boxLine(ringLegend, innerWidth));
  lines.push(midDivider);

  // 4. Page Table Rows
  const labelWidth = Math.max(18, innerWidth - 57);
  const colHdr =
    `${ANSI.bold}${ANSI.gray}` +
    `${padRightAnsi('PAGE ID', 16)} ` +
    `${padRightAnsi('RING', 7)} ` +
    `${padRightAnsi('STATUS', 7)} ` +
    `${padLeftAnsi('TOKENS', 7)} ` +
    `${padLeftAnsi('PTE', 5)} ` +
    `${padLeftAnsi('FLT', 4)} ` +
    `${padRightAnsi('LABEL', labelWidth)}` +
    `${ANSI.reset}`;
  lines.push(boxLine(colHdr, innerWidth));

  const sortedPages: PageTableEntry[] = [...snapshot.pages].sort((a, b) => {
    const rankDiff = statusSortRank(a.status) - statusSortRank(b.status);
    if (rankDiff !== 0) return rankDiff;
    return b.tokens - a.tokens;
  });

  const maxRows = 16;
  const visiblePages = sortedPages.slice(0, maxRows);

  if (visiblePages.length === 0) {
    lines.push(boxLine(`${ANSI.dim}(No pages allocated in branch "${snapshot.branchId}")${ANSI.reset}`, innerWidth));
  } else {
    for (const p of visiblePages) {
      const idCol = padRightAnsi(`${ANSI.dim}${truncateVisible(p.id, 15)}${ANSI.reset}`, 16);
      const ringCol = padRightAnsi(formatRingBadge(p.ring, p.nxBit, p.tainted), 7);
      const statusCol = padRightAnsi(formatStatusBadge(p.status), 7);
      const tokCol = padLeftAnsi(
        p.status === 'erased'
          ? `${ANSI.gray}0${ANSI.reset}`
          : `${ANSI.white}${p.tokens.toLocaleString('en-US')}${ANSI.reset}`,
        7,
      );
      const pteCol = padLeftAnsi(
        p.status === 'swapped'
          ? `${ANSI.brightGreen}${p.descriptorTokens}${ANSI.reset}`
          : `${ANSI.dim}${p.descriptorTokens}${ANSI.reset}`,
        5,
      );
      const fltCol = padLeftAnsi(
        p.faultCount > 0
          ? `${ANSI.brightCyan}${p.faultCount}${ANSI.reset}`
          : `${ANSI.dim}0${ANSI.reset}`,
        4,
      );
      const labelStyle =
        p.status === 'quarantined'
          ? ANSI.brightRed
          : p.status === 'erased'
            ? ANSI.gray
            : p.status === 'pinned'
              ? ANSI.brightMagenta
              : ANSI.white;
      const lblCol = `${labelStyle}${truncateVisible(p.label, labelWidth)}${ANSI.reset}`;
      lines.push(boxLine(`${idCol} ${ringCol} ${statusCol} ${tokCol} ${pteCol} ${fltCol} ${lblCol}`, innerWidth));
    }
    if (sortedPages.length > maxRows) {
      lines.push(
        boxLine(
          `${ANSI.dim}… +${sortedPages.length - maxRows} additional page(s) in branch "${snapshot.branchId}"${ANSI.reset}`,
          innerWidth,
        ),
      );
    }
  }

  lines.push(midDivider);

  // 5. Recent Kernel Telemetry Events
  lines.push(
    boxLine(
      `${ANSI.bold}${ANSI.white}RECENT KERNEL EVENTS${ANSI.reset} ${ANSI.dim}(showing latest ${Math.min(6, snapshot.recentEvents.length)} of ${snapshot.recentEvents.length})${ANSI.reset}`,
      innerWidth,
    ),
  );

  const recentEvents = snapshot.recentEvents.slice(0, 6);
  const detailMax = Math.max(20, innerWidth - 27);
  if (recentEvents.length === 0) {
    lines.push(boxLine(`${ANSI.dim}(No kernel telemetry recorded yet)${ANSI.reset}`, innerWidth));
  } else {
    for (const ev of recentEvents) {
      const tsStr = `${ANSI.dim}${formatTimeShort(ev.timestamp)}${ANSI.reset}`;
      const tagStr = formatEventTag(ev.type);
      const detailColor =
        ev.severity === 'alert'
          ? ANSI.brightRed
          : ev.severity === 'warn'
            ? ANSI.brightYellow
            : ANSI.white;
      const detailStr = `${detailColor}${truncateVisible(ev.detail, detailMax)}${ANSI.reset}`;
      lines.push(boxLine(`${tsStr}  ${tagStr}  ${detailStr}`, innerWidth));
    }
  }

  lines.push(botBorder);
  return lines.join('\n');
}

/**
 * Runs the live terminal MMU monitor (`pagetable top`).
 * When `opts.once` is true (or stdout is not a TTY), prints a single crisp frame and resolves.
 */
export async function runTop(mmu: PageTableMMU, opts: TopOptions = {}): Promise<void> {
  let activeBranch = opts.branchId ?? 'main';
  const intervalMs = Math.max(200, opts.intervalMs ?? 1000);
  const width = opts.width ?? Math.min(120, Math.max(84, (process.stdout.columns ?? 100) - 2));

  if (opts.once || !process.stdout.isTTY) {
    const snap = mmu.getMemoryMap(activeBranch);
    process.stdout.write(`${renderTopFrame(snap, width)}\n`);
    return;
  }

  await new Promise<void>((resolveTop) => {
    let closed = false;

    const draw = (): void => {
      if (closed) return;
      try {
        const snap = mmu.getMemoryMap(activeBranch);
        const frame = renderTopFrame(snap, width);
        const footer = `${ANSI.dim}  [q / Ctrl+C] Quit   [b] Switch branch (${activeBranch})   [r] Refresh${ANSI.reset}`;
        process.stdout.write(`\x1b[2J\x1b[H${frame}\n${footer}\n`);
      } catch {
        activeBranch = 'main';
      }
    };

    const cleanup = (): void => {
      if (closed) return;
      closed = true;
      clearInterval(timer);
      unsubscribe();
      process.off('SIGINT', onSignal);
      process.off('SIGTERM', onSignal);
      if (process.stdin.isTTY) {
        process.stdin.off('data', onKey);
        try {
          process.stdin.setRawMode(false);
        } catch {
          // Ignore raw-mode restore errors
        }
        process.stdin.pause();
      }
      process.stdout.write('\x1b[?25h\n');
      resolveTop();
    };

    const onSignal = (): void => {
      cleanup();
    };

    const onKey = (buf: Buffer): void => {
      const key = buf.toString('utf8');
      if (key === 'q' || key === 'Q' || key === '\u0003') {
        cleanup();
        return;
      }
      if (key === 'r' || key === 'R') {
        draw();
        return;
      }
      if (key === 'b' || key === 'B') {
        const branches = mmu.listBranches();
        if (branches.length > 1) {
          const idx = branches.findIndex((b) => b.id === activeBranch);
          const next = branches[(idx + 1) % branches.length];
          if (next) activeBranch = next.id;
        }
        draw();
      }
    };

    process.stdout.write('\x1b[?25l');
    const unsubscribe = mmu.subscribe(() => {
      draw();
    });
    const timer = setInterval(draw, intervalMs);
    timer.unref();

    process.on('SIGINT', onSignal);
    process.on('SIGTERM', onSignal);

    if (process.stdin.isTTY) {
      try {
        process.stdin.setRawMode(true);
      } catch {
        // Ignore if stdin cannot enter raw mode
      }
      process.stdin.resume();
      process.stdin.on('data', onKey);
    }

    draw();
  });
}
