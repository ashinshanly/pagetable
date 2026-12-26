/**
 * SQLite + FTS5 persistent backing store for PageTable Virtual Memory.
 *
 * Uses Node.js 22 built-in `node:sqlite` (`DatabaseSync`) with zero external
 * npm packages. Maintains manually synchronized FTS5 indexes so quarantined
 * and cryptographically erased pages can NEVER surface in search results.
 */

import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  BranchInfo,
  ErasureCertificate,
  MemoryPage,
  PageDigest,
  PageKind,
  PageStatus,
  PageTableEntry,
  ProtectionRing,
  ProvenanceEdge,
  SearchHit,
  TelemetryEvent,
  TelemetryEventType,
  ThreatFinding,
} from './types.js';

export const ERASED_SHA256 = '0'.repeat(64);

export const ERASED_DIGEST: PageDigest = {
  summary: '[CRYPTOGRAPHICALLY ERASED]',
  keySymbols: [],
  lineCount: 0,
  byteLength: 0,
  errorLines: [],
  descriptorTokens: 0,
};

interface RawPageRow {
  id: string;
  branch_id: string;
  sha256: string;
  kind: string;
  label: string;
  origin: string;
  ring: number;
  nx_bit: number;
  tainted: number;
  status: string;
  tokens: number;
  descriptor_tokens: number;
  digest_json: string;
  parent_ids_json: string;
  access_count: number;
  fault_count: number;
  referenced: number;
  created_at: number;
  last_accessed_at: number;
  tags_json: string;
  threats_json: string;
  content?: string;
}

interface RawBranchRow {
  id: string;
  name: string;
  parent_branch_id: string | null;
  created_at: number;
}

interface RawProvenanceRow {
  parent_id: string;
  child_id: string;
  relation: string;
  created_at: number;
}

interface RawTelemetryRow {
  id: string;
  timestamp: number;
  type: string;
  branch_id: string;
  page_id: string | null;
  detail: string;
  tokens_delta: number | null;
  ring: number | null;
  severity: string | null;
}

export interface ErasedPageRecord {
  pageId: string;
  branchId: string;
  previousSha256: string;
  bytesShredded: number;
  tokensReclaimed: number;
}

function safeJsonParse<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function rowToEntry(row: RawPageRow): PageTableEntry {
  return {
    id: String(row.id),
    sha256: String(row.sha256),
    branchId: String(row.branch_id),
    kind: row.kind as PageKind,
    label: String(row.label),
    origin: String(row.origin),
    ring: Number(row.ring) as ProtectionRing,
    nxBit: Boolean(row.nx_bit),
    tainted: Boolean(row.tainted),
    status: row.status as PageStatus,
    tokens: Number(row.tokens),
    descriptorTokens: Number(row.descriptor_tokens),
    digest: safeJsonParse<PageDigest>(row.digest_json, {
      summary: '',
      keySymbols: [],
      lineCount: 0,
      byteLength: 0,
      errorLines: [],
      descriptorTokens: Number(row.descriptor_tokens),
    }),
    parentIds: safeJsonParse<string[]>(row.parent_ids_json, []),
    accessCount: Number(row.access_count),
    faultCount: Number(row.fault_count),
    referenced: Boolean(row.referenced),
    createdAt: Number(row.created_at),
    lastAccessedAt: Number(row.last_accessed_at),
    tags: safeJsonParse<string[]>(row.tags_json, []),
    threats: safeJsonParse<ThreatFinding[]>(row.threats_json, []),
  };
}

function rowToMemoryPage(row: RawPageRow): MemoryPage {
  return {
    ...rowToEntry(row),
    content: typeof row.content === 'string' ? row.content : '',
  };
}

function escapeLikePattern(term: string): string {
  return term.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

/**
 * Extracts safe FTS5 tokens and builds an escaped MATCH expression.
 * Quotes every token so FTS5 operators (NOT, OR, AND, NEAR, -, :, *, ^) never
 * trigger syntax errors.
 */
function buildFtsQueries(rawQuery: string): { andQuery: string | null; orQuery: string | null } {
  const tokens = rawQuery
    .trim()
    .split(/[^\p{L}\p{N}_]+/u)
    .map((t) => t.trim())
    .filter((t) => t.length > 0)
    .slice(0, 12);

  if (tokens.length === 0) {
    return { andQuery: null, orQuery: null };
  }

  const quoted = tokens.map((t) => `"${t.replace(/"/g, '""')}"`);
  const andQuery = quoted.join(' ');
  const orQuery = quoted.length > 1 ? quoted.join(' OR ') : null;
  return { andQuery, orQuery };
}

function extractSubstringSnippet(content: string, query: string, maxLen = 180): string {
  const needle = query.trim().toLowerCase();
  if (content.length === 0) return '';
  if (needle.length === 0) {
    return content.slice(0, maxLen).replace(/\s+/g, ' ').trim();
  }

  const lower = content.toLowerCase();
  let idx = lower.indexOf(needle);
  if (idx === -1) {
    const terms = needle.split(/\s+/).filter((t) => t.length > 1);
    for (const term of terms) {
      idx = lower.indexOf(term);
      if (idx !== -1) break;
    }
  }

  if (idx === -1) {
    return content.slice(0, maxLen).replace(/\s+/g, ' ').trim();
  }

  const start = Math.max(0, idx - 60);
  const end = Math.min(content.length, idx + maxLen - 60);
  const prefix = start > 0 ? '...' : '';
  const suffix = end < content.length ? '...' : '';
  return `${prefix}${content.slice(start, end).replace(/\s+/g, ' ').trim()}${suffix}`;
}

export class PageStore {
  private readonly db: DatabaseSync;
  private readonly isMemory: boolean;
  private closed = false;
  private txDepth = 0;

  constructor(dbPath = ':memory:') {
    this.isMemory = dbPath === ':memory:' || dbPath.trim() === '';
    const resolvedPath = this.isMemory ? ':memory:' : dbPath;

    if (!this.isMemory) {
      mkdirSync(dirname(resolvedPath), { recursive: true });
    }

    this.db = new DatabaseSync(resolvedPath);
    this.initPragmas();
    this.initSchema();
  }

  private initPragmas(): void {
    this.db.exec('PRAGMA busy_timeout = 5000;');
    if (!this.isMemory) {
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA synchronous = NORMAL;');
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS branches (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        parent_branch_id TEXT,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS pages (
        id TEXT NOT NULL,
        branch_id TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        kind TEXT NOT NULL,
        label TEXT NOT NULL,
        origin TEXT NOT NULL,
        ring INTEGER NOT NULL,
        nx_bit INTEGER NOT NULL,
        tainted INTEGER NOT NULL,
        status TEXT NOT NULL,
        tokens INTEGER NOT NULL,
        descriptor_tokens INTEGER NOT NULL,
        digest_json TEXT NOT NULL,
        parent_ids_json TEXT NOT NULL,
        access_count INTEGER NOT NULL,
        fault_count INTEGER NOT NULL,
        referenced INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        last_accessed_at INTEGER NOT NULL,
        tags_json TEXT NOT NULL,
        threats_json TEXT NOT NULL,
        content TEXT NOT NULL,
        PRIMARY KEY (id, branch_id)
      );

      CREATE VIRTUAL TABLE IF NOT EXISTS pages_fts USING fts5(
        page_id UNINDEXED,
        branch_id UNINDEXED,
        label,
        origin,
        tags,
        content
      );

      CREATE TABLE IF NOT EXISTS provenance (
        parent_id TEXT NOT NULL,
        child_id TEXT NOT NULL,
        branch_id TEXT NOT NULL,
        relation TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (parent_id, child_id, branch_id)
      );

      CREATE TABLE IF NOT EXISTS telemetry (
        id TEXT PRIMARY KEY,
        timestamp INTEGER NOT NULL,
        type TEXT NOT NULL,
        branch_id TEXT NOT NULL,
        page_id TEXT,
        detail TEXT NOT NULL,
        tokens_delta INTEGER,
        ring INTEGER,
        severity TEXT
      );

      CREATE TABLE IF NOT EXISTS certificates (
        certificate_id TEXT PRIMARY KEY,
        issued_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS counters (
        key TEXT PRIMARY KEY,
        value INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_pages_branch_status
        ON pages(branch_id, status);
      CREATE INDEX IF NOT EXISTS idx_pages_branch_accessed
        ON pages(branch_id, last_accessed_at);
      CREATE INDEX IF NOT EXISTS idx_provenance_branch_parent
        ON provenance(branch_id, parent_id);
      CREATE INDEX IF NOT EXISTS idx_telemetry_branch_ts
        ON telemetry(branch_id, timestamp DESC);
    `);
  }

  public inTransaction<T>(fn: () => T): T {
    const savepoint = `sp_${this.txDepth}`;
    const nested = this.txDepth > 0;
    this.db.exec(nested ? `SAVEPOINT ${savepoint}` : 'BEGIN IMMEDIATE');
    this.txDepth++;
    try {
      const result = fn();
      this.txDepth--;
      this.db.exec(nested ? `RELEASE SAVEPOINT ${savepoint}` : 'COMMIT');
      return result;
    } catch (err) {
      this.txDepth--;
      try {
        this.db.exec(nested ? `ROLLBACK TO SAVEPOINT ${savepoint}` : 'ROLLBACK');
      } catch {
        // Ignore rollback failure if connection already rolled back
      }
      throw err;
    }
  }

  // ---------------------------------------------------------------------------
  // Branches (CoW Address Spaces)
  // ---------------------------------------------------------------------------

  public ensureBranch(
    id: string,
    name: string,
    parentBranchId: string | null,
    createdAt = Date.now(),
  ): void {
    this.db
      .prepare(
        `INSERT OR IGNORE INTO branches (id, name, parent_branch_id, created_at)
         VALUES (?, ?, ?, ?)`,
      )
      .run(id, name, parentBranchId, createdAt);
  }

  public getBranch(branchId: string): RawBranchRow | null {
    const row = this.db
      .prepare('SELECT id, name, parent_branch_id, created_at FROM branches WHERE id = ?')
      .get(branchId) as RawBranchRow | undefined;
    return row ?? null;
  }

  public getBranchInfo(branchId: string): BranchInfo | null {
    const branch = this.getBranch(branchId);
    if (!branch) return null;

    const agg = this.db
      .prepare(
        `SELECT
           COUNT(*) AS page_count,
           COALESCE(SUM(CASE WHEN status IN ('pinned', 'resident') THEN tokens ELSE 0 END), 0) AS resident_tokens,
           COALESCE(SUM(CASE WHEN status IN ('pinned', 'resident', 'swapped') THEN tokens ELSE 0 END), 0) AS virtual_tokens
         FROM pages
         WHERE branch_id = ?`,
      )
      .get(branchId) as
      | { page_count: number; resident_tokens: number; virtual_tokens: number }
      | undefined;

    return {
      id: String(branch.id),
      name: String(branch.name),
      parentBranchId: branch.parent_branch_id === null ? null : String(branch.parent_branch_id),
      createdAt: Number(branch.created_at),
      pageCount: Number(agg?.page_count ?? 0),
      residentTokens: Number(agg?.resident_tokens ?? 0),
      virtualTokens: Number(agg?.virtual_tokens ?? 0),
    };
  }

  public listBranches(): BranchInfo[] {
    const rows = this.db
      .prepare('SELECT id FROM branches ORDER BY created_at ASC, id ASC')
      .all() as Array<{ id: string }>;

    const result: BranchInfo[] = [];
    for (const row of rows) {
      const info = this.getBranchInfo(String(row.id));
      if (info) result.push(info);
    }
    return result;
  }

  /**
   * Copy-on-Write fork: clones all PTEs, FTS5 entries (non-quarantined/non-erased),
   * and provenance DAG edges into a new isolated branch address space.
   */
  public forkBranch(
    fromBranchId: string,
    newBranchId: string,
    newBranchName: string,
    createdAt = Date.now(),
  ): BranchInfo {
    const source = this.getBranch(fromBranchId);
    if (!source) {
      throw new Error(`BRANCH_NOT_FOUND: source branch "${fromBranchId}" does not exist`);
    }

    return this.inTransaction(() => {
      this.db
        .prepare(
          `INSERT INTO branches (id, name, parent_branch_id, created_at)
           VALUES (?, ?, ?, ?)`,
        )
        .run(newBranchId, newBranchName, fromBranchId, createdAt);

      this.db
        .prepare(
          `INSERT INTO pages (
             id, branch_id, sha256, kind, label, origin, ring, nx_bit, tainted, status,
             tokens, descriptor_tokens, digest_json, parent_ids_json, access_count,
             fault_count, referenced, created_at, last_accessed_at, tags_json, threats_json, content
           )
           SELECT
             id, ?, sha256, kind, label, origin, ring, nx_bit, tainted, status,
             tokens, descriptor_tokens, digest_json, parent_ids_json, access_count,
             fault_count, referenced, created_at, last_accessed_at, tags_json, threats_json, content
           FROM pages
           WHERE branch_id = ?`,
        )
        .run(newBranchId, fromBranchId);

      this.db
        .prepare(
          `INSERT INTO pages_fts (page_id, branch_id, label, origin, tags, content)
           SELECT page_id, ?, label, origin, tags, content
           FROM pages_fts
           WHERE branch_id = ?`,
        )
        .run(newBranchId, fromBranchId);

      this.db
        .prepare(
          `INSERT INTO provenance (parent_id, child_id, branch_id, relation, created_at)
           SELECT parent_id, child_id, ?, relation, created_at
           FROM provenance
           WHERE branch_id = ?`,
        )
        .run(newBranchId, fromBranchId);

      const info = this.getBranchInfo(newBranchId);
      if (!info) {
        throw new Error(`FORK_FAILED: unable to load newly created branch "${newBranchId}"`);
      }
      return info;
    });
  }

  // ---------------------------------------------------------------------------
  // Pages CRUD + Manual FTS5 Synchronization
  // ---------------------------------------------------------------------------

  private syncFtsForPage(page: MemoryPage): void {
    this.db
      .prepare('DELETE FROM pages_fts WHERE page_id = ? AND branch_id = ?')
      .run(page.id, page.branchId);

    // Strictly exclude quarantined and erased pages from FTS5 index!
    if (page.status === 'quarantined' || page.status === 'erased') {
      return;
    }

    this.db
      .prepare(
        `INSERT INTO pages_fts (page_id, branch_id, label, origin, tags, content)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        page.id,
        page.branchId,
        page.label,
        page.origin,
        page.tags.join(' '),
        page.content,
      );
  }

  public upsertPage(page: MemoryPage): void {
    this.inTransaction(() => {
      this.db
        .prepare(
          `INSERT OR REPLACE INTO pages (
             id, branch_id, sha256, kind, label, origin, ring, nx_bit, tainted, status,
             tokens, descriptor_tokens, digest_json, parent_ids_json, access_count,
             fault_count, referenced, created_at, last_accessed_at, tags_json, threats_json, content
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          page.id,
          page.branchId,
          page.sha256,
          page.kind,
          page.label,
          page.origin,
          page.ring,
          page.nxBit ? 1 : 0,
          page.tainted ? 1 : 0,
          page.status,
          page.tokens,
          page.descriptorTokens,
          JSON.stringify(page.digest),
          JSON.stringify(page.parentIds),
          page.accessCount,
          page.faultCount,
          page.referenced ? 1 : 0,
          page.createdAt,
          page.lastAccessedAt,
          JSON.stringify(page.tags),
          JSON.stringify(page.threats),
          page.content,
        );

      this.syncFtsForPage(page);
    });
  }

  public getPage(pageId: string, branchId: string): MemoryPage | null {
    const row = this.db
      .prepare('SELECT * FROM pages WHERE id = ? AND branch_id = ?')
      .get(pageId, branchId) as RawPageRow | undefined;
    return row ? rowToMemoryPage(row) : null;
  }

  public getEntry(pageId: string, branchId: string): PageTableEntry | null {
    const row = this.db
      .prepare(
        `SELECT
           id, branch_id, sha256, kind, label, origin, ring, nx_bit, tainted, status,
           tokens, descriptor_tokens, digest_json, parent_ids_json, access_count,
           fault_count, referenced, created_at, last_accessed_at, tags_json, threats_json
         FROM pages
         WHERE id = ? AND branch_id = ?`,
      )
      .get(pageId, branchId) as RawPageRow | undefined;
    return row ? rowToEntry(row) : null;
  }

  public listPages(branchId: string): PageTableEntry[] {
    const rows = this.db
      .prepare(
        `SELECT
           id, branch_id, sha256, kind, label, origin, ring, nx_bit, tainted, status,
           tokens, descriptor_tokens, digest_json, parent_ids_json, access_count,
           fault_count, referenced, created_at, last_accessed_at, tags_json, threats_json
         FROM pages
         WHERE branch_id = ?
         ORDER BY created_at ASC, id ASC`,
      )
      .all(branchId) as unknown as RawPageRow[];

    return rows.map(rowToEntry);
  }

  public listAllPages(branchId?: string): MemoryPage[] {
    const rows = branchId
      ? (this.db
          .prepare('SELECT * FROM pages WHERE branch_id = ? ORDER BY created_at ASC, id ASC')
          .all(branchId) as unknown as RawPageRow[])
      : (this.db
          .prepare('SELECT * FROM pages ORDER BY created_at ASC, id ASC')
          .all() as unknown as RawPageRow[]);
    return rows.map(rowToMemoryPage);
  }

  public updatePageStatus(pageId: string, branchId: string, status: PageStatus): void {
    this.inTransaction(() => {
      this.db
        .prepare('UPDATE pages SET status = ? WHERE id = ? AND branch_id = ?')
        .run(status, pageId, branchId);

      if (status === 'quarantined' || status === 'erased') {
        this.db
          .prepare('DELETE FROM pages_fts WHERE page_id = ? AND branch_id = ?')
          .run(pageId, branchId);
      } else {
        const page = this.getPage(pageId, branchId);
        if (page) {
          this.syncFtsForPage(page);
        }
      }
    });
  }

  public updatePageAccess(
    pageId: string,
    branchId: string,
    fields: {
      accessCount: number;
      faultCount: number;
      referenced: boolean;
      lastAccessedAt: number;
    },
  ): void {
    this.db
      .prepare(
        `UPDATE pages
         SET access_count = ?, fault_count = ?, referenced = ?, last_accessed_at = ?
         WHERE id = ? AND branch_id = ?`,
      )
      .run(
        fields.accessCount,
        fields.faultCount,
        fields.referenced ? 1 : 0,
        fields.lastAccessedAt,
        pageId,
        branchId,
      );
  }

  public updatePageReferenced(pageId: string, branchId: string, referenced: boolean): void {
    this.db
      .prepare('UPDATE pages SET referenced = ? WHERE id = ? AND branch_id = ?')
      .run(referenced ? 1 : 0, pageId, branchId);
  }

  // ---------------------------------------------------------------------------
  // FTS5 BM25 Search + Safe Substring Fallback
  // ---------------------------------------------------------------------------

  public searchPages(
    query: string,
    opts?: { branchId?: string; limit?: number; includeSwapped?: boolean },
  ): SearchHit[] {
    const trimmed = query.trim();
    if (trimmed.length === 0) return [];

    const branchId = opts?.branchId;
    const limit = Math.max(1, Math.min(opts?.limit ?? 10, 500));
    const includeSwapped = opts?.includeSwapped ?? true;
    const allowedStatuses = includeSwapped
      ? "('pinned', 'resident', 'swapped')"
      : "('pinned', 'resident')";

    const { andQuery, orQuery } = buildFtsQueries(trimmed);
    const hits: SearchHit[] = [];
    const seen = new Set<string>();

    const runFts = (ftsExpr: string): void => {
      try {
        const sql = branchId
          ? `SELECT
               p.id, p.label, p.kind, p.status, p.ring, p.tainted, p.tokens, p.content,
               bm25(pages_fts) AS rank,
               snippet(pages_fts, 5, '[', ']', '...', 18) AS snip
             FROM pages_fts
             INNER JOIN pages p
               ON p.id = pages_fts.page_id AND p.branch_id = pages_fts.branch_id
             WHERE pages_fts MATCH ?
               AND p.branch_id = ?
               AND p.status IN ${allowedStatuses}
             ORDER BY rank ASC
             LIMIT ?`
          : `SELECT
               p.id, p.label, p.kind, p.status, p.ring, p.tainted, p.tokens, p.content,
               bm25(pages_fts) AS rank,
               snippet(pages_fts, 5, '[', ']', '...', 18) AS snip
             FROM pages_fts
             INNER JOIN pages p
               ON p.id = pages_fts.page_id AND p.branch_id = pages_fts.branch_id
             WHERE pages_fts MATCH ?
               AND p.status IN ${allowedStatuses}
             ORDER BY rank ASC
             LIMIT ?`;

        const rows = (
          branchId
            ? this.db.prepare(sql).all(ftsExpr, branchId, limit)
            : this.db.prepare(sql).all(ftsExpr, limit)
        ) as unknown as Array<{
          id: string;
          label: string;
          kind: string;
          status: string;
          ring: number;
          tainted: number;
          tokens: number;
          content: string;
          rank: number;
          snip: string | null;
        }>;

        for (const row of rows) {
          const id = String(row.id);
          if (seen.has(id) || hits.length >= limit) continue;
          seen.add(id);

          // SQLite bm25() returns negative values where lower = more relevant
          const rawRank = Number(row.rank);
          const score = Number((1 + Math.abs(rawRank)).toFixed(4));
          const snippet =
            row.snip && row.snip.trim().length > 0
              ? String(row.snip).replace(/\s+/g, ' ').trim()
              : extractSubstringSnippet(String(row.content), trimmed);

          hits.push({
            pageId: id,
            label: String(row.label),
            kind: row.kind as PageKind,
            status: row.status as PageStatus,
            ring: Number(row.ring) as ProtectionRing,
            tainted: Boolean(row.tainted),
            score,
            snippet,
            tokens: Number(row.tokens),
          });
        }
      } catch {
        // Malformed FTS syntax falls back cleanly to LIKE substring scan below
      }
    };

    if (andQuery) {
      runFts(andQuery);
    }
    if (hits.length === 0 && orQuery) {
      runFts(orQuery);
    }

    // Fallback substring match for symbols/punctuation/partial identifiers not matched by FTS tokenizer
    if (hits.length < limit) {
      const likeArg = `%${escapeLikePattern(trimmed)}%`;
      const remaining = limit - hits.length;
      const likeSql = branchId
        ? `SELECT id, label, kind, status, ring, tainted, tokens, content
           FROM pages
           WHERE branch_id = ?
             AND status IN ${allowedStatuses}
             AND (
               content LIKE ? ESCAPE '\\'
               OR label LIKE ? ESCAPE '\\'
               OR origin LIKE ? ESCAPE '\\'
               OR tags_json LIKE ? ESCAPE '\\'
             )
           ORDER BY last_accessed_at DESC
           LIMIT ?`
        : `SELECT id, label, kind, status, ring, tainted, tokens, content
           FROM pages
           WHERE status IN ${allowedStatuses}
             AND (
               content LIKE ? ESCAPE '\\'
               OR label LIKE ? ESCAPE '\\'
               OR origin LIKE ? ESCAPE '\\'
               OR tags_json LIKE ? ESCAPE '\\'
             )
           ORDER BY last_accessed_at DESC
           LIMIT ?`;

      const rows = (
        branchId
          ? this.db
              .prepare(likeSql)
              .all(branchId, likeArg, likeArg, likeArg, likeArg, remaining + seen.size)
          : this.db
              .prepare(likeSql)
              .all(likeArg, likeArg, likeArg, likeArg, remaining + seen.size)
      ) as unknown as Array<{
        id: string;
        label: string;
        kind: string;
        status: string;
        ring: number;
        tainted: number;
        tokens: number;
        content: string;
      }>;

      for (const row of rows) {
        const id = String(row.id);
        if (seen.has(id) || hits.length >= limit) continue;
        seen.add(id);

        hits.push({
          pageId: id,
          label: String(row.label),
          kind: row.kind as PageKind,
          status: row.status as PageStatus,
          ring: Number(row.ring) as ProtectionRing,
          tainted: Boolean(row.tainted),
          score: 0.5,
          snippet: extractSubstringSnippet(String(row.content), trimmed),
          tokens: Number(row.tokens),
        });
      }
    }

    hits.sort((a, b) => b.score - a.score || a.pageId.localeCompare(b.pageId));
    return hits.slice(0, limit);
  }

  // ---------------------------------------------------------------------------
  // Provenance DAG
  // ---------------------------------------------------------------------------

  public addProvenanceEdge(
    parentId: string,
    childId: string,
    branchId: string,
    relation: ProvenanceEdge['relation'],
    createdAt = Date.now(),
  ): void {
    if (parentId === childId) return;
    this.db
      .prepare(
        `INSERT OR IGNORE INTO provenance (parent_id, child_id, branch_id, relation, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(parentId, childId, branchId, relation, createdAt);
  }

  public listProvenance(branchId?: string): ProvenanceEdge[] {
    const rows = branchId
      ? (this.db
          .prepare(
            `SELECT parent_id, child_id, relation, created_at
             FROM provenance
             WHERE branch_id = ?
             ORDER BY created_at ASC`,
          )
          .all(branchId) as unknown as RawProvenanceRow[])
      : (this.db
          .prepare(
            `SELECT DISTINCT parent_id, child_id, relation, created_at
             FROM provenance
             ORDER BY created_at ASC`,
          )
          .all() as unknown as RawProvenanceRow[]);

    return rows.map((row) => ({
      parentId: String(row.parent_id),
      childId: String(row.child_id),
      relation: row.relation as ProvenanceEdge['relation'],
      createdAt: Number(row.created_at),
    }));
  }

  // ---------------------------------------------------------------------------
  // Cryptographic Erasure & Post-Erasure Residual Verification
  // ---------------------------------------------------------------------------

  /**
   * Cryptographically shreds targeted pages: overwrites content, digest, sha256,
   * tags, and threats with tombstones, deletes from `pages_fts`, and optimizes
   * the FTS5 b-tree so purged tokens leave 0 residual matches.
   */
  public erasePages(
    targets: Array<{ pageId: string; branchId?: string }>,
  ): ErasedPageRecord[] {
    if (targets.length === 0) return [];

    const erasedDigestJson = JSON.stringify(ERASED_DIGEST);

    return this.inTransaction(() => {
      const records: ErasedPageRecord[] = [];
      const seenKeys = new Set<string>();

      const updateOneStmt = this.db.prepare(
        `UPDATE pages
         SET content = '',
             sha256 = ?,
             digest_json = ?,
             status = 'erased',
             tokens = 0,
             descriptor_tokens = 0,
             tags_json = '[]',
             threats_json = '[]',
             referenced = 0
         WHERE id = ? AND branch_id = ?`,
      );

      const deleteFtsBranchStmt = this.db.prepare(
        'DELETE FROM pages_fts WHERE page_id = ? AND branch_id = ?',
      );

      const deleteFtsGlobalStmt = this.db.prepare(
        'DELETE FROM pages_fts WHERE page_id = ?',
      );

      for (const target of targets) {
        const matchingRows = target.branchId
          ? (this.db
              .prepare('SELECT * FROM pages WHERE id = ? AND branch_id = ?')
              .all(target.pageId, target.branchId) as unknown as RawPageRow[])
          : (this.db
              .prepare('SELECT * FROM pages WHERE id = ?')
              .all(target.pageId) as unknown as RawPageRow[]);

        for (const row of matchingRows) {
          const id = String(row.id);
          const bId = String(row.branch_id);
          const key = `${bId}:${id}`;
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);

          const prevContent = typeof row.content === 'string' ? row.content : '';
          const alreadyErased = row.status === 'erased' && prevContent === '' && row.sha256 === ERASED_SHA256;

          const bytesShredded = alreadyErased ? 0 : Buffer.byteLength(prevContent, 'utf8');
          const tokensReclaimed = alreadyErased ? 0 : Number(row.tokens);
          const previousSha256 = String(row.sha256);

          updateOneStmt.run(ERASED_SHA256, erasedDigestJson, id, bId);

          if (target.branchId) {
            deleteFtsBranchStmt.run(id, bId);
          } else {
            deleteFtsGlobalStmt.run(id);
          }

          if (!alreadyErased) {
            records.push({
              pageId: id,
              branchId: bId,
              previousSha256,
              bytesShredded,
              tokensReclaimed,
            });
          }
        }

        // Belt-and-suspenders: ensure FTS entry is removed even if row was already erased
        if (target.branchId) {
          deleteFtsBranchStmt.run(target.pageId, target.branchId);
        } else {
          deleteFtsGlobalStmt.run(target.pageId);
        }
      }

      // Compact FTS5 inverted index segments so deleted postings are purged
      this.db.exec("INSERT INTO pages_fts(pages_fts) VALUES('optimize')");

      return records;
    });
  }

  /**
   * Independent post-erasure residual audit across both `pages` and `pages_fts`.
   * Must return 0 for a valid cryptographic erasure certificate.
   */
  public verifyResidualOccurrences(
    erasedPageIds: string[],
    opts?: { branchId?: string; forgottenQuery?: string },
  ): number {
    let residuals = 0;
    const branchId = opts?.branchId;

    for (const pageId of erasedPageIds) {
      const activeRow = branchId
        ? (this.db
            .prepare(
              `SELECT COUNT(*) AS cnt FROM pages
               WHERE id = ? AND branch_id = ?
                 AND (status != 'erased' OR content != '' OR sha256 != ?)`,
            )
            .get(pageId, branchId, ERASED_SHA256) as { cnt: number } | undefined)
        : (this.db
            .prepare(
              `SELECT COUNT(*) AS cnt FROM pages
               WHERE id = ?
                 AND (status != 'erased' OR content != '' OR sha256 != ?)`,
            )
            .get(pageId, ERASED_SHA256) as { cnt: number } | undefined);

      residuals += Number(activeRow?.cnt ?? 0);

      const ftsRow = branchId
        ? (this.db
            .prepare('SELECT COUNT(*) AS cnt FROM pages_fts WHERE page_id = ? AND branch_id = ?')
            .get(pageId, branchId) as { cnt: number } | undefined)
        : (this.db
            .prepare('SELECT COUNT(*) AS cnt FROM pages_fts WHERE page_id = ?')
            .get(pageId) as { cnt: number } | undefined);

      residuals += Number(ftsRow?.cnt ?? 0);
    }

    // If a specific query was forgotten, also verify zero active search hits remain in scope
    if (opts?.forgottenQuery && opts.forgottenQuery.trim().length > 0) {
      const remainingHits = this.searchPages(opts.forgottenQuery, {
        branchId,
        limit: 10,
        includeSwapped: true,
      });
      residuals += remainingHits.length;
    }

    return residuals;
  }

  // ---------------------------------------------------------------------------
  // Telemetry, Certificates, and Counters
  // ---------------------------------------------------------------------------

  public insertTelemetry(event: TelemetryEvent): void {
    this.db
      .prepare(
        `INSERT INTO telemetry (id, timestamp, type, branch_id, page_id, detail, tokens_delta, ring, severity)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        event.id,
        event.timestamp,
        event.type,
        event.branchId,
        event.pageId ?? null,
        event.detail,
        event.tokensDelta ?? null,
        event.ring ?? null,
        event.severity ?? 'info',
      );
  }

  public listTelemetry(branchId?: string, limit = 100): TelemetryEvent[] {
    const capped = Math.max(1, Math.min(limit, 1000));
    const rows = branchId
      ? (this.db
          .prepare(
            `SELECT id, timestamp, type, branch_id, page_id, detail, tokens_delta, ring, severity
             FROM telemetry
             WHERE branch_id = ?
             ORDER BY timestamp DESC, rowid DESC
             LIMIT ?`,
          )
          .all(branchId, capped) as unknown as RawTelemetryRow[])
      : (this.db
          .prepare(
            `SELECT id, timestamp, type, branch_id, page_id, detail, tokens_delta, ring, severity
             FROM telemetry
             ORDER BY timestamp DESC, rowid DESC
             LIMIT ?`,
          )
          .all(capped) as unknown as RawTelemetryRow[]);

    return rows.map((row) => {
      const evt: TelemetryEvent = {
        id: String(row.id),
        timestamp: Number(row.timestamp),
        type: row.type as TelemetryEventType,
        branchId: String(row.branch_id),
        detail: String(row.detail),
      };
      if (row.page_id !== null) evt.pageId = String(row.page_id);
      if (row.tokens_delta !== null) evt.tokensDelta = Number(row.tokens_delta);
      if (row.ring !== null) evt.ring = Number(row.ring) as ProtectionRing;
      if (row.severity !== null) evt.severity = row.severity as TelemetryEvent['severity'];
      return evt;
    });
  }

  public insertCertificate(cert: ErasureCertificate): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO certificates (certificate_id, issued_at, payload_json)
         VALUES (?, ?, ?)`,
      )
      .run(cert.certificateId, cert.issuedAt, JSON.stringify(cert));
  }

  public getCertificate(certificateId: string): ErasureCertificate | null {
    const row = this.db
      .prepare('SELECT payload_json FROM certificates WHERE certificate_id = ?')
      .get(certificateId) as { payload_json: string } | undefined;
    if (!row) return null;
    return safeJsonParse<ErasureCertificate | null>(String(row.payload_json), null);
  }

  public listCertificates(limit = 50): ErasureCertificate[] {
    const capped = Math.max(1, Math.min(limit, 500));
    const rows = this.db
      .prepare(
        `SELECT payload_json FROM certificates
         ORDER BY issued_at DESC, rowid DESC
         LIMIT ?`,
      )
      .all(capped) as unknown as Array<{ payload_json: string }>;

    const certs: ErasureCertificate[] = [];
    for (const row of rows) {
      const parsed = safeJsonParse<ErasureCertificate | null>(String(row.payload_json), null);
      if (parsed) certs.push(parsed);
    }
    return certs;
  }

  public getCounter(key: string): number {
    const row = this.db
      .prepare('SELECT value FROM counters WHERE key = ?')
      .get(key) as { value: number } | undefined;
    return row ? Number(row.value) : 0;
  }

  public setCounter(key: string, value: number): void {
    this.db
      .prepare('INSERT OR REPLACE INTO counters (key, value) VALUES (?, ?)')
      .run(key, Math.trunc(value));
  }

  public incrementCounter(key: string, delta = 1): number {
    const next = this.getCounter(key) + Math.trunc(delta);
    this.setCounter(key, next);
    return next;
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}
