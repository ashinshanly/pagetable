/**
 * PageTable Cryptographic Erasure Authority, Offline Ed25519 Certificate
 * Verification, Deterministic Canonical JSON, and Provenance DAG Cascade Closure.
 *
 * Uses only Node.js built-in `node:crypto` (and optional `node:fs`/`node:path`
 * when persisting an authority keypair to disk).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { ErasureCertificate, ProvenanceEdge } from '../core/types.js';

export interface ErasureAuthorityOptions {
  /** Optional PEM-encoded Ed25519 public key */
  publicKeyPem?: string;
  /** Optional PEM-encoded Ed25519 private key */
  privateKeyPem?: string;
  /** Optional file path to load/persist the Ed25519 keypair as JSON */
  keyPath?: string;
}

type SignableCertificatePayload = Omit<ErasureCertificate, 'signature'>;

interface PersistedKeyFile {
  algorithm: 'Ed25519';
  publicKeyPem: string;
  privateKeyPem: string;
}

/**
 * Serializes any JSON-compatible value into a deterministic canonical JSON
 * string with recursively sorted object keys and no extraneous whitespace.
 */
export function canonicalJson(value: unknown): string {
  const seen = new Set<object>();

  const serialize = (val: unknown): string | undefined => {
    if (val === null) return 'null';

    const t = typeof val;
    if (t === 'boolean') return val ? 'true' : 'false';
    if (t === 'string') return JSON.stringify(val);
    if (t === 'number') {
      if (!Number.isFinite(val)) return 'null';
      return Object.is(val, -0) ? '0' : JSON.stringify(val);
    }
    if (t === 'undefined' || t === 'function' || t === 'symbol') {
      return undefined;
    }
    if (t === 'bigint') {
      throw new TypeError('canonicalJson cannot serialize BigInt values');
    }

    const obj = val as Record<string, unknown>;
    if (typeof (obj as { toJSON?: unknown }).toJSON === 'function') {
      return serialize((obj as { toJSON: () => unknown }).toJSON());
    }

    if (seen.has(obj)) {
      throw new TypeError('canonicalJson cannot serialize circular structures');
    }
    seen.add(obj);

    try {
      if (Array.isArray(val)) {
        const items: string[] = [];
        for (let i = 0; i < val.length; i += 1) {
          const itemStr = serialize(val[i]);
          items.push(itemStr === undefined ? 'null' : itemStr);
        }
        return `[${items.join(',')}]`;
      }

      const keys = Object.keys(obj).sort();
      const props: string[] = [];
      for (const key of keys) {
        const propVal = serialize(obj[key]);
        if (propVal !== undefined) {
          props.push(`${JSON.stringify(key)}:${propVal}`);
        }
      }
      return `{${props.join(',')}}`;
    } finally {
      seen.delete(obj);
    }
  };

  const result = serialize(value);
  return result === undefined ? 'null' : result;
}

/**
 * Ed25519 signing authority that issues tamper-evident Erasure Certificates
 * proving cryptographic cascade deletion across the Provenance DAG.
 */
export class ErasureAuthority {
  private readonly publicKey: crypto.KeyObject;
  private readonly privateKey: crypto.KeyObject;
  private readonly publicKeyPem: string;

  constructor(options?: ErasureAuthorityOptions) {
    if (options?.privateKeyPem) {
      this.privateKey = crypto.createPrivateKey(options.privateKeyPem);
      if (this.privateKey.asymmetricKeyType !== 'ed25519') {
        throw new Error('ErasureAuthority requires an Ed25519 private key');
      }
      this.publicKey = options.publicKeyPem
        ? crypto.createPublicKey(options.publicKeyPem)
        : crypto.createPublicKey(this.privateKey);
      if (this.publicKey.asymmetricKeyType !== 'ed25519') {
        throw new Error('ErasureAuthority requires an Ed25519 public key');
      }
      this.publicKeyPem = this.publicKey
        .export({ type: 'spki', format: 'pem' })
        .toString();
      return;
    }

    if (options?.keyPath) {
      const loaded = this.loadOrCreatePersistedKeyPair(options.keyPath);
      this.publicKey = loaded.publicKey;
      this.privateKey = loaded.privateKey;
      this.publicKeyPem = loaded.publicKeyPem;
      return;
    }

    const pair = crypto.generateKeyPairSync('ed25519');
    this.publicKey = pair.publicKey;
    this.privateKey = pair.privateKey;
    this.publicKeyPem = this.publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString();
  }

  private loadOrCreatePersistedKeyPair(keyPath: string): {
    publicKey: crypto.KeyObject;
    privateKey: crypto.KeyObject;
    publicKeyPem: string;
  } {
    if (fs.existsSync(keyPath)) {
      const raw = fs.readFileSync(keyPath, 'utf8');
      const parsed = JSON.parse(raw) as Partial<PersistedKeyFile>;
      if (
        typeof parsed.privateKeyPem !== 'string' ||
        typeof parsed.publicKeyPem !== 'string'
      ) {
        throw new Error(`Invalid persisted Ed25519 key file at ${keyPath}`);
      }
      const privateKey = crypto.createPrivateKey(parsed.privateKeyPem);
      const publicKey = crypto.createPublicKey(parsed.publicKeyPem);
      if (
        privateKey.asymmetricKeyType !== 'ed25519' ||
        publicKey.asymmetricKeyType !== 'ed25519'
      ) {
        throw new Error(`Persisted key at ${keyPath} is not Ed25519`);
      }
      return {
        publicKey,
        privateKey,
        publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      };
    }

    const pair = crypto.generateKeyPairSync('ed25519');
    const publicKeyPem = pair.publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString();
    const privateKeyPem = pair.privateKey
      .export({ type: 'pkcs8', format: 'pem' })
      .toString();

    const dir = path.dirname(keyPath);
    fs.mkdirSync(dir, { recursive: true });
    const record: PersistedKeyFile = {
      algorithm: 'Ed25519',
      publicKeyPem,
      privateKeyPem,
    };
    fs.writeFileSync(keyPath, JSON.stringify(record, null, 2), { mode: 0o600 });

    return {
      publicKey: pair.publicKey,
      privateKey: pair.privateKey,
      publicKeyPem,
    };
  }

  /**
   * Returns the PEM-encoded SPKI Ed25519 public key for offline verification.
   */
  getPublicKeyPem(): string {
    return this.publicKeyPem;
  }

  /**
   * Signs an erasure payload using Ed25519 over its canonical JSON encoding
   * and returns a complete, self-verifying ErasureCertificate.
   */
  signCertificate(
    payload: Omit<ErasureCertificate, 'algorithm' | 'publicKeyPem' | 'signature'>,
  ): ErasureCertificate {
    const unsigned: SignableCertificatePayload = {
      certificateId: payload.certificateId,
      version: payload.version,
      issuedAt: payload.issuedAt,
      reason: payload.reason,
      rootSelectors: [...payload.rootSelectors],
      erasedPageIds: [...payload.erasedPageIds],
      erasedDigests: [...payload.erasedDigests],
      cascadeDepth: payload.cascadeDepth,
      totalBytesShredded: payload.totalBytesShredded,
      totalTokensReclaimed: payload.totalTokensReclaimed,
      residualMatchesVerified: payload.residualMatchesVerified,
      algorithm: 'Ed25519',
      publicKeyPem: this.publicKeyPem,
    };

    const canonicalBytes = Buffer.from(canonicalJson(unsigned), 'utf8');
    const signature = crypto.sign(null, canonicalBytes, this.privateKey).toString('base64');

    return {
      ...unsigned,
      signature,
    };
  }
}

/**
 * Independently verifies an Ed25519 ErasureCertificate 100% offline using its
 * embedded PEM public key and deterministic canonical JSON serialization.
 */
export function verifyErasureCertificate(
  cert: ErasureCertificate,
): { valid: boolean; reason?: string } {
  if (!cert || typeof cert !== 'object') {
    return { valid: false, reason: 'Certificate must be a non-null object' };
  }

  if (cert.algorithm !== 'Ed25519') {
    return {
      valid: false,
      reason: `Unsupported signature algorithm: ${String(cert.algorithm)}`,
    };
  }

  if (cert.version !== '1.0') {
    return {
      valid: false,
      reason: `Unsupported certificate version: ${String(cert.version)}`,
    };
  }

  if (typeof cert.certificateId !== 'string' || cert.certificateId.trim().length === 0) {
    return { valid: false, reason: 'Missing or invalid certificateId' };
  }

  if (typeof cert.publicKeyPem !== 'string' || cert.publicKeyPem.trim().length === 0) {
    return { valid: false, reason: 'Missing or invalid publicKeyPem' };
  }

  if (typeof cert.signature !== 'string' || cert.signature.trim().length === 0) {
    return { valid: false, reason: 'Missing or invalid signature' };
  }

  if (
    !Array.isArray(cert.rootSelectors) ||
    !Array.isArray(cert.erasedPageIds) ||
    !Array.isArray(cert.erasedDigests)
  ) {
    return { valid: false, reason: 'Certificate array fields are malformed' };
  }

  if (
    typeof cert.cascadeDepth !== 'number' ||
    !Number.isFinite(cert.cascadeDepth) ||
    typeof cert.totalBytesShredded !== 'number' ||
    !Number.isFinite(cert.totalBytesShredded) ||
    typeof cert.totalTokensReclaimed !== 'number' ||
    !Number.isFinite(cert.totalTokensReclaimed) ||
    typeof cert.residualMatchesVerified !== 'number' ||
    !Number.isFinite(cert.residualMatchesVerified)
  ) {
    return { valid: false, reason: 'Certificate numeric fields are malformed' };
  }

  let publicKey: crypto.KeyObject;
  try {
    publicKey = crypto.createPublicKey(cert.publicKeyPem);
  } catch {
    return { valid: false, reason: 'Failed to parse PEM public key' };
  }

  if (publicKey.asymmetricKeyType !== 'ed25519') {
    return {
      valid: false,
      reason: `Public key type must be ed25519, got ${String(publicKey.asymmetricKeyType)}`,
    };
  }

  const signatureBuffer = Buffer.from(cert.signature, 'base64');
  // Ed25519 signatures are always exactly 64 bytes.
  if (signatureBuffer.length !== 64) {
    return {
      valid: false,
      reason: `Invalid Ed25519 signature length (${signatureBuffer.length} bytes; expected 64)`,
    };
  }

  const { signature: _ignoredSignature, ...signable } = cert;
  let canonicalBytes: Buffer;
  try {
    canonicalBytes = Buffer.from(canonicalJson(signable), 'utf8');
  } catch {
    return { valid: false, reason: 'Failed to canonicalize certificate payload' };
  }

  let verified = false;
  try {
    verified = crypto.verify(null, canonicalBytes, publicKey, signatureBuffer);
  } catch {
    return { valid: false, reason: 'Ed25519 signature verification failed' };
  }

  if (!verified) {
    return {
      valid: false,
      reason: 'Invalid Ed25519 signature (certificate payload was modified or forged)',
    };
  }

  if (cert.residualMatchesVerified !== 0) {
    return {
      valid: false,
      reason: `Incomplete erasure: residualMatchesVerified is ${cert.residualMatchesVerified} (must be 0)`,
    };
  }

  return { valid: true };
}

/**
 * Performs BFS traversal from `rootPageIds` along directed `parentId -> childId`
 * provenance edges to compute the complete cascade erasure closure (every root
 * plus every direct and transitive derivative page) and the maximum BFS depth.
 */
export function computeCascadeClosure(
  rootPageIds: string[],
  edges: ProvenanceEdge[],
): { allPageIds: string[]; maxDepth: number } {
  if (rootPageIds.length === 0) {
    return { allPageIds: [], maxDepth: 0 };
  }

  // Build adjacency list: parentId -> childIds
  const adjacency = new Map<string, string[]>();
  for (const edge of edges) {
    const existing = adjacency.get(edge.parentId);
    if (existing) {
      existing.push(edge.childId);
    } else {
      adjacency.set(edge.parentId, [edge.childId]);
    }
  }

  const visited = new Set<string>();
  const allPageIds: string[] = [];
  const queue: Array<{ id: string; depth: number }> = [];

  for (const rootId of rootPageIds) {
    if (!visited.has(rootId)) {
      visited.add(rootId);
      allPageIds.push(rootId);
      queue.push({ id: rootId, depth: 0 });
    }
  }

  let maxDepth = 0;
  let head = 0;

  while (head < queue.length) {
    const current = queue[head]!;
    head += 1;

    const children = adjacency.get(current.id);
    if (!children) continue;

    for (const childId of children) {
      if (!visited.has(childId)) {
        const nextDepth = current.depth + 1;
        visited.add(childId);
        allPageIds.push(childId);
        if (nextDepth > maxDepth) {
          maxDepth = nextDepth;
        }
        queue.push({ id: childId, depth: nextDepth });
      }
    }
  }

  return { allPageIds, maxDepth };
}
