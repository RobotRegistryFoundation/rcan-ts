/**
 * RCAN Federation — cross-registry trust and sync (GAP-16).
 *
 * Provides:
 *  - Registry tier model (root / authoritative / community)
 *  - TrustAnchorCache with 24-hour TTL and DNS-TXT discovery
 *  - JWT verification against a trusted registry
 *  - Cross-registry command validation (LoA ≥ 2 required; ESTOP always allowed)
 */

import { RCANMessage, MessageType } from './message.js';
import { Role, LevelOfAssurance, extractLoaFromJwt } from './identity.js';
import { SPEC_VERSION } from './version.js';

/**
 * Commands that stop a robot (P66 invariant). Only explicit stopping verbs
 * bypass cross-registry trust checks — never message types such as SAFETY,
 * so a SAFETY-typed RESUME cannot bypass trust, LoA, JWT, or consent checks.
 */
export const STOP_VERBS: ReadonlySet<string> = new Set([
  'ESTOP',
  'E_STOP',
  'EMERGENCY_STOP',
  'STOP',
]);

async function getSubtle(): Promise<SubtleCrypto> {
  const cryptoModule = 'node:crypto';
  return (
    globalThis.crypto ??
    ((await import(cryptoModule)) as typeof import('node:crypto')).webcrypto
  ).subtle;
}

function pemToDerBytes(pem: string): Uint8Array {
  const b64 = pem
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, '')
    .replace(/-----END [A-Z0-9 ]+-----/g, '')
    .replace(/\s+/g, '');
  if (!b64) {
    throw new Error('REGISTRY_PUBKEY_INVALID: empty PEM');
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlToBytes(s: string): Uint8Array {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ── Enums & interfaces ────────────────────────────────────────────────────────

export enum RegistryTier {
  ROOT          = 'root',
  AUTHORITATIVE = 'authoritative',
  COMMUNITY     = 'community',
}

export enum FederationSyncType {
  CONSENT    = 'consent',
  REVOCATION = 'revocation',
  KEY        = 'key',
}

export interface RegistryIdentity {
  registryUrl:  string;
  tier:         RegistryTier;
  publicKeyPem: string;
  domain:       string;
  verifiedAt?:  string;
}

export interface FederationSyncPayload {
  sourceRegistry: string;
  targetRegistry: string;
  syncType:       FederationSyncType;
  payload:        Record<string, unknown>;
  signature:      string;
}

// ── TrustAnchorCache ──────────────────────────────────────────────────────────

const CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

interface CacheEntry {
  identity:  RegistryIdentity;
  expiresAt: number;
}

/**
 * In-memory cache of trusted registry identities.
 *
 * Entries expire after 24 hours. Discovery via DNS TXT records
 * (_rcan-registry.<domain>) is supported in Node.js environments.
 */
export class TrustAnchorCache {
  private readonly store = new Map<string, CacheEntry>();

  /** Store or refresh a registry identity. */
  set(identity: RegistryIdentity): void {
    this.store.set(identity.registryUrl, {
      identity,
      expiresAt: Date.now() + CACHE_TTL_MS,
    });
  }

  /**
   * Look up a registry URL.
   * Returns undefined when absent or when the TTL has expired.
   */
  lookup(url: string): RegistryIdentity | undefined {
    const entry = this.store.get(url);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      this.store.delete(url);
      return undefined;
    }
    return entry.identity;
  }

  /**
   * Discover a registry via DNS TXT record `_rcan-registry.<domain>`.
   *
   * The TXT record is expected to contain a JSON object with the
   * RegistryIdentity fields. Returns the identity and caches it.
   *
   * Node.js only — returns undefined in environments without `dns.promises`.
   */
  async discoverViaDns(domain: string): Promise<RegistryIdentity | undefined> {
    const hostname = `_rcan-registry.${domain}`;
    let records: string[][];

    try {
      // Dynamic require keeps this tree-shakable and browser-safe
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const dnsModule = require('dns') as { promises: { resolveTxt: (h: string) => Promise<string[][]> } };
      records = await dnsModule.promises.resolveTxt(hostname);
    } catch {
      return undefined;
    }

    // Flatten the chunked TXT records into a single string per record
    for (const record of records) {
      const text = record.join('');
      try {
        const parsed = JSON.parse(text) as Partial<RegistryIdentity>;
        if (
          parsed.registryUrl &&
          parsed.tier &&
          parsed.publicKeyPem &&
          parsed.domain
        ) {
          const identity: RegistryIdentity = {
            registryUrl:  parsed.registryUrl,
            tier:         parsed.tier,
            publicKeyPem: parsed.publicKeyPem,
            domain:       parsed.domain,
            verifiedAt:   new Date().toISOString(),
          };
          this.set(identity);
          return identity;
        }
      } catch {
        // not JSON — skip
      }
    }
    return undefined;
  }

  /**
   * Verify a JWT was issued and cryptographically signed by the registry at `url`.
   *
   * Fails closed on:
   *  - Unknown registry or missing public key in trust cache
   *  - Malformed JWT (must be 3 base64url segments)
   *  - Missing or expired `exp` claim
   *  - `iss` mismatch
   *  - Invalid Ed25519 signature over `<header>.<payload>`
   */
  async verifyRegistryJwt(
    token: string,
    url: string,
  ): Promise<RegistryIdentity> {
    const identity = this.lookup(url);
    if (!identity) {
      throw new Error(`REGISTRY_UNKNOWN: ${url} is not in the trust cache`);
    }
    if (!identity.publicKeyPem) {
      throw new Error(`REGISTRY_PUBKEY_MISSING: ${url} has no public key configured`);
    }

    const parts = token.split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      throw new Error('REGISTRY_JWT_MALFORMED: expected 3 JWT segments');
    }

    let claims: Record<string, unknown>;
    try {
      const json = new TextDecoder().decode(b64urlToBytes(parts[1]));
      claims = JSON.parse(json) as Record<string, unknown>;
    } catch {
      throw new Error('REGISTRY_JWT_MALFORMED: cannot decode token payload');
    }

    const iss = typeof claims['iss'] === 'string' ? claims['iss'] : undefined;
    if (iss !== url) {
      throw new Error(
        `REGISTRY_JWT_ISS_MISMATCH: expected iss=${url}, got iss=${iss ?? '(none)'}`,
      );
    }

    const exp = claims['exp'];
    if (typeof exp !== 'number' || !Number.isFinite(exp)) {
      throw new Error('REGISTRY_JWT_MISSING_EXP: token missing numeric exp claim');
    }
    if (Date.now() / 1000 > exp) {
      throw new Error('REGISTRY_JWT_EXPIRED: token is expired');
    }

    // Cryptographic Ed25519 signature verification (fail closed)
    let sigBytes: Uint8Array;
    try {
      sigBytes = b64urlToBytes(parts[2]);
    } catch {
      throw new Error('REGISTRY_JWT_SIG_INVALID: invalid base64url signature');
    }

    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    let verified = false;
    try {
      const s = await getSubtle();
      const spki = pemToDerBytes(identity.publicKeyPem);
      const key = await s.importKey(
        'spki',
        spki as unknown as BufferSource,
        { name: 'Ed25519' },
        false,
        ['verify'],
      );
      verified = await s.verify(
        'Ed25519',
        key,
        sigBytes as unknown as BufferSource,
        signingInput as unknown as BufferSource,
      );
    } catch (err) {
      throw new Error(`REGISTRY_JWT_SIG_INVALID: ${err instanceof Error ? err.message : String(err)}`);
    }

    if (!verified) {
      throw new Error('REGISTRY_JWT_SIG_INVALID: Ed25519 signature verification failed');
    }

    return identity;
  }
}

// ── Factory helpers ───────────────────────────────────────────────────────────

function generateId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = Array.from({ length: 16 }, () => Math.floor(Math.random() * 256));
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = bytes.map((b) => b.toString(16).padStart(2, '0'));
  return `${hex.slice(0, 4).join('')}-${hex.slice(4, 6).join('')}-${hex.slice(6, 8).join('')}-${hex.slice(8, 10).join('')}-${hex.slice(10).join('')}`;
}

/**
 * Build a FEDERATION_SYNC message (MessageType 12).
 */
export function makeFederationSync(
  source:   string,
  target:   string,
  syncType: FederationSyncType,
  payload:  FederationSyncPayload,
): RCANMessage {
  return new RCANMessage({
    rcan:        SPEC_VERSION,
    rcanVersion: SPEC_VERSION,
    cmd:         'federation_sync',
    target,
    params: {
      msg_type:        MessageType.FLEET_COMMAND,
      msg_id:          generateId(),
      source_registry: source,
      target_registry: target,
      sync_type:       syncType,
      payload,
    },
    timestamp: new Date().toISOString(),
  });
}

// ── Cross-registry command validation ────────────────────────────────────────

/**
 * Validate a cross-registry command against the local trust anchor cache.
 *
 * Rules (parity with rcan-py v3.5+):
 *  - Only explicit stop verbs (STOP_VERBS) bypass trust checks (P66 invariant).
 *    MessageType.SAFETY alone is NOT exempt so a SAFETY-typed RESUME cannot
 *    bypass trust, LoA, JWT, or consent checks.
 *  - If the message originates from `localRegistry` it is not cross-registry.
 *  - Source registry must be in `trustCache`.
 *  - A signed `registry_jwt` is REQUIRED for foreign-registry commands; its
 *    Ed25519 signature, `iss`, and `exp` MUST verify against `trustCache`
 *    before trusting its LoA claim.
 *  - Cross-registry commands require LoA ≥ 2 (OPERATOR or higher hierarchical
 *    role, excluding non-hierarchical CONTRIBUTOR) and a `consent_id`
 *    (or `consent_ref`).
 */
export async function validateCrossRegistryCommand(
  msg:           RCANMessage,
  localRegistry: string,
  trustCache:    TrustAnchorCache,
): Promise<{ valid: boolean; reason: string }> {
  // P66: only explicit stop verbs bypass federation checks
  if (STOP_VERBS.has(msg.cmd.toUpperCase())) {
    return { valid: true, reason: 'ESTOP always permitted (P66 invariant)' };
  }

  // Extract source registry from params
  const sourceRegistry = (msg.params?.['source_registry'] as string | undefined) ??
    (msg.params?.['from_registry'] as string | undefined);

  if (!sourceRegistry || sourceRegistry === localRegistry) {
    // Local message — not cross-registry
    return { valid: true, reason: 'local registry; no federation check needed' };
  }

  // Must be a known trust anchor
  const identity = trustCache.lookup(sourceRegistry);
  if (!identity) {
    return {
      valid:  false,
      reason: `REGISTRY_UNKNOWN: ${sourceRegistry} is not in the local trust cache`,
    };
  }

  // Foreign-registry commands MUST carry a cryptographically verified registry_jwt;
  // never fall back to self-asserted msg.loa.
  const registryJwt = msg.params?.['registry_jwt'] as string | undefined;
  if (!registryJwt) {
    return {
      valid:  false,
      reason: `REGISTRY_JWT_MISSING: cross-registry command from ${sourceRegistry} requires a signed registry_jwt`,
    };
  }

  try {
    await trustCache.verifyRegistryJwt(registryJwt, sourceRegistry);
  } catch (err) {
    return {
      valid:  false,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
  const loa: LevelOfAssurance = extractLoaFromJwt(registryJwt);

  if (loa < Role.OPERATOR || loa === Role.CONTRIBUTOR) {
    return {
      valid:  false,
      reason: `LOA_INSUFFICIENT: cross-registry commands require LoA>=2 (OPERATOR or higher, excluding CONTRIBUTOR), got role=${loa}`,
    };
  }

  // Local consent record check (parity with rcan-py v3.5.0)
  const consentId =
    (msg.params?.['consent_id'] as string | undefined) ??
    (msg.params?.['consent_ref'] as string | undefined);
  if (!consentId) {
    return {
      valid:  false,
      reason: 'CONSENT_MISSING: cross-registry command missing consent_id',
    };
  }

  return { valid: true, reason: 'cross-registry command accepted' };
}
