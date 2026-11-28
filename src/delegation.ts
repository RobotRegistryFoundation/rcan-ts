/**
 * RCAN v2.2 Delegation and Media envelope types.
 * Spec: https://robotregistryfoundation.org/docs/mcp/
 */
import { sha256HexSync } from "./crypto.js";

/** A single hop in a v2.2 delegation chain. */
export interface DelegationHop {
  robot_rrn: string;
  scope: string;
  issued_at: string;
  expires_at: string;
  sig?: string;
}

/** An inline or by-reference media attachment for v2.2 messages. */
export interface MediaChunk {
  chunk_id: string;
  mime_type: string;
  size_bytes: number;
  hash_sha256: string;
  data?: string;
  ref_url?: string;
}

export const MAX_DELEGATION_DEPTH = 3;

const SCOPE_HIERARCHY: Record<string, number> = {
  discover: 1,
  status: 2,
  observer: 2,
  chat: 3,
  contribute: 3,
  control: 4,
  teleop: 4,
  operator: 4,
  config: 5,
  system: 5,
  training: 5,
  training_data: 5,
  authority: 5,
  admin: 5,
  safety: 6,
  estop: 6,
};

export interface ValidateDelegationOptions {
  /** Allow hops without a `sig` field (unsafe for production; defaults to false). */
  allowUnsigned?: boolean;
  /** Current epoch ms for expiry validation (defaults to Date.now()). */
  nowMs?: number;
}

export function validateDelegationChain(
  chain: DelegationHop[],
  opts?: ValidateDelegationOptions,
): void {
  if (chain.length > MAX_DELEGATION_DEPTH) {
    throw new Error(
      `RCAN: delegation chain max depth is ${MAX_DELEGATION_DEPTH}, got ${chain.length}`
    );
  }
  const nowMs = opts?.nowMs ?? Date.now();
  const allowUnsigned = opts?.allowUnsigned ?? false;
  let prevScope: string | undefined;

  for (let i = 0; i < chain.length; i++) {
    const hop = chain[i];
    if (!hop || !hop.robot_rrn) {
      throw new Error(`RCAN: delegation hop ${i} missing robot_rrn`);
    }
    if (!hop.scope) {
      throw new Error(`RCAN: delegation hop ${i} missing scope`);
    }
    if (!hop.expires_at) {
      throw new Error(`RCAN: delegation hop ${i} missing expires_at`);
    }
    const expiresMs = Date.parse(hop.expires_at);
    if (Number.isNaN(expiresMs) || expiresMs < nowMs) {
      throw new Error(`RCAN: delegation hop ${i} is expired (${hop.expires_at})`);
    }
    if (!allowUnsigned && (!hop.sig || hop.sig.trim() === "")) {
      throw new Error(`RCAN: delegation hop ${i} is unsigned (sig required)`);
    }
    if (prevScope !== undefined) {
      const prevLvl = SCOPE_HIERARCHY[prevScope.toLowerCase()];
      const currLvl = SCOPE_HIERARCHY[hop.scope.toLowerCase()];
      if (prevLvl !== undefined && currLvl !== undefined && currLvl > prevLvl) {
        throw new Error(
          `RCAN: delegation hop ${i} escalates scope from '${prevScope}' to '${hop.scope}'`
        );
      }
    }
    prevScope = hop.scope;
  }
}

// Allow test environments to inject a hash function (avoids ESM/CJS require issues)
// In production, sha256HexSync uses Node crypto with a pure-JS fallback for ESM/browsers.
// @internal
export let _hashImpl: ((data: string) => string) | undefined;

/** @internal — for testing only */
export function _setHashImpl(fn: ((data: string) => string) | undefined): void {
  _hashImpl = fn;
}

export function verifyMediaChunkHash(chunk: MediaChunk): void {
  if (!chunk.data) return;

  const actual = _hashImpl
    ? _hashImpl(chunk.data)
    : "sha256:" + sha256HexSync(chunk.data);

  if (actual !== chunk.hash_sha256) {
    throw new Error(`MediaChunk hash mismatch: expected ${chunk.hash_sha256}, got ${actual}`);
  }
}

// Aliases
export type V22DelegationHop = DelegationHop;
export type V22MediaChunk = MediaChunk;
export { validateDelegationChain as validateV22DelegationChain };
export { verifyMediaChunkHash as verifyV22MediaChunkHash };
