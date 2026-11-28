/**
 * Security regression tests for src/m2m.ts — Ed25519 rrf_sig verification & exp enforcement.
 */

import {
  M2M_TRUSTED_ISSUER,
  M2MAuthError,
  parseM2mPeerToken,
  parseM2mTrustedToken,
  verifyM2mTrustedToken,
} from "../src/m2m.js";
import { canonicalJson } from "../src/encoding.js";

async function generateEd25519Keypair(): Promise<{
  privateKey: CryptoKey;
  rawPublic: Uint8Array;
}> {
  const subtle = (globalThis.crypto ?? (await import("node:crypto")).webcrypto).subtle;
  const kp = (await subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const rawPublic = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  return { privateKey: kp.privateKey, rawPublic };
}

async function buildSignedM2mTrustedJwt(
  claimsWithoutSig: Record<string, unknown>,
  privateKey: CryptoKey,
): Promise<string> {
  const subtle = (globalThis.crypto ?? (await import("node:crypto")).webcrypto).subtle;
  const preimage = canonicalJson(claimsWithoutSig);
  const sig = new Uint8Array(await subtle.sign("Ed25519", privateKey, preimage as unknown as BufferSource));
  const payload = {
    ...claimsWithoutSig,
    rrf_sig: Buffer.from(sig).toString("base64url"),
  };
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.outer`;
}

function makeRawJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

describe("m2m security regressions", () => {
  test("parseM2mPeerToken rejects missing or zero exp", () => {
    const noExp = makeRawJwt({ sub: "RRN-1", peer_rrn: "RRN-2" });
    expect(() => parseM2mPeerToken(noExp)).toThrow(M2MAuthError);

    const zeroExp = makeRawJwt({ sub: "RRN-1", peer_rrn: "RRN-2", exp: 0 });
    expect(() => parseM2mPeerToken(zeroExp)).toThrow(M2MAuthError);
  });

  test("parseM2mTrustedToken rejects missing or zero exp", () => {
    const base = {
      iss: M2M_TRUSTED_ISSUER,
      sub: "orch:1",
      scopes: ["fleet.trusted"],
      fleet_rrns: ["RRN-00000001"],
      rrf_sig: "abcd",
    };
    expect(() => parseM2mTrustedToken(makeRawJwt(base))).toThrow(M2MAuthError);
    expect(() => parseM2mTrustedToken(makeRawJwt({ ...base, exp: 0 }))).toThrow(M2MAuthError);
  });

  test("verifyM2mTrustedToken verifies valid Ed25519 rrf_sig", async () => {
    const { privateKey, rawPublic } = await generateEd25519Keypair();
    const token = await buildSignedM2mTrustedJwt(
      {
        iss: M2M_TRUSTED_ISSUER,
        sub: "orch:fleet-1",
        scopes: ["fleet.trusted"],
        fleet_rrns: ["RRN-00000001"],
        exp: Math.floor(Date.now() / 1000) + 3600,
      },
      privateKey,
    );
    const claims = await verifyM2mTrustedToken(token, "RRN-00000001", {
      skipRevocationCheck: true,
      rrfPubkeyOverride: rawPublic,
    });
    expect(claims.sub).toBe("orch:fleet-1");
  });

  test("verifyM2mTrustedToken rejects forged rrf_sig (fail closed)", async () => {
    const { rawPublic } = await generateEd25519Keypair();
    const forged = makeRawJwt({
      iss: M2M_TRUSTED_ISSUER,
      sub: "orch:attacker",
      scopes: ["fleet.trusted"],
      fleet_rrns: ["RRN-00000001"],
      exp: Math.floor(Date.now() / 1000) + 3600,
      rrf_sig: Buffer.from(new Uint8Array(64)).toString("base64url"),
    });
    await expect(
      verifyM2mTrustedToken(forged, "RRN-00000001", {
        skipRevocationCheck: true,
        rrfPubkeyOverride: rawPublic,
      }),
    ).rejects.toThrow(M2MAuthError);
  });
});
