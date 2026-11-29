/**
 * Message signing v1: shared rcan-spec vectors (tests/fixtures/message-signing-v1.json)
 * plus round trips. rcan-py runs the same vectors.
 */
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { messageSigningInput, pqKidFor, signMessageV1, verifyMessageV1 } from "../src/index.js";

const _dirname = dirname(fileURLToPath(import.meta.url));
const fx = JSON.parse(readFileSync(join(_dirname, "fixtures", "message-signing-v1.json"), "utf-8"));
const b64d = (s: string) => new Uint8Array(Buffer.from(s, "base64"));
const PQ_PUB = b64d(fx.test_keys.ml_dsa_65_public_key_base64);
const ED_PUB = b64d(fx.test_keys.ed25519_public_key_base64);

async function genEd25519(): Promise<{ secret: Uint8Array; public: Uint8Array }> {
  const subtle = (globalThis.crypto ?? (await import("node:crypto")).webcrypto).subtle;
  const kp = (await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const jwk = await subtle.exportKey("jwk", kp.privateKey);
  return { secret: new Uint8Array(Buffer.from(jwk.d as string, "base64url")), public: pub };
}

const msg = (): Record<string, unknown> => ({
  rcan: "3.0",
  msg_id: "m-1",
  timestamp: 1764374400,
  cmd: "move_joint",
  target: "rcan://robotregistryfoundation.org/x/arm/v1/u1",
  params: { joint: "elbow_flex", target_rad: 0.25 },
  scope: "control",
  loa: 2,
});

describe("message-signing-v1 fixture", () => {
  test("pq_kid derivation", async () => {
    expect(await pqKidFor(PQ_PUB)).toBe(fx.test_keys.pq_kid);
  });

  type InputCase = { name: string; message: Record<string, unknown>; expected_signing_input_base64: string; expected_signing_input_sha256: string };
  type SigCase = { name: string; message: Record<string, unknown>; expected_valid: boolean };

  for (const c of fx.signing_input_cases as InputCase[]) {
    test(`signing input: ${c.name}`, () => {
      const got = messageSigningInput(c.message);
      expect(Buffer.from(got).toString("base64")).toBe(c.expected_signing_input_base64);
      expect(createHash("sha256").update(got).digest("hex")).toBe(c.expected_signing_input_sha256);
    });
  }

  for (const c of fx.signature_cases as SigCase[]) {
    test(`signature: ${c.name}`, async () => {
      expect(await verifyMessageV1(c.message, PQ_PUB)).toBe(c.expected_valid);
    });
  }

  test("expected Ed25519 key is enforced", async () => {
    const valid = fx.signature_cases.find((c: { name: string }) => c.name === "valid_full").message;
    expect(await verifyMessageV1(valid, PQ_PUB, { expectedEd25519Public: ED_PUB })).toBe(true);
    expect(await verifyMessageV1(valid, PQ_PUB, { expectedEd25519Public: new Uint8Array(32) })).toBe(false);
  });
});

describe("signMessageV1 / verifyMessageV1", () => {
  test("round trip through JSON, and tampering fails", async () => {
    const pq = ml_dsa65.keygen();
    const ed = await genEd25519();
    const kp = { privateKey: pq.secretKey, publicKey: pq.publicKey };
    const signed = await signMessageV1(msg(), kp, { ed25519Secret: ed.secret, ed25519Public: ed.public });
    expect(signed.pq_signing_pub).toBeUndefined();
    const received = JSON.parse(JSON.stringify(signed));
    expect(await verifyMessageV1(received, pq.publicKey, { expectedEd25519Public: ed.public })).toBe(true);
    for (const [k, v] of [["scope", "admin"], ["loa", 3], ["cmd", "estop_clear"]] as const) {
      expect(await verifyMessageV1({ ...received, [k]: v }, pq.publicKey)).toBe(false);
    }
    expect(await verifyMessageV1(received, ml_dsa65.keygen().publicKey)).toBe(false);
  });

  test("embedded public key must match", async () => {
    const pq = ml_dsa65.keygen();
    const ed = await genEd25519();
    const signed = await signMessageV1(msg(), { privateKey: pq.secretKey, publicKey: pq.publicKey }, {
      ed25519Secret: ed.secret,
      ed25519Public: ed.public,
      includePublicKey: true,
    });
    expect(typeof signed.pq_signing_pub).toBe("string");
    expect(await verifyMessageV1(signed, pq.publicKey)).toBe(true);
    expect(await verifyMessageV1({ ...signed, pq_signing_pub: "AAAA" }, pq.publicKey)).toBe(false);
  });

  test("garbage is rejected, not thrown", async () => {
    expect(await verifyMessageV1({}, PQ_PUB)).toBe(false);
    expect(await verifyMessageV1({ sig: "x", pq_kid: fx.test_keys.pq_kid }, PQ_PUB)).toBe(false);
    expect(await verifyMessageV1(null as unknown as Record<string, unknown>, PQ_PUB)).toBe(false);
  });
});
