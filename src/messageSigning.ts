/**
 * rcan.messageSigning — RCAN message signing v1.
 *
 * Normative text: rcan-spec `spec/message-signing-v1.md`; vectors:
 * `fixtures/message-signing-v1.json` (copied to `tests/fixtures/`).
 *
 * The signing input is the RCAN canonical JSON of the message object exactly
 * as transmitted, with the `sig` member removed and nothing else. Every other
 * member is covered, including ones this SDK does not know about.
 *
 * A signed message carries `pq_kid` (first 8 lowercase hex of SHA-256 over the
 * raw ML-DSA-65 public key) and `sig: { ml_dsa, ed25519, ed25519_pub }` (base64).
 * `pq_signing_pub` is optional; when present it must equal the resolved key.
 *
 * Verify the parsed JSON you received, before mapping it into RCANMessage:
 * re-serializing a model can rename or drop members and break the signature.
 */
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { canonicalJson } from "./encoding.js";
import type { MlDsaKeyPair, SignBodyOptions } from "./hybrid.js";

export interface SignMessageV1Options extends SignBodyOptions {
  /** Also embed `pq_signing_pub` (about 2.6 KB). Default false. */
  includePublicKey?: boolean;
}

export interface VerifyMessageV1Options {
  /** The signer's Ed25519 key on record; when given, `sig.ed25519_pub` must equal it. */
  expectedEd25519Public?: Uint8Array;
}

const SIG_FIELDS = ["ml_dsa", "ed25519", "ed25519_pub"] as const;

function toB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

function fromB64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

async function subtle(): Promise<SubtleCrypto> {
  const cryptoModule = "node:crypto";
  return (globalThis.crypto ?? ((await import(cryptoModule)) as typeof import("node:crypto")).webcrypto).subtle;
}

/** First 8 lowercase hex characters of SHA-256 over the raw ML-DSA-65 public key. */
export async function pqKidFor(mlDsaPublicKey: Uint8Array): Promise<string> {
  const s = await subtle();
  const hash = new Uint8Array(await s.digest("SHA-256", mlDsaPublicKey as unknown as BufferSource));
  return Array.from(hash.slice(0, 4))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** The bytes both signature halves cover: canonical JSON of the message minus `sig`. */
export function messageSigningInput(message: Record<string, unknown>): Uint8Array {
  const rest: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(message)) if (k !== "sig") rest[k] = v;
  return canonicalJson(rest);
}

function ed25519SecretToPkcs8(raw: Uint8Array): Uint8Array {
  if (raw.length !== 32) throw new Error(`Ed25519 secret must be 32 bytes, got ${raw.length}`);
  const header = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
  const out = new Uint8Array(header.length + raw.length);
  out.set(header, 0);
  out.set(raw, header.length);
  return out;
}

/**
 * Sign a wire message under message-signing v1 and return the signed object.
 * Send the returned object as is.
 */
export async function signMessageV1(
  message: Record<string, unknown>,
  keypair: MlDsaKeyPair,
  opts: SignMessageV1Options,
): Promise<Record<string, unknown>> {
  const body: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(message)) if (k !== "sig") body[k] = v;
  body.pq_kid = await pqKidFor(keypair.publicKey);
  if (opts.includePublicKey) body.pq_signing_pub = toB64(keypair.publicKey);
  const input = messageSigningInput(body);

  const mlDsaSig = ml_dsa65.sign(input, keypair.privateKey);
  const s = await subtle();
  const edKey = await s.importKey(
    "pkcs8",
    ed25519SecretToPkcs8(opts.ed25519Secret) as unknown as BufferSource,
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  const edSig = new Uint8Array(await s.sign("Ed25519", edKey, input as unknown as BufferSource));
  return {
    ...body,
    sig: { ml_dsa: toB64(mlDsaSig), ed25519: toB64(edSig), ed25519_pub: toB64(opts.ed25519Public) },
  };
}

/** Verify a message-signing v1 signature. Returns false on any failure. */
export async function verifyMessageV1(
  message: Record<string, unknown>,
  mlDsaPublicKey: Uint8Array,
  opts: VerifyMessageV1Options = {},
): Promise<boolean> {
  try {
    if (!message || typeof message !== "object" || Array.isArray(message)) return false;
    const sig = message.sig as Record<string, unknown> | undefined;
    if (!sig || typeof sig !== "object") return false;
    for (const k of SIG_FIELDS) if (typeof sig[k] !== "string") return false;
    if (message.pq_kid !== (await pqKidFor(mlDsaPublicKey))) return false;
    const embedded = message.pq_signing_pub;
    if (embedded !== undefined && (typeof embedded !== "string" || !bytesEqual(fromB64(embedded), mlDsaPublicKey))) {
      return false;
    }
    const edPub = fromB64(sig.ed25519_pub as string);
    if (opts.expectedEd25519Public && !bytesEqual(edPub, opts.expectedEd25519Public)) return false;

    const input = messageSigningInput(message);
    if (!ml_dsa65.verify(fromB64(sig.ml_dsa as string), input, mlDsaPublicKey)) return false;
    const s = await subtle();
    const edKey = await s.importKey("raw", edPub as unknown as BufferSource, { name: "Ed25519" }, false, ["verify"]);
    return await s.verify("Ed25519", edKey, fromB64(sig.ed25519 as string) as unknown as BufferSource, input as unknown as BufferSource);
  } catch {
    return false;
  }
}
