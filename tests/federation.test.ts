/**
 * Tests for src/federation.ts — GAP-16: Cross-registry federation
 */

import {
  STOP_VERBS,
  RegistryTier,
  FederationSyncType,
  TrustAnchorCache,
  makeFederationSync,
  validateCrossRegistryCommand,
  type RegistryIdentity,
  type FederationSyncPayload,
} from '../src/federation.js';
import { RCANMessage, MessageType } from '../src/message.js';
import { Role } from '../src/identity.js';

// ── Helpers ───────────────────────────────────────────────────────────────────

async function generateEd25519Keypair(): Promise<{
  privateKey: CryptoKey;
  publicKeyPem: string;
}> {
  const subtle = (globalThis.crypto ?? (await import('node:crypto')).webcrypto).subtle;
  const kp = (await subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const spki = new Uint8Array(await subtle.exportKey('spki', kp.publicKey));
  const b64 = Buffer.from(spki).toString('base64');
  const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${b64}\n-----END PUBLIC KEY-----`;
  return { privateKey: kp.privateKey, publicKeyPem };
}

async function signEd25519Jwt(
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
): Promise<string> {
  const subtle = (globalThis.crypto ?? (await import('node:crypto')).webcrypto).subtle;
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const input = new TextEncoder().encode(`${header}.${body}`);
  const sig = new Uint8Array(await subtle.sign('Ed25519', privateKey, input));
  return `${header}.${body}.${Buffer.from(sig).toString('base64url')}`;
}

function makeIdentity(url: string, publicKeyPem = '-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----'): RegistryIdentity {
  return {
    registryUrl:  url,
    tier:         RegistryTier.AUTHORITATIVE,
    publicKeyPem,
    domain:       'example.com',
    verifiedAt:   new Date().toISOString(),
  };
}

function makeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
  const body   = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.fakesig`;
}

// ── RegistryTier enum ─────────────────────────────────────────────────────────

describe('RegistryTier', () => {
  test('has root, authoritative, community', () => {
    expect(RegistryTier.ROOT).toBe('root');
    expect(RegistryTier.AUTHORITATIVE).toBe('authoritative');
    expect(RegistryTier.COMMUNITY).toBe('community');
  });
});

// ── FederationSyncType enum ───────────────────────────────────────────────────

describe('FederationSyncType', () => {
  test('has consent, revocation, key', () => {
    expect(FederationSyncType.CONSENT).toBe('consent');
    expect(FederationSyncType.REVOCATION).toBe('revocation');
    expect(FederationSyncType.KEY).toBe('key');
  });
});

// ── TrustAnchorCache ──────────────────────────────────────────────────────────

describe('TrustAnchorCache', () => {
  test('stores and retrieves an identity', () => {
    const cache = new TrustAnchorCache();
    const id = makeIdentity('https://reg.example.com');
    cache.set(id);
    expect(cache.lookup('https://reg.example.com')).toEqual(id);
  });

  test('returns undefined for unknown URL', () => {
    const cache = new TrustAnchorCache();
    expect(cache.lookup('https://unknown.example.com')).toBeUndefined();
  });

  test('replaces an existing entry on set()', () => {
    const cache = new TrustAnchorCache();
    const id1 = makeIdentity('https://reg.example.com');
    const id2 = { ...id1, tier: RegistryTier.ROOT };
    cache.set(id1);
    cache.set(id2);
    expect(cache.lookup('https://reg.example.com')?.tier).toBe(RegistryTier.ROOT);
  });

  test('verifyRegistryJwt throws for unknown registry', async () => {
    const cache = new TrustAnchorCache();
    const token = makeJwt({ iss: 'https://unknown.example.com' });
    await expect(
      cache.verifyRegistryJwt(token, 'https://unknown.example.com'),
    ).rejects.toThrow('REGISTRY_UNKNOWN');
  });

  test('verifyRegistryJwt verifies valid Ed25519 signature and exp', async () => {
    const cache = new TrustAnchorCache();
    const { privateKey, publicKeyPem } = await generateEd25519Keypair();
    const id = makeIdentity('https://reg.example.com', publicKeyPem);
    cache.set(id);
    const token = await signEd25519Jwt(
      { iss: 'https://reg.example.com', exp: Math.floor(Date.now() / 1000) + 3600 },
      privateKey,
    );
    const result = await cache.verifyRegistryJwt(token, 'https://reg.example.com');
    expect(result).toEqual(id);
  });

  test('verifyRegistryJwt rejects forged signature (fail closed)', async () => {
    const cache = new TrustAnchorCache();
    const { publicKeyPem } = await generateEd25519Keypair();
    cache.set(makeIdentity('https://reg.example.com', publicKeyPem));
    const forged = makeJwt({
      iss: 'https://reg.example.com',
      exp: Math.floor(Date.now() / 1000) + 3600,
    });
    await expect(
      cache.verifyRegistryJwt(forged, 'https://reg.example.com'),
    ).rejects.toThrow('REGISTRY_JWT_SIG_INVALID');
  });

  test('verifyRegistryJwt rejects missing or expired exp', async () => {
    const cache = new TrustAnchorCache();
    const { privateKey, publicKeyPem } = await generateEd25519Keypair();
    cache.set(makeIdentity('https://reg.example.com', publicKeyPem));

    const noExp = await signEd25519Jwt({ iss: 'https://reg.example.com' }, privateKey);
    await expect(
      cache.verifyRegistryJwt(noExp, 'https://reg.example.com'),
    ).rejects.toThrow('REGISTRY_JWT_MISSING_EXP');

    const expired = await signEd25519Jwt(
      { iss: 'https://reg.example.com', exp: Math.floor(Date.now() / 1000) - 10 },
      privateKey,
    );
    await expect(
      cache.verifyRegistryJwt(expired, 'https://reg.example.com'),
    ).rejects.toThrow('REGISTRY_JWT_EXPIRED');
  });

  test('verifyRegistryJwt throws when iss does not match url', async () => {
    const cache = new TrustAnchorCache();
    const id = makeIdentity('https://reg.example.com');
    cache.set(id);
    const token = makeJwt({ iss: 'https://other.example.com' });
    await expect(
      cache.verifyRegistryJwt(token, 'https://reg.example.com'),
    ).rejects.toThrow('REGISTRY_JWT_ISS_MISMATCH');
  });

  test('verifyRegistryJwt throws for malformed token', async () => {
    const cache = new TrustAnchorCache();
    const id = makeIdentity('https://reg.example.com');
    cache.set(id);
    await expect(
      cache.verifyRegistryJwt('bad.token', 'https://reg.example.com'),
    ).rejects.toThrow();
  });

  test('discoverViaDns returns undefined when DNS is unavailable/fails', async () => {
    const cache = new TrustAnchorCache();
    // DNS lookup for a non-existent domain should return undefined, not throw
    const result = await cache.discoverViaDns('_nonexistent_rcan_test_domain_12345.invalid');
    expect(result).toBeUndefined();
  });
});

// ── makeFederationSync ────────────────────────────────────────────────────────

describe('makeFederationSync', () => {
  test('creates a FEDERATION_SYNC message', () => {
    const syncPayload: FederationSyncPayload = {
      sourceRegistry: 'https://source.example.com',
      targetRegistry: 'https://target.example.com',
      syncType:       FederationSyncType.CONSENT,
      payload:        { consentId: 'c123' },
      signature:      'sig123',
    };
    const msg = makeFederationSync(
      'https://source.example.com',
      'https://target.example.com',
      FederationSyncType.CONSENT,
      syncPayload,
    );
    expect(msg).toBeInstanceOf(RCANMessage);
    expect(msg.cmd).toBe('federation_sync');
    expect(msg.params?.['msg_type']).toBe(MessageType.FLEET_COMMAND);
    expect(msg.params?.['source_registry']).toBe('https://source.example.com');
    expect(msg.params?.['sync_type']).toBe(FederationSyncType.CONSENT);
  });
});

// ── validateCrossRegistryCommand ─────────────────────────────────────────────

describe('validateCrossRegistryCommand', () => {
  const LOCAL = 'https://local.example.com';
  const REMOTE = 'https://remote.example.com';

  function makeMsg(params: Record<string, unknown> = {}): RCANMessage {
    return new RCANMessage({
      cmd:    'test_cmd',
      target: 'rcan://bot1',
      params,
    });
  }

  test('STOP_VERBS bypasses trust checks (P66 invariant)', async () => {
    const cache = new TrustAnchorCache();
    for (const cmd of STOP_VERBS) {
      const msg = new RCANMessage({ cmd, target: 'rcan://bot1', params: { source_registry: REMOTE } });
      const result = await validateCrossRegistryCommand(msg, LOCAL, cache);
      expect(result.valid).toBe(true);
      expect(result.reason).toContain('P66');
    }
  });

  test('SAFETY-typed RESUME does NOT bypass trust checks (regression)', async () => {
    const cache = new TrustAnchorCache();
    const msg = new RCANMessage({
      cmd: 'RESUME',
      target: 'rcan://bot1',
      params: { msg_type: MessageType.SAFETY, source_registry: REMOTE },
    });
    const result = await validateCrossRegistryCommand(msg, LOCAL, cache);
    expect(result.valid).toBe(false);
    expect(result.reason).toContain('REGISTRY_UNKNOWN');
  });

  test('ESTOP by cmd name always valid', async () => {
    const cache = new TrustAnchorCache();
    const msg = new RCANMessage({ cmd: 'estop', target: 'rcan://bot1', params: { source_registry: REMOTE } });
    const result = await validateCrossRegistryCommand(msg, LOCAL, cache);
    expect(result.valid).toBe(true);
  });

  test('local registry message is always valid', async () => {
    const cache = new TrustAnchorCache();
    const msg = makeMsg({ msg_type: 1, source_registry: LOCAL });
    const result = await validateCrossRegistryCommand(msg, LOCAL, cache);
    expect(result.valid).toBe(true);
  });

  test('unknown source registry returns invalid', async () => {
    const cache = new TrustAnchorCache();
    const msg = makeMsg({ msg_type: 1, source_registry: REMOTE });
    const result = await validateCrossRegistryCommand(msg, LOCAL, cache);
    expect(result.valid).toBe(false);
    expect(result.reason).toContain('REGISTRY_UNKNOWN');
  });

  test('known registry with signed LoA=1 JWT is blocked', async () => {
    const cache = new TrustAnchorCache();
    const { privateKey, publicKeyPem } = await generateEd25519Keypair();
    cache.set(makeIdentity(REMOTE, publicKeyPem));
    const jwt = await signEd25519Jwt(
      { iss: REMOTE, loa: 1, exp: Math.floor(Date.now() / 1000) + 3600 },
      privateKey,
    );
    const msg = makeMsg({ msg_type: 1, source_registry: REMOTE, registry_jwt: jwt, consent_id: 'c-1' });
    const result = await validateCrossRegistryCommand(msg, LOCAL, cache);
    expect(result.valid).toBe(false);
    expect(result.reason).toContain('LOA_INSUFFICIENT');
  });

  test('known registry with valid signed LoA=2 JWT and consent_id is accepted', async () => {
    const cache = new TrustAnchorCache();
    const { privateKey, publicKeyPem } = await generateEd25519Keypair();
    cache.set(makeIdentity(REMOTE, publicKeyPem));
    const jwt = await signEd25519Jwt(
      { iss: REMOTE, loa: 2, exp: Math.floor(Date.now() / 1000) + 3600 },
      privateKey,
    );
    const msg = makeMsg({ msg_type: 1, source_registry: REMOTE, registry_jwt: jwt, consent_id: 'consent-123' });
    const result = await validateCrossRegistryCommand(msg, LOCAL, cache);
    expect(result.valid).toBe(true);
  });

  test('known registry with unsigned/forged LoA=2 JWT is rejected', async () => {
    const cache = new TrustAnchorCache();
    const { publicKeyPem } = await generateEd25519Keypair();
    cache.set(makeIdentity(REMOTE, publicKeyPem));
    const forgedJwt = makeJwt({ iss: REMOTE, loa: 2, exp: Math.floor(Date.now() / 1000) + 3600 });
    const msg = makeMsg({ msg_type: 1, source_registry: REMOTE, registry_jwt: forgedJwt, consent_id: 'consent-123' });
    const result = await validateCrossRegistryCommand(msg, LOCAL, cache);
    expect(result.valid).toBe(false);
    expect(result.reason).toContain('REGISTRY_JWT_SIG_INVALID');
  });

  test('known registry with valid signed JWT requires consent_id', async () => {
    const cache = new TrustAnchorCache();
    const { privateKey, publicKeyPem } = await generateEd25519Keypair();
    cache.set(makeIdentity(REMOTE, publicKeyPem));
    const jwt = await signEd25519Jwt(
      { iss: REMOTE, loa: Role.OPERATOR, exp: Math.floor(Date.now() / 1000) + 3600 },
      privateKey,
    );

    const missingConsent = makeMsg({ msg_type: 1, source_registry: REMOTE, registry_jwt: jwt });
    const resMissing = await validateCrossRegistryCommand(missingConsent, LOCAL, cache);
    expect(resMissing.valid).toBe(false);
    expect(resMissing.reason).toContain('CONSENT_MISSING');

    const withConsent = makeMsg({ msg_type: 1, source_registry: REMOTE, registry_jwt: jwt, consent_id: 'c-1' });
    const resOk = await validateCrossRegistryCommand(withConsent, LOCAL, cache);
    expect(resOk.valid).toBe(true);
  });

  test('foreign-registry command without registry_jwt fails closed even with self-asserted msg.loa', async () => {
    const cache = new TrustAnchorCache();
    const { publicKeyPem } = await generateEd25519Keypair();
    cache.set(makeIdentity(REMOTE, publicKeyPem));
    const msg = RCANMessage.fromJSON({
      ...makeMsg({ msg_type: 1, source_registry: REMOTE, consent_id: 'c-1' }).toJSON(),
      loa: Role.OPERATOR,
    } as Record<string, unknown>);
    const result = await validateCrossRegistryCommand(msg, LOCAL, cache);
    expect(result.valid).toBe(false);
    expect(result.reason).toContain('REGISTRY_JWT_MISSING');
  });

  test('foreign-registry command with non-hierarchical CONTRIBUTOR role (JWT level 2.5) is rejected', async () => {
    const cache = new TrustAnchorCache();
    const { privateKey, publicKeyPem } = await generateEd25519Keypair();
    cache.set(makeIdentity(REMOTE, publicKeyPem));
    const jwt = await signEd25519Jwt(
      { iss: REMOTE, rcan_role: 2.5, exp: Math.floor(Date.now() / 1000) + 3600 },
      privateKey,
    );
    const msg = makeMsg({ msg_type: 1, source_registry: REMOTE, registry_jwt: jwt, consent_id: 'c-1' });
    const result = await validateCrossRegistryCommand(msg, LOCAL, cache);
    expect(result.valid).toBe(false);
    expect(result.reason).toContain('LOA_INSUFFICIENT');
  });

  test('message without source_registry treated as local', async () => {
    const cache = new TrustAnchorCache();
    const msg = makeMsg({ msg_type: 1 });
    const result = await validateCrossRegistryCommand(msg, LOCAL, cache);
    expect(result.valid).toBe(true);
  });
});
