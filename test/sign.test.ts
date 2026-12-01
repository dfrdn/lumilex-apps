import { describe, expect, it } from 'vitest';
import { createPrivateKey, verify, createPublicKey } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { assemble, serialize } from '../src/build.ts';
import { generateKey, loadSigningKey, readKeysFile, signCatalog } from '../src/sign.ts';
import { NOW, fakeNetwork, fixtureSources } from './helpers.ts';

async function built() {
  const r = await assemble(fixtureSources(), { now: NOW, network: fakeNetwork() });
  return r.bytes!;
}

describe('signing', () => {
  const k = generateKey();
  const pinned = [{ kid: '2026-1', ed25519_spki_b64: k.publicSpkiB64 }];

  it('control: signs the exact bytes, in the { kid, sig } shape', async () => {
    const bytes = await built();
    const r = signCatalog(bytes, loadSigningKey(k.privatePem), '2026-1', pinned, NOW);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const file = JSON.parse(r.signatureFile);
    expect(Object.keys(file)).toEqual(['kid', 'sig']);
    const pub = createPublicKey({ key: Buffer.from(k.publicSpkiB64, 'base64'), format: 'der', type: 'spki' });
    expect(verify(null, bytes, pub, Buffer.from(file.sig, 'base64'))).toBe(true);
  });

  it('reads the key as PEM, as base64 PEM, and as base64 DER', () => {
    const der = createPrivateKey(k.privatePem).export({ format: 'der', type: 'pkcs8' }).toString('base64');
    for (const v of [k.privatePem, Buffer.from(k.privatePem).toString('base64'), der]) {
      expect(loadSigningKey(v).asymmetricKeyType).toBe('ed25519');
    }
    expect(() => loadSigningKey('not a key')).toThrow(/not a PKCS#8 private key/);
  });

  it('refuses a kid keys.json does not list, and a key that is not the listed one', async () => {
    const bytes = await built();
    const r1 = signCatalog(bytes, loadSigningKey(k.privatePem), '2026-2', pinned, NOW);
    expect(r1.ok ? '' : r1.problems[0].message).toMatch(/kid 2026-2 is not in keys\.json/);
    const other = generateKey();
    const r2 = signCatalog(bytes, loadSigningKey(other.privatePem), '2026-1', pinned, NOW);
    expect(r2.ok ? '' : r2.problems[0].message).toMatch(/not the key keys\.json lists as 2026-1/);
  });

  it('refuses a catalog that fails a check: a frozen expiry, an expired one, a broken id', async () => {
    const c = JSON.parse((await built()).toString());
    const key = loadSigningKey(k.privatePem);
    const frozen = { ...c, expires_at: '2026-12-16T00:00:00Z' };
    const expired = { ...c, expires_at: '2026-11-30T00:00:00Z' };
    const broken = { ...c, apps: c.apps.map((a: { id: string }, i: number) => (i === 1 ? { ...a, id: 'example.acme.nlrc-2026' } : a)) };
    const why = (x: unknown) => {
      const r = signCatalog(serialize(x as never), key, '2026-1', pinned, NOW);
      return r.ok ? '' : r.problems.map((p) => p.message).join('\n');
    };
    expect(why(frozen)).toMatch(/more than 14 days away/);
    expect(why(expired)).toMatch(/expires_at has passed/);
    expect(why(broken)).toMatch(/must begin with example\.lawyer\./);
  });

  it('reads keys.json strictly', () => {
    const dir = mkdtempSync(join(tmpdir(), 'lumilex-keys-'));
    try {
      const path = join(dir, 'keys.json');
      writeFileSync(path, JSON.stringify({ keys: pinned }));
      expect(readKeysFile(path)).toEqual(pinned);
      writeFileSync(path, JSON.stringify({ keys: [{ ...pinned[0], private: 'x' }] }));
      expect(() => readKeysFile(path)).toThrow(/each key is/);
      writeFileSync(path, JSON.stringify({ keys: [{ kid: 'x', ed25519_spki_b64: 'AAAA' }] }));
      expect(() => readKeysFile(path)).toThrow(/not an Ed25519 public key/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
