import { beforeAll, describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { sign } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assemble, serialize } from '../src/build.ts';
import { generateKey, loadSigningKey, signCatalog } from '../src/sign.ts';
import { NOW, emptySources, fakeNetwork, fixtureSources } from './helpers.ts';

/*
 * The proof that an instance accepts what this repository publishes: the
 * catalog is built and signed here, then verified with Lumilex's own
 * lib/apps/catalog-verify.ts, imported from a checkout of dfrdn/lumilex
 * (LUMILEX_SRC, or ../lumilex beside this repository). Without a checkout
 * these tests are skipped and say so; REQUIRE_INSTANCE=1 (as CI sets) turns
 * the skip into a failure.
 */

const SRC = process.env.LUMILEX_SRC_RESOLVED ?? '';
const REQUIRED = process.env.REQUIRE_INSTANCE === '1';
const REPO = fileURLToPath(new URL('..', import.meta.url));

it('a Lumilex checkout is present when REQUIRE_INSTANCE=1', () => {
  if (REQUIRED) expect(SRC, 'REQUIRE_INSTANCE=1 but no Lumilex checkout was found (set LUMILEX_SRC)').not.toBe('');
});

type Verdict = { ok: true; catalog: { sequence: number }; unchanged: boolean } | { ok: false; reason: string; problems?: { message: string }[] };
type VerifyCatalog = (bytes: Uint8Array, sig: Uint8Array | string, keys: { kid: string; ed25519_spki_b64: string }[], opts: { lastSequence: number; lastSha256?: string | null; now: Date }) => Verdict;

describe.skipIf(!SRC)('a Lumilex instance accepts the signed catalog (lib/apps/catalog-verify.ts)', () => {
  let verifyCatalog: VerifyCatalog;
  const key = generateKey();
  const KID = 'test-1';
  const pinned = [{ kid: KID, ed25519_spki_b64: key.publicSpkiB64 }];
  let bytes: Buffer;
  let sig: string;
  let sequence: number;

  /** Sign bytes with no checks at all, to show the instance refuses what our sign step would have refused. */
  const rawSign = (b: Buffer, kid = KID) => JSON.stringify({ kid, sig: sign(null, b, loadSigningKey(key.privatePem)).toString('base64') });

  beforeAll(async () => {
    ({ verifyCatalog } = (await import(/* @vite-ignore */ `${SRC}/lib/apps/catalog-verify.ts`)) as { verifyCatalog: VerifyCatalog });
    const r = await assemble(fixtureSources(), { now: NOW, network: fakeNetwork() });
    expect(r.problems).toEqual([]);
    bytes = r.bytes!;
    sequence = r.catalog!.sequence;
    const s = signCatalog(bytes, loadSigningKey(key.privatePem), KID, pinned, NOW);
    if (!s.ok) throw new Error(JSON.stringify(s.problems));
    sig = s.signatureFile;
  });

  it('accepts the fixture catalog, signed here', () => {
    const v = verifyCatalog(bytes, sig, pinned, { lastSequence: 0, now: NOW });
    expect(v).toMatchObject({ ok: true, unchanged: false });
    // Serving the same catalog again is not a rollback.
    const again = verifyCatalog(bytes, sig, pinned, { lastSequence: sequence, lastSha256: (v as { sha256?: string }).sha256, now: NOW });
    expect(again).toMatchObject({ ok: true, unchanged: true });
  });

  it('refuses a tampered byte', () => {
    const tampered = Buffer.from(bytes);
    tampered[tampered.indexOf('Hearing notifier')] ^= 0x01;
    expect(verifyCatalog(tampered, sig, pinned, { lastSequence: 0, now: NOW })).toMatchObject({ ok: false, reason: 'bad_signature' });
  });

  it('refuses a kid the operator has not pinned', () => {
    expect(verifyCatalog(bytes, rawSign(bytes, 'test-2'), pinned, { lastSequence: 0, now: NOW })).toMatchObject({ ok: false, reason: 'unknown_kid' });
    expect(verifyCatalog(bytes, sig, [{ kid: 'other', ed25519_spki_b64: key.publicSpkiB64 }], { lastSequence: 0, now: NOW })).toMatchObject({ ok: false, reason: 'unknown_kid' });
  });

  it('refuses an older sequence', () => {
    expect(verifyCatalog(bytes, sig, pinned, { lastSequence: sequence + 1, now: NOW })).toMatchObject({ ok: false, reason: 'rollback' });
  });

  it('refuses an expiry more than 14 days away (our sign step refuses it first)', () => {
    const frozen = serialize({ ...JSON.parse(bytes.toString()), expires_at: '2026-12-15T00:00:01Z' });
    expect(signCatalog(frozen, loadSigningKey(key.privatePem), KID, pinned, NOW).ok).toBe(false);
    expect(verifyCatalog(frozen, rawSign(frozen), pinned, { lastSequence: 0, now: NOW })).toMatchObject({ ok: false, reason: 'frozen' });
  });

  it('refuses an id that breaks the prefix rule (our build refuses it first)', () => {
    const c = JSON.parse(bytes.toString());
    c.apps = c.apps.map((a: { id: string }) => (a.id === 'example.lawyer.nlrc-2026' ? { ...a, id: 'example.acme.nlrc-2026' } : a));
    const broken = serialize(c);
    expect(signCatalog(broken, loadSigningKey(key.privatePem), KID, pinned, NOW).ok).toBe(false);
    const v = verifyCatalog(broken, rawSign(broken), pinned, { lastSequence: 0, now: NOW });
    expect(v).toMatchObject({ ok: false, reason: 'invalid' });
    expect(JSON.stringify((v as { problems?: unknown }).problems)).toMatch(/must begin with example\.lawyer\./);
  });

  it('accepts the empty catalog', async () => {
    const r = await assemble(emptySources(), { now: NOW, network: fakeNetwork() });
    const s = signCatalog(r.bytes!, loadSigningKey(key.privatePem), KID, pinned, NOW);
    if (!s.ok) throw new Error(JSON.stringify(s.problems));
    expect(verifyCatalog(r.bytes!, s.signatureFile, pinned, { lastSequence: 0, now: NOW })).toMatchObject({ ok: true });
  });

  it('accepts what the command line makes from this repository: keygen, build --pages --sign', () => {
    const dir = mkdtempSync(join(tmpdir(), 'lumilex-catalog-'));
    try {
      const tsx = join(REPO, 'node_modules', '.bin', 'tsx');
      const run = (args: string[], env: Record<string, string> = {}) =>
        execFileSync(tsx, [join(REPO, 'scripts', 'catalog.ts'), ...args], { cwd: REPO, encoding: 'utf8', env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });

      const keyPath = join(dir, 'k.pem');
      const out = run(['keygen', 'cli-1', '--out', keyPath]);
      const printed = JSON.parse(out.slice(out.indexOf('{'), out.lastIndexOf('}') + 1)) as { kid: string; ed25519_spki_b64: string };
      expect(printed.kid).toBe('cli-1');
      expect(out).not.toMatch(/PRIVATE KEY/);
      expect(() => run(['keygen', 'cli-2', '--out', join(REPO, 'k.pem')])).toThrow(/refusing to write a private key inside this repository/);
      expect(existsSync(join(REPO, 'k.pem'))).toBe(false);

      const keysPath = join(dir, 'keys.json');
      writeFileSync(keysPath, JSON.stringify({ keys: [printed] }));
      const dist = join(dir, 'dist');
      run(['build', '--pages', '--sign', '--keys', keysPath, '--out', dist], {
        CATALOG_SIGNING_KEY: readFileSync(keyPath, 'utf8'),
        CATALOG_KID: 'cli-1',
      });
      expect(readFileSync(join(dist, 'CNAME'), 'utf8')).toBe('apps.lumilex.co\n');
      expect(existsSync(join(dist, 'index.html'))).toBe(true);
      const v = verifyCatalog(readFileSync(join(dist, 'catalog.json')), readFileSync(join(dist, 'catalog.json.sig')), [printed], { lastSequence: 0, now: new Date() });
      expect(v).toMatchObject({ ok: true });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
