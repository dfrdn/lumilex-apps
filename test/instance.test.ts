import { beforeAll, describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { sign } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assemble, manifestProblems, serialize } from '../src/build.ts';
import { EVENT_SCOPES, ICON_MAX_PX, ICON_MIN_PX, LOCATION_SCOPE, MAX_ICON_BYTES, NEVER_GRANTABLE, SCOPES, SPECIAL_SUFFIXES, checkOutboundUrl } from '../src/manifest.ts';
import { MAX_DAYS, manilaDay, packValueProblems } from '../src/pack.ts';
import { MAX_PACK_SETS, type ConnectedEntry } from '../src/rules.ts';
import { generateKey, loadSigningKey, signCatalog } from '../src/sign.ts';
import { MANIFEST_CASES, MANIFEST_URL, PACK_CASES, fixtureManifest, fixturePack } from './cases.ts';
import { NOW, emptySources, fakeNetwork, fixtureSources, listing, servedFiles } from './helpers.ts';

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

type ManifestCheck = { ok: true } | { ok: false; problems: { pointer: string; detail: string }[] };
type PackParse = { ok: true } | { ok: false; problems: { message: string }[] };

/*
 * What an instance checks when it installs a connected app or adds a content
 * pack, against what this repository's build checks: every manifest and pack
 * the fixture catalog pins must be accepted by Lumilex's own parsers, and each
 * broken case in test/cases.ts refused by both. The lists src/manifest.ts
 * copies are compared with the instance's.
 */
describe.skipIf(!SRC)('an instance installs what the catalog lists (connected-manifest.ts, catalog-content.ts)', () => {
  let parseConnectedManifest: (input: unknown, ctx: { manifestUrl: string }) => ManifestCheck;
  let parseContentPack: (raw: unknown) => PackParse;
  let catalog: { apps: ({ kind: 'connected'; versions: { manifest_url: string }[] } | { kind: 'content'; content: { url: string } })[] };
  const entry = listing(fixtureSources(), 'com.example.acme.hearing-notifier') as ConnectedEntry;
  const today = manilaDay(new Date());

  beforeAll(async () => {
    ({ parseConnectedManifest } = await import(/* @vite-ignore */ `${SRC}/lib/apps/connected-manifest.ts`));
    ({ parseContentPack } = await import(/* @vite-ignore */ `${SRC}/lib/apps/catalog-content.ts`));
    const r = await assemble(fixtureSources(), { now: NOW, network: fakeNetwork() });
    expect(r.problems).toEqual([]);
    catalog = r.catalog! as unknown as typeof catalog;
  });

  const served = (url: string) => JSON.parse(Buffer.from(servedFiles().get(url)!).toString('utf8'));

  it('accepts every manifest the fixture catalog pins', () => {
    const urls = catalog.apps.flatMap((a) => (a.kind === 'connected' ? a.versions.map((v) => v.manifest_url) : []));
    expect(urls.length).toBeGreaterThan(0);
    for (const url of urls) expect(parseConnectedManifest(served(url), { manifestUrl: url }), url).toMatchObject({ ok: true });
  });

  it('accepts every pack the fixture catalog pins', () => {
    const urls = catalog.apps.flatMap((a) => (a.kind === 'content' ? [a.content.url] : []));
    expect(urls.length).toBeGreaterThan(0);
    for (const url of urls) expect(parseContentPack(served(url)), url).toMatchObject({ ok: true });
  });

  for (const [name, change] of MANIFEST_CASES) {
    it(`both refuse a manifest with ${name}`, () => {
      const m = fixtureManifest();
      change(m);
      expect(parseConnectedManifest(m, { manifestUrl: MANIFEST_URL }), 'the instance').toMatchObject({ ok: false });
      expect(manifestProblems(m, entry, '1.2.0', MANIFEST_URL, 'apps/x.json', '').length, 'the build').toBeGreaterThan(0);
    });
  }

  for (const [name, change] of PACK_CASES) {
    it(`both refuse a pack with ${name}`, () => {
      const p = fixturePack();
      change(p);
      expect(parseContentPack(p), 'the instance').toMatchObject({ ok: false });
      expect(packValueProblems(p, 'apps/x.json', today).length, 'the build').toBeGreaterThan(0);
    });
  }

  it('src/manifest.ts copies the instance’s scopes, events, locations and icon limits', async () => {
    const scopes = await import(/* @vite-ignore */ `${SRC}/lib/apps/scopes.ts`);
    const events = await import(/* @vite-ignore */ `${SRC}/lib/events/catalog.ts`);
    const panels = await import(/* @vite-ignore */ `${SRC}/lib/apps/panels.ts`);
    const manifest = await import(/* @vite-ignore */ `${SRC}/lib/apps/connected-manifest.ts`);
    expect([...SCOPES]).toEqual([...scopes.SCOPES]);
    expect([...NEVER_GRANTABLE]).toEqual([...scopes.NEVER_GRANTABLE]);
    expect(EVENT_SCOPES).toEqual(events.EVENT_TYPES);
    expect(LOCATION_SCOPE).toEqual(panels.LOCATION_SCOPE);
    expect([MAX_ICON_BYTES, ICON_MIN_PX, ICON_MAX_PX]).toEqual([manifest.MAX_ICON_BYTES, manifest.ICON_MIN_PX, manifest.ICON_MAX_PX]);
  });

  it('src/pack.ts copies the instance’s limits', async () => {
    const check = await import(/* @vite-ignore */ `${SRC}/lib/content/check.ts`);
    const content = await import(/* @vite-ignore */ `${SRC}/lib/apps/catalog-content.ts`);
    expect(MAX_DAYS).toBe(check.MAX_DAYS);
    expect(MAX_PACK_SETS).toBe(content.MAX_PACK_SETS);
  });

  it('checkOutboundUrl refuses and admits the same hosts as the instance’s', async () => {
    const outbound = await import(/* @vite-ignore */ `${SRC}/lib/apps/outbound-url.ts`);
    const urls = [
      ...SPECIAL_SUFFIXES.map((tld) => `https://app.acme.${tld}/cb`),
      'https://localhost/cb', 'https://app.acme.com/cb', 'https://acme.com/cb', 'https://app.acme.com:443/cb', 'https://app.acme.com:8443/cb',
      'https://10.0.0.1/cb', 'http://app.acme.com/cb', 'https://u:p@app.acme.com/cb', 'https://other.com/cb', 'https://app.acme.co/cb',
    ];
    for (const url of urls) {
      const host = url.includes('acme.') ? `acme.${url.split('acme.')[1].split(/[/:]/)[0]}` : 'acme.com';
      expect(checkOutboundUrl(url, [host]).ok, url).toBe(outbound.checkOutboundUrl(url, [host]).ok);
    }
  });
});
