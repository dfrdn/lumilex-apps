import { describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { assemble, manifestProblems, sha256Hex, type Sources } from '../src/build.ts';
import { authorNotes } from '../src/authors.ts';
import { manilaDay, packValueProblems } from '../src/pack.ts';
import { readPreviousSequence, SEQUENCE_SLACK_SECONDS } from '../src/previous.ts';
import { CATALOG_LIFETIME_DAYS, MAX_CATALOG_LIFETIME_DAYS, SIGNING_INTERVAL_DAYS, type ConnectedEntry } from '../src/rules.ts';
import { generateKey, loadSigningKey, signCatalog } from '../src/sign.ts';
import { MANIFEST_CASES, MANIFEST_URL, PACK_CASES, fixtureManifest, fixturePack } from './cases.ts';
import { NOW, fakeNetwork, fixtureSources, listing, servedFiles } from './helpers.ts';
import { LOCALE_IDS, localeSources } from './locale-sources.ts';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const NOTIFIER = 'com.example.acme.hearing-notifier';
const PACK = 'example.lawyer.nlrc-2026';
const TODAY = manilaDay(NOW);

function messages(r: { problems: { message: string }[] }): string {
  return r.problems.map((p) => p.message).join('\n');
}

describe('a connected app’s manifest is held to what an instance checks at install', () => {
  const entry = listing(fixtureSources(), NOTIFIER) as ConnectedEntry;
  const check = (m: unknown) => manifestProblems(m, entry, '1.2.0', MANIFEST_URL, 'apps/x.json', '/versions/0/manifest_url');

  it('control: the fixture manifest passes', () => {
    expect(check(fixtureManifest())).toEqual([]);
  });

  for (const [name, change] of MANIFEST_CASES) {
    it(`refuses ${name}`, () => {
      const m = fixtureManifest();
      change(m);
      expect(check(m).length, name).toBeGreaterThan(0);
    });
  }

  it('fails the build, not only the check', async () => {
    const s = fixtureSources();
    const m = fixtureManifest();
    delete m.serviceRole;
    const bytes = Buffer.from(JSON.stringify(m));
    const files = servedFiles();
    files.set(MANIFEST_URL, bytes);
    const digest = sha256Hex(bytes);
    listing(s, NOTIFIER).versions[0].sha256 = digest;
    listing(s, NOTIFIER).verified.manifest_sha256 = digest;
    const r = await assemble(s, { now: NOW, network: fakeNetwork({ files }) });
    expect(r.catalog).toBeUndefined();
    expect(messages(r)).toMatch(/names its access level.*an instance refuses to install it/);
  });
});

describe('a content pack is held to what an instance checks when it is added', () => {
  it('control: the fixture pack passes', () => {
    expect(packValueProblems(fixturePack(), 'apps/x.json', TODAY)).toEqual([]);
  });

  for (const [name, change] of PACK_CASES) {
    it(`refuses ${name}`, () => {
      const p = fixturePack();
      change(p);
      expect(packValueProblems(p, 'apps/x.json', TODAY).length, name).toBeGreaterThan(0);
    });
  }

  it('holds a check’s date to today in Manila, not UTC', () => {
    const p = fixturePack();
    p[0].checkedBy[0].on = '2026-12-01';
    // 20:00 UTC on 30 November is 04:00 on 1 December in Manila.
    expect(packValueProblems(p, 'apps/x.json', manilaDay(new Date('2026-11-30T20:00:00Z')))).toEqual([]);
    expect(packValueProblems(p, 'apps/x.json', manilaDay(new Date('2026-11-30T15:00:00Z'))).length).toBe(1);
  });
});

describe('the rules this repository adds', () => {
  async function refused(change: (s: Sources) => void): Promise<string> {
    const s = fixtureSources();
    change(s);
    const r = await assemble(s, { now: NOW, network: fakeNetwork() });
    expect(r.catalog).toBeUndefined();
    return messages(r);
  }

  it('a pack is served from its publisher’s domain or a host under it', async () => {
    expect(await refused((s) => { listing(s, PACK).content.url = 'https://cdn.elsewhere.com/nlrc-2026.json'; })).toMatch(/served from its publisher's domain, lawyer\.example, or a host under it/);
  });

  it('a review cannot be dated after the build', async () => {
    expect(await refused((s) => { Object.assign(listing(s, PACK).verified, { on: '2030-01-01', expires: '2030-12-31' }); })).toMatch(/cannot be dated after the build/);
  });

  it('a content pack is revoked only with "*"', async () => {
    expect(await refused((s) => { (s.revoked.data as unknown[]).push({ app: PACK, versions: ['1.0.0'], reason: 'Wrong periods.', on: '2026-11-30' }); })).toMatch(/a content pack has no versions; revoke it with \["\*"\]/);
    const s = fixtureSources();
    (s.revoked.data as unknown[]).push({ app: PACK, versions: ['*'], reason: 'Wrong periods.', on: '2026-11-30' });
    expect((await assemble(s, { now: NOW, network: fakeNetwork() })).problems).toEqual([]);
  });

  it('notes a revocation of an id nothing lists, without failing', async () => {
    const s = fixtureSources();
    (s.revoked.data as unknown[]).push({ app: 'example.nobody.thing', versions: ['*'], reason: 'Gone.', on: '2026-11-30' });
    const r = await assemble(s, { now: NOW, network: fakeNetwork() });
    expect(r.problems).toEqual([]);
    expect(r.notes.join('\n')).toMatch(/example\.nobody\.thing is not in apps\//);
  });
});

describe('dropFailingListings', () => {
  it('leaves out a listing whose address fails, with a note, and signs the rest', async () => {
    const answers = new Map([['https://lawyer.example/nlrc-2026.json', { status: 404 }]]);
    const r = await assemble(fixtureSources(), { now: NOW, network: fakeNetwork({ answers }), dropFailingListings: true });
    expect(r.problems).toEqual([]);
    expect(r.catalog!.apps.map((a) => a.id)).toEqual([NOTIFIER]);
    expect(r.notes.join('\n')).toMatch(/example\.lawyer\.nlrc-2026: left out of this catalog/);
  });

  it('is off unless asked for', async () => {
    const answers = new Map([['https://lawyer.example/nlrc-2026.json', { status: 404 }]]);
    expect((await assemble(fixtureSources(), { now: NOW, network: fakeNetwork({ answers }) })).catalog).toBeUndefined();
  });
});

describe('the order of the catalog does not depend on the locale', () => {
  const codeOrder = [...LOCALE_IDS].sort();

  it('ids are in code-point order', async () => {
    const r = await assemble(localeSources(), { now: NOW, network: fakeNetwork() });
    expect(r.problems).toEqual([]);
    expect(r.catalog!.apps.map((a) => a.id)).toEqual(['com.example.acme.hearing-notifier', ...codeOrder]);
  });

  it('the same bytes under et_EE, lt_LT and da_DK as under C', () => {
    const tsx = `${REPO}node_modules/.bin/tsx`;
    const run = (locale: string) => JSON.parse(execFileSync(tsx, [`${REPO}test/scripts/locale-order.ts`], {
      cwd: REPO, encoding: 'utf8', env: { ...process.env, LC_ALL: locale, LANG: locale }, stdio: ['ignore', 'pipe', 'pipe'],
    })) as { sha256: string; ids: string[] };
    const base = run('C');
    expect(base.ids.slice(1)).toEqual(codeOrder);
    for (const locale of ['et_EE.UTF-8', 'lt_LT.UTF-8', 'da_DK.UTF-8']) expect(run(locale), locale).toEqual(base);
  });

  it('no source orders by locale', () => {
    for (const file of ['src/build.ts', 'src/rules.ts', 'src/authors.ts', 'scripts/catalog.ts']) {
      expect(readFileSync(`${REPO}${file}`, 'utf8'), file).not.toMatch(/localeCompare\(/);
    }
  });
});

describe('the previous sequence', () => {
  const k = generateKey();
  const pinned = [{ kid: '2026-1', ed25519_spki_b64: k.publicSpkiB64 }];
  const URL_ = 'https://apps.lumilex.co/catalog.json';
  const seconds = Math.floor(NOW.getTime() / 1000);

  function served(sequence: number, signed = true) {
    const bytes = Buffer.from(`${JSON.stringify({ sequence })}\n`);
    const sig = JSON.stringify({ kid: '2026-1', sig: (signed ? sign(null, bytes, loadSigningKey(k.privatePem)) : Buffer.alloc(64)).toString('base64') });
    const files = new Map<string, Uint8Array>([[URL_, bytes], [`${URL_}.sig`, Buffer.from(sig)]]);
    return async (url: string) => {
      const b = files.get(url);
      if (!b) throw new Error('answered 404, not 200');
      return b;
    };
  }

  it('is taken from a catalog that verifies with a listed key', async () => {
    expect(await readPreviousSequence(URL_, { pinned, now: NOW, fetchBytes: served(seconds + 10) })).toMatchObject({ ok: true, sequence: seconds + 10 });
  });

  it('is ignored, with a warning, when the signature does not verify', async () => {
    const r = await readPreviousSequence(URL_, { pinned, now: NOW, fetchBytes: served(9007199254740991, false) });
    expect(r).toEqual({ ok: true, message: expect.stringMatching(/does not verify/) });
    expect(await readPreviousSequence(URL_, { pinned: [], now: NOW, fetchBytes: served(seconds + 10) })).toEqual({ ok: true, message: expect.any(String) });
  });

  it('refuses a verified sequence more than a day ahead of the clock', async () => {
    expect(await readPreviousSequence(URL_, { pinned, now: NOW, fetchBytes: served(seconds + SEQUENCE_SLACK_SECONDS + 1) })).toMatchObject({ ok: false });
    expect(await readPreviousSequence(URL_, { pinned, now: NOW, fetchBytes: served(seconds + SEQUENCE_SLACK_SECONDS) })).toMatchObject({ ok: true });
  });

  it('falls back to the clock when nothing is published', async () => {
    expect(await readPreviousSequence('https://nothing.example.com/catalog.json', { pinned, now: NOW, fetchBytes: served(1) })).toEqual({ ok: true, message: expect.stringMatching(/could not read/) });
  });

  it('signs above the verified one', async () => {
    const r = await assemble(fixtureSources(), { now: NOW, network: fakeNetwork(), previousSequence: seconds + 10 });
    const s = signCatalog(r.bytes!, loadSigningKey(k.privatePem), '2026-1', pinned, NOW);
    expect(s.ok).toBe(true);
    expect(r.catalog!.sequence).toBe(seconds + 11);
  });
});

describe('the catalog outlives missed signings', () => {
  it('Publish re-signs on the interval the lifetime assumes', () => {
    const workflow = readFileSync(`${REPO}.github/workflows/publish.yml`, 'utf8');
    const cron = /cron:\s*'([^']+)'/.exec(workflow)?.[1];
    expect(cron, 'publish.yml has a schedule').toBeDefined();
    const [, , dom, month, dow] = cron!.split(/\s+/);
    expect({ dom, month, dow }, 'publish.yml re-signs daily').toEqual({ dom: '*', month: '*', dow: '*' });
    expect(SIGNING_INTERVAL_DAYS).toBe(1);
  });

  it('leaves at least two days of margin after the next scheduled signing, inside the ceiling', () => {
    expect(CATALOG_LIFETIME_DAYS - SIGNING_INTERVAL_DAYS).toBeGreaterThanOrEqual(2);
    expect(CATALOG_LIFETIME_DAYS).toBeLessThan(MAX_CATALOG_LIFETIME_DAYS);
  });
});

describe('authorNotes', () => {
  it('notes a publisher whose github is not the pull request’s author', () => {
    const s = fixtureSources();
    expect(authorNotes('fixture-lawyer', ['apps/example.lawyer.nlrc-2026.json'], s)).toEqual([]);
    expect(authorNotes('Fixture-Lawyer', ['publishers/lawyer.json'], s)).toEqual([]);
    expect(authorNotes('someone', ['apps/example.lawyer.nlrc-2026.json', 'README.md'], s)).toEqual([
      expect.stringMatching(/publisher lawyer names github fixture-lawyer, but this pull request is from someone/),
    ]);
    expect(authorNotes('someone', [`apps/${NOTIFIER}.json`], s)).toEqual([expect.stringMatching(/publisher acme names no github account/)]);
  });
});
