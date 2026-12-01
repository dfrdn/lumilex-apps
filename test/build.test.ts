import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { assemble, readSources, type Sources } from '../src/build.ts';
import { safeFetch } from '../src/fetch.ts';
import { NOW, emptySources, fakeFetch, fakeNetwork, fixtureSources, listing, servedFiles } from './helpers.ts';

const NOTIFIER = 'com.example.acme.hearing-notifier';
const PACK = 'example.lawyer.nlrc-2026';

async function build(s: Sources = fixtureSources(), net = fakeNetwork(), extra: { previousSequence?: number } = {}) {
  return assemble(s, { now: NOW, network: net, ...extra });
}

function messages(r: { problems: { message: string }[] }): string {
  return r.problems.map((p) => p.message).join('\n');
}

describe('assemble', () => {
  it('control: builds the fixture catalog with both proofs and both reviews', async () => {
    const r = await build();
    expect(r.problems).toEqual([]);
    // The fixture revokes a version the listing no longer names: legitimate, and noted.
    expect(r.notes).toEqual([expect.stringMatching(/^revoked\.json \/0: com\.example\.acme\.hearing-notifier lists none of 1\.1\.0/)]);
    const c = r.catalog!;
    expect(c.format).toBe('lumilex.catalog/1');
    expect(c.issued_at).toBe('2026-12-01T00:00:00Z');
    expect(c.expires_at).toBe('2026-12-11T00:00:00Z');
    expect(c.sequence).toBe(Math.floor(NOW.getTime() / 1000));
    expect(c.publishers.map((p) => [p.id, p.verified_domain])).toEqual([['acme', 'acme.example.com'], ['lawyer', 'lawyer.example']]);
    expect(c.apps.map((a) => [a.id, !!a.verified])).toEqual([[NOTIFIER, true], [PACK, true]]);
    expect(c.revoked).toHaveLength(1);
  });

  it('is deterministic: the same sources at the same time give the same bytes, keys in a fixed order', async () => {
    const a = await build();
    const shuffled = fixtureSources();
    shuffled.apps.reverse();
    shuffled.publishers.reverse();
    const b = await build(shuffled);
    expect(b.bytes!.equals(a.bytes!)).toBe(true);
    expect(Object.keys(a.catalog!)).toEqual(['format', 'issued_at', 'expires_at', 'sequence', 'publishers', 'apps', 'revoked']);
    expect(Object.keys(a.catalog!.apps[0])).toEqual(['id', 'kind', 'publisher', 'name', 'summary', 'categories', 'install_url', 'versions', 'verified']);
  });

  it('keeps the sequence above the one published now', async () => {
    const seconds = Math.floor(NOW.getTime() / 1000);
    expect((await build(undefined, undefined, { previousSequence: seconds + 50 })).catalog!.sequence).toBe(seconds + 51);
    expect((await build(undefined, undefined, { previousSequence: 3 })).catalog!.sequence).toBe(seconds);
  });

  it('builds an empty catalog from an empty repository', async () => {
    const r = await build(emptySources());
    expect(r.problems).toEqual([]);
    expect(r.catalog).toMatchObject({ publishers: [], apps: [], revoked: [] });
  });

  it('builds the repository as committed', async () => {
    const { sources, problems } = readSources(fileURLToPath(new URL('..', import.meta.url)));
    expect(problems).toEqual([]);
    const r = await build(sources);
    expect(r.problems).toEqual([]);
  });
});

describe('the listing pins its bytes', () => {
  it('fails when an address serves other bytes, and never re-pins', async () => {
    const files = servedFiles();
    files.set('https://acme.example.com/lumilex.json', Buffer.from('{"changed":true}'));
    const r = await build(undefined, fakeNetwork({ files }));
    expect(messages(r)).toMatch(/now serves bytes with sha256 [0-9a-f]{64}, not the [0-9a-f]{64} this listing pins/);
    expect(r.catalog).toBeUndefined();
  });

  it('fails when a content pack changes', async () => {
    const files = servedFiles();
    files.set('https://lawyer.example/nlrc-2026.json', Buffer.from('[]'));
    expect(messages(await build(undefined, fakeNetwork({ files })))).toMatch(/nlrc-2026\.json now serves bytes/);
  });

  it('refuses a redirect rather than following it', async () => {
    const answers = new Map([['https://acme.example.com/lumilex.json', { status: 302, location: 'https://elsewhere.example/m.json' }]]);
    expect(messages(await build(undefined, fakeNetwork({ answers })))).toMatch(/redirects to https:\/\/elsewhere\.example\/m\.json; redirects are not followed/);
  });

  it('refuses an address that is gone', async () => {
    const answers = new Map([['https://lawyer.example/nlrc-2026.json', { status: 404 }]]);
    expect(messages(await build(undefined, fakeNetwork({ answers })))).toMatch(/answered 404, not 200/);
  });

  it('fails when the manifest names another id or version', async () => {
    const files = servedFiles();
    const m = JSON.parse(Buffer.from(files.get('https://acme.example.com/lumilex.json')!).toString());
    m.version = '9.9.9';
    const bytes = Buffer.from(JSON.stringify(m));
    files.set('https://acme.example.com/lumilex.json', bytes);
    const s = fixtureSources();
    const digest = createHash('sha256').update(bytes).digest('hex');
    listing(s, NOTIFIER).versions[0].sha256 = digest;
    listing(s, NOTIFIER).verified.manifest_sha256 = digest;
    expect(messages(await build(s, fakeNetwork({ files })))).toMatch(/the manifest's version is 9\.9\.9, not 1\.2\.0/);
  });

  it('fails when a pack names nobody who checked it', async () => {
    const files = servedFiles();
    const pack = JSON.parse(Buffer.from(files.get('https://lawyer.example/nlrc-2026.json')!).toString());
    pack[0].checkedBy = [];
    const bytes = Buffer.from(JSON.stringify(pack));
    files.set('https://lawyer.example/nlrc-2026.json', bytes);
    const s = fixtureSources();
    const digest = createHash('sha256').update(bytes).digest('hex');
    listing(s, PACK).content.sha256 = digest;
    listing(s, PACK).verified.content_sha256 = digest;
    expect(messages(await build(s, fakeNetwork({ files })))).toMatch(/names nobody who checked it against a source/);
  });
});

describe('safeFetch', () => {
  const fetchImpl = fakeFetch({ files: new Map([['https://a.example/big', new Uint8Array(2048)]]) });
  it('refuses plain http, a port, and an IP address before fetching', async () => {
    for (const url of ['http://a.example/x', 'https://a.example:8443/x', 'https://10.0.0.1/x', 'https://user@a.example/x']) {
      await expect(safeFetch(url, { maxBytes: 10, fetchImpl })).rejects.toThrow(/only https addresses/);
    }
  });
  it('stops reading past the size cap', async () => {
    await expect(safeFetch('https://a.example/big', { maxBytes: 1024, fetchImpl })).rejects.toThrow(/more than the 1024 bytes/);
    expect((await safeFetch('https://a.example/big', { maxBytes: 4096, fetchImpl })).byteLength).toBe(2048);
  });
  it('gives up after its deadline', async () => {
    const slow = (_url: string, init: RequestInit) => new Promise<Response>((_, reject) => {
      init.signal?.addEventListener('abort', () => reject(new Error('aborted')));
    });
    await expect(safeFetch('https://a.example/x', { maxBytes: 10, timeoutMs: 50, fetchImpl: slow })).rejects.toThrow(/no answer within/);
  });
});

describe('domain proofs', () => {
  it('leaves out verified_domain, and the reviews of its apps, when a well-known proof fails', async () => {
    const answers = new Map([['https://acme.example.com/.well-known/lumilex-publisher.txt', { status: 404 }]]);
    const r = await build(undefined, fakeNetwork({ answers }));
    expect(r.problems).toEqual([]);
    const acme = r.catalog!.publishers.find((p) => p.id === 'acme')!;
    expect(acme.verified_domain).toBeUndefined();
    expect(r.catalog!.apps.find((a) => a.id === NOTIFIER)!.verified).toBeUndefined();
    expect(r.catalog!.apps.find((a) => a.id === PACK)!.verified).toBeDefined();
    expect(r.notes.join('\n')).toMatch(/acme\.example\.com is not proved .* answered 404/);
  });

  it('does not accept another publisher’s token', async () => {
    const files = servedFiles();
    files.set('https://acme.example.com/.well-known/lumilex-publisher.txt', Buffer.from('lumilex-publisher=lawyer\n'));
    const r = await build(undefined, fakeNetwork({ files }));
    expect(r.catalog!.publishers.find((p) => p.id === 'acme')!.verified_domain).toBeUndefined();
  });

  it('leaves out a DNS proof that is missing', async () => {
    const r = await build(undefined, fakeNetwork({ txt: new Map() }));
    expect(r.catalog!.publishers.find((p) => p.id === 'lawyer')!.verified_domain).toBeUndefined();
    expect(r.notes.join('\n')).toMatch(/TXT _lumilex-publisher\.lawyer\.example/);
  });
});

describe('the rules an instance applies', () => {
  async function refused(change: (s: Sources) => void): Promise<string> {
    const s = fixtureSources();
    change(s);
    const r = await build(s);
    expect(r.catalog).toBeUndefined();
    return messages(r);
  }

  it('an id must begin with its publisher’s domain reversed', async () => {
    expect(await refused((s) => {
      const l = listing(s, PACK);
      l.id = 'example.acme.nlrc-2026';
      s.apps.find((a) => a.data === l)!.file = 'apps/example.acme.nlrc-2026.json';
    })).toMatch(/must begin with example\.lawyer\./);
  });

  it('a connected app’s id is its manifest host reversed and one name', async () => {
    expect(await refused((s) => { listing(s, NOTIFIER).versions[0].manifest_url = 'https://cdn.acme.example.com/lumilex.json'; })).toMatch(/manifest host reversed/);
  });

  it('install_url is on the app’s own host', async () => {
    expect(await refused((s) => { listing(s, NOTIFIER).install_url = 'https://other.example/install'; })).toMatch(/install address must be on the app’s own host/);
  });

  it('the publisher must exist', async () => {
    expect(await refused((s) => { s.publishers = s.publishers.filter((p) => (p.data as { id: string }).id !== 'acme'); })).toMatch(/acme is not a publisher this catalog lists/);
  });

  it('an unknown field is refused, in a listing and in a publisher', async () => {
    expect(await refused((s) => { listing(s, NOTIFIER).homepage = 'https://acme.example.com'; })).toMatch(/must NOT have additional properties \(homepage\)/);
    expect(await refused((s) => { (s.publishers[0].data as Record<string, unknown>).website = 'https://acme.example.com'; })).toMatch(/additional properties \(website\)/);
  });

  it('the reserved prefixes are refused', async () => {
    expect(await refused((s) => {
      (s.publishers[0].data as { domain: { name: string } }).domain.name = 'lumilex.co';
      const l = listing(s, NOTIFIER);
      l.id = 'co.lumilex.notifier';
      l.versions[0].manifest_url = 'https://lumilex.co/lumilex.json';
      l.install_url = 'https://lumilex.co/install';
      s.apps.find((a) => a.data === l)!.file = 'apps/co.lumilex.notifier.json';
    })).toMatch(/uses an id Lumilex keeps for itself/);
  });

  it('the file is named after its id', async () => {
    expect(await refused((s) => { s.apps[0].file = 'apps/something-else.json'; })).toMatch(/the file must be named apps\//);
  });

  it('a review must cover a digest the listing pins', async () => {
    expect(await refused((s) => { listing(s, NOTIFIER).verified.manifest_sha256 = 'b'.repeat(64); })).toMatch(/covers a manifest this listing no longer pins/);
  });

  it('a review lasts at most twelve months and names a checklist REVIEW.md defines', async () => {
    expect(await refused((s) => { listing(s, PACK).verified.expires = '2027-11-21'; })).toMatch(/at most 12 months/);
    expect(await refused((s) => { listing(s, PACK).verified.review = 'looked-fine'; })).toMatch(/not a checklist REVIEW\.md defines/);
  });

  it('a review that has lapsed is left out, not a failure', async () => {
    const s = fixtureSources();
    Object.assign(listing(s, PACK).verified, { on: '2025-11-01', expires: '2026-10-31' });
    const r = await build(s);
    expect(r.problems).toEqual([]);
    expect(r.catalog!.apps.find((a) => a.id === PACK)!.verified).toBeUndefined();
    expect(r.notes.join('\n')).toMatch(/expired on 2026-10-31/);
  });

  it('plain text only, and a domain claimed once', async () => {
    expect(await refused((s) => { listing(s, NOTIFIER).summary = 'Posts <b>hearings</b>.'; })).toMatch(/without HTML tags/);
    expect(await refused((s) => { (s.publishers[1].data as { domain: { name: string } }).domain.name = 'acme.example.com'; })).toMatch(/already claimed by publisher acme/);
  });

  it('a revocation is checked too', async () => {
    expect(await refused((s) => { (s.revoked.data as { on: string }[])[0].on = '2026-02-30'; })).toMatch(/is not a date/);
  });
});
