import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { readSources, type Network, type Sources } from '../src/build.ts';
import { safeFetch, type FetchImpl } from '../src/fetch.ts';

export const FIXTURES = fileURLToPath(new URL('./fixtures/', import.meta.url));
export const FIXTURE_REPO = `${FIXTURES}repo`;
export const NOW = new Date('2026-12-01T00:00:00Z');

/** What each fixture host serves: https://acme.example/lumilex.json is served/acme.example__lumilex.json. */
export function servedFiles(): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  for (const name of readdirSync(`${FIXTURES}served`)) {
    const url = `https://${name.split('__').join('/')}`;
    out.set(url, readFileSync(`${FIXTURES}served/${name}`));
  }
  return out;
}

export interface FakeWeb {
  files?: Map<string, Uint8Array>;
  /** Answers that replace a file: a status, with an optional Location. */
  answers?: Map<string, { status: number; location?: string }>;
  txt?: Map<string, string[][]>;
}

export function fakeFetch(web: FakeWeb): FetchImpl {
  const files = web.files ?? servedFiles();
  return async (url) => {
    const a = web.answers?.get(url);
    if (a) return new Response(null, { status: a.status, headers: a.location ? { location: a.location } : {} });
    const body = files.get(url);
    if (!body) return new Response('not found', { status: 404 });
    return new Response(Uint8Array.from(body), { status: 200 });
  };
}

/** The fixture web, fetched through the real safeFetch: lawyer.example proves by DNS, acme.example by its well-known file. */
export function fakeNetwork(web: FakeWeb = {}): Network {
  const txt = web.txt ?? new Map([['_lumilex-publisher.lawyer.example', [['lumilex-publisher=lawyer']]]]);
  const fetchImpl = fakeFetch(web);
  return {
    fetchBytes: (url, maxBytes) => safeFetch(url, { maxBytes, fetchImpl }),
    resolveTxt: async (name) => {
      const r = txt.get(name);
      if (!r) throw Object.assign(new Error('not found'), { code: 'ENOTFOUND' });
      return r;
    },
  };
}

export function fixtureSources(): Sources {
  const { sources, problems } = readSources(FIXTURE_REPO);
  if (problems.length > 0) throw new Error(JSON.stringify(problems));
  return structuredClone(sources);
}

export function emptySources(): Sources {
  return { publishers: [], apps: [], revoked: { file: 'revoked.json', data: [] } };
}

/** The listing in the fixture sources with this id, to change in a test. */
export function listing(s: Sources, id: string): Record<string, any> {
  const f = s.apps.find((a) => (a.data as { id: string }).id === id);
  if (!f) throw new Error(`no fixture listing ${id}`);
  return f.data as Record<string, any>;
}
