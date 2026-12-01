import { createHash } from 'node:crypto';
import { resolveTxt as dnsResolveTxt } from 'node:dns/promises';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { safeFetch, type FetchImpl } from './fetch.ts';
import { checkProof, proofLocation, type ProofMethod, type ProofNetwork } from './proof.ts';
import { connectedManifestProblems, type Manifest } from './manifest.ts';
import { manilaDay, packValueProblems } from './pack.ts';
import {
  CATALOG_FORMAT, CATALOG_LIFETIME_DAYS, MAX_CATALOG_BYTES, MAX_CONTENT_PACK_BYTES, MAX_MANIFEST_BYTES,
  byCode, catalogProblems, isDay, lifetimeProblems, reviewDateProblem, reviewProblems, textProblem, urlHost,
  type Catalog, type CatalogEntry, type CatalogPublisher, type ConnectedEntry, type ContentEntry, type Problem, type Review, type Revocation,
} from './rules.ts';
import { schemaProblems, validators } from './schemas.ts';

/*
 * Assembling the catalog: read publishers/, apps/ and revoked.json, hold each
 * to the catalog's schema and to the rules an instance applies, fetch every
 * address a listing pins and compare its sha256, check each publisher's
 * domain proof, and emit catalog.json. Any problem stops the build; nothing
 * is re-pinned here (that is `pin`, whose change a maintainer reviews in a
 * pull request). The one exception is `dropFailingListings`, which Publish
 * sets: a listing whose pinned address fails is left out, with a note, so one
 * publisher's outage cannot stop the whole catalog from being re-signed.
 */

export interface SourceFile {
  /** Relative to the repository root, e.g. apps/example.acme.notifier.json. */
  file: string;
  data: unknown;
}

export interface Sources {
  publishers: SourceFile[];
  apps: SourceFile[];
  revoked: SourceFile;
}

export interface PublisherFile {
  id: string;
  name: string;
  security_contact: string;
  github?: string;
  domain: { name: string; proof: ProofMethod };
}

export interface Network extends ProofNetwork {}

export interface Report {
  problems: Problem[];
  /** What changed what the catalog says without failing it: a proof that did not check out, a review that lapsed. */
  notes: string[];
  catalog?: Catalog;
  bytes?: Buffer;
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

export function liveNetwork(fetchImpl?: FetchImpl): Network {
  return {
    fetchBytes: (url, maxBytes) => safeFetch(url, { maxBytes, fetchImpl }),
    resolveTxt: (name) => dnsResolveTxt(name),
  };
}

function readJsonDir(root: string, dir: string, problems: Problem[]): SourceFile[] {
  const path = join(root, dir);
  if (!existsSync(path)) return [];
  const out: SourceFile[] = [];
  for (const name of readdirSync(path).sort()) {
    if (name === '.gitkeep') continue;
    const file = `${dir}/${name}`;
    if (!name.endsWith('.json')) {
      problems.push({ file, pointer: '', message: `only <id>.json files belong in ${dir}/` });
      continue;
    }
    const data = readJson(join(path, name), file, problems);
    if (data !== undefined) out.push({ file, data });
  }
  return out;
}

function readJson(path: string, file: string, problems: Problem[]): unknown {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    problems.push({ file, pointer: '', message: `is not JSON: ${(e as Error).message}` });
    return undefined;
  }
}

export function readSources(root: string): { sources: Sources; problems: Problem[] } {
  const problems: Problem[] = [];
  const publishers = readJsonDir(root, 'publishers', problems);
  const apps = readJsonDir(root, 'apps', problems);
  const revokedPath = join(root, 'revoked.json');
  const revoked = existsSync(revokedPath) ? readJson(revokedPath, 'revoked.json', problems) : [];
  return { sources: { publishers, apps, revoked: { file: 'revoked.json', data: revoked ?? [] } }, problems };
}

/**
 * The structural checks: schemas, file names, and the cross-listing rules,
 * against each publisher's claimed domain. `today` (YYYY-MM-DD, the build's
 * day in Manila) is what a review's date is held to; without it that check is
 * skipped.
 */
export function checkSources(s: Sources, today?: string): Problem[] {
  const problems: Problem[] = [];
  const publishers = new Map<string, PublisherFile>();
  const domains = new Map<string, string>();
  for (const { file, data } of s.publishers) {
    const found = schemaProblems(validators.publisher, data, file);
    problems.push(...found);
    if (found.length > 0) continue;
    const p = data as PublisherFile;
    if (file !== `publishers/${p.id}.json`) problems.push({ file, pointer: '/id', message: `the file must be named publishers/${p.id}.json` });
    const t = textProblem(p.name);
    if (t) problems.push({ file, pointer: '/name', message: t });
    const owner = domains.get(p.domain.name);
    if (owner) problems.push({ file, pointer: '/domain/name', message: `${p.domain.name} is already claimed by publisher ${owner}` });
    domains.set(p.domain.name, p.id);
    if (publishers.has(p.id)) problems.push({ file, pointer: '/id', message: `publisher ${p.id} is listed twice` });
    publishers.set(p.id, p);
  }

  const apps: { file: string; entry: CatalogEntry }[] = [];
  for (const { file, data } of s.apps) {
    const found = schemaProblems(validators.listing, data, file);
    problems.push(...found);
    if (found.length > 0) continue;
    const entry = data as CatalogEntry;
    if (file !== `apps/${entry.id}.json`) problems.push({ file, pointer: '/id', message: `the file must be named apps/${entry.id}.json` });
    for (const message of reviewProblems(entry)) problems.push({ file, pointer: '/verified', message });
    const future = today ? reviewDateProblem(entry, today) : null;
    if (future) problems.push({ file, pointer: '/verified/on', message: future });
    apps.push({ file, entry });
  }

  // Stricter than an instance: a pack comes from its publisher's own domain.
  for (const { file, entry } of apps) {
    if (entry.kind !== 'content') continue;
    const domain = publishers.get(entry.publisher)?.domain.name;
    const host = urlHost(entry.content.url);
    if (domain && host && host !== domain && !host.endsWith(`.${domain}`)) {
      problems.push({ file, pointer: '/content/url', message: `a pack is served from its publisher's domain, ${domain}, or a host under it, not ${host}: serve a copy there` });
    }
  }

  const asCatalog = [...publishers.values()].map((p) => ({ id: p.id, name: p.name, claimed: p.domain.name }));
  problems.push(...catalogProblems(
    { publishers: asCatalog, apps: apps.map((a) => a.entry) },
    (p) => (p as unknown as { claimed: string }).claimed,
    (i) => apps[i].file,
    () => '',
  ));

  const revFound = schemaProblems(validators.revocations, s.revoked.data, s.revoked.file);
  problems.push(...revFound);
  if (revFound.length === 0) {
    (s.revoked.data as Revocation[]).forEach((r, i) => {
      const t = textProblem(r.reason);
      if (t) problems.push({ file: s.revoked.file, pointer: `/${i}/reason`, message: t });
      if (!isDay(r.on)) problems.push({ file: s.revoked.file, pointer: `/${i}/on`, message: `${r.on} is not a date` });
      if (new Set(r.versions).size !== r.versions.length) problems.push({ file: s.revoked.file, pointer: `/${i}/versions`, message: 'lists a version twice' });
      const listed = apps.find((a) => a.entry.id === r.app)?.entry;
      if (listed?.kind === 'content' && (r.versions.length !== 1 || r.versions[0] !== '*')) {
        problems.push({ file: s.revoked.file, pointer: `/${i}/versions`, message: 'a content pack has no versions; revoke it with ["*"]' });
      }
    });
  }
  return problems;
}

/** What a maintainer should see about revoked.json without failing the build: an id nothing lists, versions no listing names. */
export function revocationNotes(s: Sources): string[] {
  if (!Array.isArray(s.revoked.data)) return [];
  const listings = new Map<string, CatalogEntry>();
  for (const { data } of s.apps) {
    const e = data as CatalogEntry;
    if (e && typeof e.id === 'string') listings.set(e.id, e);
  }
  const notes: string[] = [];
  (s.revoked.data as Revocation[]).forEach((r, i) => {
    const entry = listings.get(r.app);
    if (!entry) {
      notes.push(`revoked.json /${i}: ${r.app} is not in apps/. That is right for a delisted app; check the id for a typo otherwise.`);
    } else if (entry.kind === 'connected') {
      const named = r.versions.filter((v) => v !== '*');
      if (named.length > 0 && !named.some((v) => entry.versions.some((x) => x.version === v))) {
        notes.push(`revoked.json /${i}: ${r.app} lists none of ${named.join(', ')}. That is right for versions dropped from the listing; check them for a typo otherwise.`);
      }
    }
  });
  return notes;
}

async function pool<T>(items: T[], size: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, async () => {
    while (next < items.length) await fn(items[next++]);
  }));
}

function parseJson(bytes: Uint8Array): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(Buffer.from(bytes).toString('utf8')) };
  } catch {
    return { ok: false };
  }
}

/**
 * What a connected app's manifest must say beyond its schema: the listing's id
 * and the version it is listed under, and every rule an instance applies when
 * it installs the app from that address (src/manifest.ts).
 */
export function manifestProblems(value: unknown, entry: ConnectedEntry, version: string, manifestUrl: string, file: string, pointer: string): Problem[] {
  const found = schemaProblems(validators.manifest, value, `${file} → manifest`);
  if (found.length > 0) return found;
  const m = value as Manifest;
  const out: Problem[] = [];
  if (m.id !== entry.id) out.push({ file, pointer, message: `the manifest's id is ${m.id}, not ${entry.id}` });
  if (m.version !== version) out.push({ file, pointer, message: `the manifest's version is ${m.version}, not ${version}` });
  for (const p of connectedManifestProblems(m, manifestUrl)) {
    out.push({ file: `${file} → manifest`, pointer: p.pointer, message: `${p.detail} (an instance refuses to install it)` });
  }
  return out;
}

/** Fetch every pinned address and compare its digest with the listing's. `today` is the build's day in Manila. */
export async function checkPins(entries: { file: string; entry: CatalogEntry }[], net: Network, today: string): Promise<Problem[]> {
  const jobs: { file: string; pointer: string; url: string; sha256: string; maxBytes: number; then: (b: Uint8Array) => Problem[] }[] = [];
  for (const { file, entry } of entries) {
    if (entry.kind === 'connected') {
      entry.versions.forEach((v, j) => jobs.push({
        file, pointer: `/versions/${j}/manifest_url`, url: v.manifest_url, sha256: v.sha256, maxBytes: MAX_MANIFEST_BYTES,
        then: (b) => {
          const parsed = parseJson(b);
          if (!parsed.ok) return [{ file, pointer: `/versions/${j}/manifest_url`, message: 'the manifest is not JSON' }];
          return manifestProblems(parsed.value, entry, v.version, v.manifest_url, file, `/versions/${j}/manifest_url`);
        },
      }));
    } else {
      jobs.push({
        file, pointer: '/content/url', url: entry.content.url, sha256: entry.content.sha256, maxBytes: MAX_CONTENT_PACK_BYTES,
        then: (b) => {
          const parsed = parseJson(b);
          if (!parsed.ok) return [{ file, pointer: '/content/url', message: 'the pack is not JSON' }];
          return packValueProblems(parsed.value, file, today);
        },
      });
    }
  }
  const problems: Problem[] = [];
  await pool(jobs, 4, async (job) => {
    let bytes: Uint8Array;
    try {
      bytes = await net.fetchBytes(job.url, job.maxBytes);
    } catch (e) {
      problems.push({ file: job.file, pointer: job.pointer, message: `${job.url} ${(e as Error).message}` });
      return;
    }
    const got = sha256Hex(bytes);
    if (got !== job.sha256) {
      problems.push({
        file: job.file, pointer: job.pointer,
        message: `${job.url} now serves bytes with sha256 ${got}, not the ${job.sha256} this listing pins. The build never re-pins: if the change is intended, run \`npm run pin -- <id> --write\` and send the new digest for review`,
      });
      return;
    }
    problems.push(...job.then(bytes));
  });
  return problems.sort((a, b) => byCode(`${a.file}${a.pointer}`, `${b.file}${b.pointer}`) || byCode(a.message, b.message));
}

function emitReview(v: Review, kind: CatalogEntry['kind']): Review {
  const base = { by: v.by, on: v.on, expires: v.expires, review: v.review };
  return kind === 'connected' ? { ...base, manifest_sha256: v.manifest_sha256 } : { ...base, content_sha256: v.content_sha256 };
}

function emitEntry(a: CatalogEntry, keepVerified: boolean): CatalogEntry {
  const head = { id: a.id, kind: a.kind, publisher: a.publisher, name: a.name, summary: a.summary, categories: [...a.categories] };
  const verified = keepVerified && a.verified ? { verified: emitReview(a.verified, a.kind) } : {};
  if (a.kind === 'connected') {
    return {
      ...head, kind: 'connected', install_url: a.install_url,
      versions: a.versions.map((v) => ({ version: v.version, manifest_url: v.manifest_url, sha256: v.sha256 })),
      ...verified,
    } as ConnectedEntry;
  }
  return { ...head, kind: 'content', content: { format: a.content.format, url: a.content.url, sha256: a.content.sha256 }, ...verified } as ContentEntry;
}

/** Whole seconds, written without milliseconds. */
function instant(ms: number): string {
  return new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');
}

export function serialize(c: Catalog): Buffer {
  return Buffer.from(`${JSON.stringify(c, null, 2)}\n`, 'utf8');
}

/** The checks an emitted catalog must pass before it is written or signed, the same ones an instance runs. */
export function checkCatalogBytes(bytes: Uint8Array, now: Date): { problems: Problem[]; catalog?: Catalog } {
  if (bytes.byteLength > MAX_CATALOG_BYTES) return { problems: [{ file: 'catalog.json', pointer: '', message: `is more than the ${MAX_CATALOG_BYTES} bytes an instance reads` }] };
  const parsed = parseJson(bytes);
  if (!parsed.ok) return { problems: [{ file: 'catalog.json', pointer: '', message: 'is not JSON' }] };
  const found = schemaProblems(validators.catalog, parsed.value, 'catalog.json');
  if (found.length > 0) return { problems: found };
  const c = parsed.value as Catalog;
  const problems = [
    ...catalogProblems(c),
    ...lifetimeProblems(c, now).map((message) => ({ file: 'catalog.json', pointer: '', message })),
  ];
  return { problems, catalog: c };
}

export interface AssembleOptions {
  now: Date;
  network: Network;
  /** The sequence of the catalog published now; the new one is above it. */
  previousSequence?: number;
  /**
   * Leave out, with a note, a listing whose pinned address cannot be fetched,
   * serves other bytes, or serves something an instance would refuse, rather
   * than fail the build. Publish sets it; a pull request's check does not.
   */
  dropFailingListings?: boolean;
}

/** The source file a problem is in: a listing's own file, before any " → manifest" or " → pack/0". */
function listingFileOf(p: Problem): string {
  return p.file.split(' → ')[0];
}

export async function assemble(sources: Sources, opts: AssembleOptions): Promise<Report> {
  const notes: string[] = [];
  const manilaToday = manilaDay(opts.now);
  const problems = checkSources(sources, manilaToday);
  if (problems.length > 0) return { problems, notes };
  notes.push(...revocationNotes(sources));

  const publishers = (sources.publishers.map((s) => s.data) as PublisherFile[]).sort((a, b) => byCode(a.id, b.id));
  let apps = sources.apps.map((s) => ({ file: s.file, entry: s.data as CatalogEntry })).sort((a, b) => byCode(a.entry.id, b.entry.id));

  const pinProblems = await checkPins(apps, opts.network, manilaToday);
  if (pinProblems.length > 0) {
    if (!opts.dropFailingListings) return { problems: pinProblems, notes };
    const failing = new Set(pinProblems.map(listingFileOf));
    for (const p of pinProblems) notes.push(`${p.file}${p.pointer ? ` ${p.pointer}` : ''}: ${p.message}`);
    for (const a of apps.filter((x) => failing.has(x.file))) notes.push(`${a.entry.id}: left out of this catalog until its pinned address checks out again.`);
    apps = apps.filter((x) => !failing.has(x.file));
  }

  const proved = new Set<string>();
  await pool(publishers, 4, async (p) => {
    const failed = await checkProof(p.id, p.domain.name, p.domain.proof, opts.network);
    if (failed) notes.push(`publisher ${p.id}: ${p.domain.name} is not proved (${proofLocation(p.domain.name, p.domain.proof)}): ${failed}. It is listed without verified_domain, and its apps without a Verified mark.`);
    else proved.add(p.id);
  });

  const today = opts.now.toISOString().slice(0, 10);
  const emittedApps = apps.map(({ entry }) => {
    let keep = !!entry.verified;
    if (entry.verified && !proved.has(entry.publisher)) {
      keep = false;
      notes.push(`${entry.id}: its review is left out because publisher ${entry.publisher} has not proved its domain.`);
    } else if (entry.verified && entry.verified.expires < today) {
      keep = false;
      notes.push(`${entry.id}: its review expired on ${entry.verified.expires} and is left out.`);
    }
    return emitEntry(entry, keep);
  });

  const emittedPublishers: CatalogPublisher[] = publishers.map((p) => ({
    id: p.id,
    name: p.name,
    ...(proved.has(p.id) ? { verified_domain: p.domain.name } : {}),
    security_contact: p.security_contact,
    ...(p.github ? { github: p.github } : {}),
  }));

  const revoked = (sources.revoked.data as Revocation[])
    .map((r) => ({ app: r.app, versions: [...r.versions], reason: r.reason, on: r.on }))
    .sort((a, b) => byCode(a.app, b.app) || byCode(a.on, b.on) || byCode(a.versions.join(','), b.versions.join(',')));

  const now = opts.now.getTime();
  const seconds = Math.floor(now / 1000);
  const catalog: Catalog = {
    format: CATALOG_FORMAT,
    issued_at: instant(now),
    expires_at: instant(now + CATALOG_LIFETIME_DAYS * 24 * 60 * 60 * 1000),
    sequence: Math.max(seconds, (opts.previousSequence ?? 0) + 1),
    publishers: emittedPublishers,
    apps: emittedApps,
    revoked,
  };
  const bytes = serialize(catalog);
  const final = checkCatalogBytes(bytes, opts.now);
  if (final.problems.length > 0) return { problems: final.problems, notes };
  return { problems: [], notes: notes.sort(byCode), catalog, bytes };
}
