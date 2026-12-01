import { createHash } from 'node:crypto';
import { resolveTxt as dnsResolveTxt } from 'node:dns/promises';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { safeFetch, type FetchImpl } from './fetch.ts';
import { checkProof, proofLocation, type ProofMethod, type ProofNetwork } from './proof.ts';
import {
  CATALOG_FORMAT, CATALOG_LIFETIME_DAYS, MAX_CATALOG_BYTES, MAX_CONTENT_PACK_BYTES, MAX_MANIFEST_BYTES, MAX_PACK_SETS,
  catalogProblems, isDay, lifetimeProblems, reviewProblems, textProblem,
  type Catalog, type CatalogEntry, type CatalogPublisher, type ConnectedEntry, type ContentEntry, type Problem, type Review, type Revocation,
} from './rules.ts';
import { schemaProblems, validators } from './schemas.ts';

/*
 * Assembling the catalog: read publishers/, apps/ and revoked.json, hold each
 * to the catalog's schema and to the rules an instance applies, fetch every
 * address a listing pins and compare its sha256, check each publisher's
 * domain proof, and emit catalog.json. Any problem stops the build; nothing
 * is re-pinned here (that is `pin`, whose change a maintainer reviews in a
 * pull request).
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

/** The structural checks: schemas, file names, and the cross-listing rules, against each publisher's claimed domain. */
export function checkSources(s: Sources): Problem[] {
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
    apps.push({ file, entry });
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
    });
  }
  return problems;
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

/** What a connected app's manifest must say beyond its schema: the listing's id, and the version it is listed under. */
function manifestProblems(bytes: Uint8Array, entry: ConnectedEntry, version: string, file: string, pointer: string): Problem[] {
  const parsed = parseJson(bytes);
  if (!parsed.ok) return [{ file, pointer, message: 'the manifest is not JSON' }];
  const found = schemaProblems(validators.manifest, parsed.value, `${file} → manifest`);
  if (found.length > 0) return found;
  const m = parsed.value as { id: string; version: string };
  const out: Problem[] = [];
  if (m.id !== entry.id) out.push({ file, pointer, message: `the manifest's id is ${m.id}, not ${entry.id}` });
  if (m.version !== version) out.push({ file, pointer, message: `the manifest's version is ${m.version}, not ${version}` });
  return out;
}

/** A content pack: a JSON array of rule sets, each valid, each checked against a source by someone it names. */
function packProblems(bytes: Uint8Array, file: string): Problem[] {
  const parsed = parseJson(bytes);
  const at = '/content/url';
  if (!parsed.ok) return [{ file, pointer: at, message: 'the pack is not JSON' }];
  if (!Array.isArray(parsed.value)) return [{ file, pointer: at, message: 'the pack must be a JSON array of rule sets' }];
  const sets = parsed.value;
  if (sets.length === 0 || sets.length > MAX_PACK_SETS) return [{ file, pointer: at, message: `the pack must hold 1 to ${MAX_PACK_SETS} rule sets` }];
  const out: Problem[] = [];
  const ids = new Set<string>();
  sets.forEach((set, i) => {
    const where = `${file} → pack/${i}`;
    const found = schemaProblems(validators.ruleSet, set, where);
    out.push(...found);
    if (found.length > 0) return;
    const r = set as { id: string; checkedBy: unknown[]; sources: unknown[]; carriedOverFrom?: string };
    if (ids.has(r.id)) out.push({ file: where, pointer: '/id', message: `${r.id} is in the pack twice` });
    ids.add(r.id);
    if (r.checkedBy.length === 0) out.push({ file: where, pointer: '/checkedBy', message: 'names nobody who checked it against a source' });
    if (r.sources.length === 0) out.push({ file: where, pointer: '/sources', message: 'names no source' });
    if (r.carriedOverFrom !== undefined) out.push({ file: where, pointer: '/carriedOverFrom', message: 'marks a set built into Lumilex, which a pack may not' });
  });
  return out;
}

/** Fetch every pinned address and compare its digest with the listing's. */
export async function checkPins(entries: { file: string; entry: CatalogEntry }[], net: Network): Promise<Problem[]> {
  const jobs: { file: string; pointer: string; url: string; sha256: string; maxBytes: number; then: (b: Uint8Array) => Problem[] }[] = [];
  for (const { file, entry } of entries) {
    if (entry.kind === 'connected') {
      entry.versions.forEach((v, j) => jobs.push({
        file, pointer: `/versions/${j}/manifest_url`, url: v.manifest_url, sha256: v.sha256, maxBytes: MAX_MANIFEST_BYTES,
        then: (b) => manifestProblems(b, entry, v.version, file, `/versions/${j}/manifest_url`),
      }));
    } else {
      jobs.push({ file, pointer: '/content/url', url: entry.content.url, sha256: entry.content.sha256, maxBytes: MAX_CONTENT_PACK_BYTES, then: (b) => packProblems(b, file) });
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
  return problems.sort((a, b) => `${a.file}${a.pointer}`.localeCompare(`${b.file}${b.pointer}`));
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
}

export async function assemble(sources: Sources, opts: AssembleOptions): Promise<Report> {
  const notes: string[] = [];
  const problems = checkSources(sources);
  if (problems.length > 0) return { problems, notes };

  const publishers = (sources.publishers.map((s) => s.data) as PublisherFile[]).sort((a, b) => a.id.localeCompare(b.id));
  const apps = sources.apps.map((s) => ({ file: s.file, entry: s.data as CatalogEntry })).sort((a, b) => a.entry.id.localeCompare(b.entry.id));

  const pinProblems = await checkPins(apps, opts.network);
  if (pinProblems.length > 0) return { problems: pinProblems, notes };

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
    .sort((a, b) => a.app.localeCompare(b.app) || a.on.localeCompare(b.on) || a.versions.join(',').localeCompare(b.versions.join(',')));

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
  return { problems: [], notes: notes.sort(), catalog, bytes };
}
