/*
 * The rules a JSON Schema cannot hold. They mirror what a Lumilex instance
 * applies when it reads a catalog (lib/apps/catalog.ts and
 * lib/apps/connected-manifest.ts in dfrdn/lumilex): a catalog that breaks one
 * is refused whole by every instance, so the build refuses it first.
 *
 * Three rules here are stricter than the instance's:
 *
 *   - every publisher claims a domain, and an app's id must begin with that
 *     domain reversed whether or not the proof checked out, so a failed proof
 *     never changes which listings are valid;
 *   - a content pack is served from that domain or a host under it, as a
 *     connected app's manifest is, so a pack attributed to a publisher comes
 *     from the domain the publisher proved;
 *   - a review must cover a digest the listing actually pins, use a checklist
 *     this repository defines, be dated no later than the build, and last at
 *     most twelve months.
 */

export const CATALOG_FORMAT = 'lumilex.catalog/1';
export const MAX_CATALOG_BYTES = 2 * 1024 * 1024;
export const MAX_MANIFEST_BYTES = 64 * 1024;
export const MAX_CONTENT_PACK_BYTES = 512 * 1024;
export const MAX_PACK_SETS = 50;
/** An instance refuses a catalog whose expiry is further away than this. */
export const MAX_CATALOG_LIFETIME_DAYS = 14;
/**
 * What this repository signs: ten days, inside the ceiling. Publish re-signs
 * daily (SIGNING_INTERVAL_DAYS), and instances refresh once a day, so a
 * catalog outlives several missed or late runs before any instance drops it.
 */
export const CATALOG_LIFETIME_DAYS = 10;
/** How often .github/workflows/publish.yml re-signs on its schedule, in days. */
export const SIGNING_INTERVAL_DAYS = 1;
/** The review checklists REVIEW.md defines. */
export const REVIEW_CHECKLISTS = ['security-review-v1'] as const;
/** A review lasts at most this many months from the day it was done. */
export const MAX_REVIEW_MONTHS = 12;

export const CONNECTED_APP_ID = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
export const RESERVED_ID_PREFIXES = ['co.lumilex.', 'internal.'];
const KEBAB = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const HOSTNAME = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const TAG = /<\/?[a-z!?][^>]*>?/i;
const DAY_MS = 24 * 60 * 60 * 1000;

/** Order by UTF-16 code unit, the same on every machine (localeCompare depends on the runner's locale). */
export function byCode(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export interface Problem {
  /** The file the problem is in, relative to the repository (or "catalog.json"). */
  file: string;
  /** A JSON pointer inside it. */
  pointer: string;
  message: string;
}

export function reverseHost(host: string): string {
  return host.toLowerCase().split('.').reverse().join('.');
}

/** The host an https URL names, or null when it is not https on a DNS name (no port, no credentials, no IP). */
export function urlHost(url: string): string | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.port !== '') return null;
  const host = u.hostname.toLowerCase();
  return HOSTNAME.test(host) && !/^\d+(\.\d+){3}$/.test(host) ? host : null;
}

/** Whether `id` is `reverse(host)` and then exactly one more name. */
export function appIdMatchesHost(id: string, host: string): boolean {
  const prefix = `${reverseHost(host)}.`;
  return id.startsWith(prefix) && KEBAB.test(id.slice(prefix.length));
}

export function isHostname(s: string): boolean {
  return HOSTNAME.test(s);
}

/** Plain text as the instance reads it: no surrounding space, not empty, no HTML tag. */
export function textProblem(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  if (value.trim() !== value) return 'has space at its start or end';
  if (value.length === 0) return 'is empty';
  if (TAG.test(value)) return 'must be plain text, without HTML tags';
  return null;
}

/** A real calendar day written YYYY-MM-DD. */
export function isDay(s: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

export function addMonths(day: string, months: number): string {
  const [y, m, d] = day.split('-').map(Number);
  const target = new Date(Date.UTC(y, m - 1 + months, 1));
  const last = new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth() + 1, 0)).getUTCDate();
  target.setUTCDate(Math.min(d, last));
  return target.toISOString().slice(0, 10);
}

/* ---------- the catalog's own shapes (what the schema has already admitted) ---------- */

export interface CatalogPublisher {
  id: string;
  name: string;
  verified_domain?: string;
  security_contact?: string;
  github?: string;
}

export interface Review {
  by: string;
  on: string;
  expires: string;
  review: string;
  manifest_sha256?: string;
  content_sha256?: string;
}

export interface ConnectedEntry {
  id: string;
  kind: 'connected';
  publisher: string;
  name: string;
  summary: string;
  categories: string[];
  install_url: string;
  versions: { version: string; manifest_url: string; sha256: string }[];
  verified?: Review;
}

export interface ContentEntry {
  id: string;
  kind: 'content';
  publisher: string;
  name: string;
  summary: string;
  categories: string[];
  content: { format: 'lumilex.rule-set/1'; url: string; sha256: string };
  verified?: Review;
}

export type CatalogEntry = ConnectedEntry | ContentEntry;

export interface Revocation {
  app: string;
  versions: string[];
  reason: string;
  on: string;
}

export interface Catalog {
  format: typeof CATALOG_FORMAT;
  issued_at: string;
  expires_at: string;
  sequence: number;
  publishers: CatalogPublisher[];
  apps: CatalogEntry[];
  revoked: Revocation[];
}

/**
 * The rules across listings, publishers and hosts, as an instance applies
 * them (lib/apps/catalog.ts `catalogProblems`). `domainOf` says which domain
 * each publisher's ids are held to: the verified one for a built catalog, the
 * claimed one while assembling.
 */
export function catalogProblems(
  c: Pick<Catalog, 'publishers' | 'apps'>,
  domainOf: (p: CatalogPublisher) => string | undefined = (p) => p.verified_domain,
  fileOf: (i: number) => string = () => 'catalog.json',
  pointerOf: (i: number) => string = (i) => `/apps/${i}`,
): Problem[] {
  const problems: Problem[] = [];
  const publishers = new Map<string, CatalogPublisher>();
  c.publishers.forEach((p, i) => {
    if (publishers.has(p.id)) problems.push({ file: 'catalog.json', pointer: `/publishers/${i}/id`, message: `publisher ${p.id} is listed twice` });
    publishers.set(p.id, p);
  });
  const ids = new Set<string>();
  c.apps.forEach((a, i) => {
    const at = (rest: string, message: string) => problems.push({ file: fileOf(i), pointer: `${pointerOf(i)}${rest}`, message });
    if (ids.has(a.id)) at('/id', `${a.id} is listed twice`);
    ids.add(a.id);
    if (RESERVED_ID_PREFIXES.some((r) => a.id.startsWith(r))) at('/id', `${a.id} uses an id Lumilex keeps for itself`);
    const publisher = publishers.get(a.publisher);
    const domain = publisher ? domainOf(publisher) : undefined;
    if (!publisher) {
      at('/publisher', `${a.publisher} is not a publisher this catalog lists`);
    } else if (domain && !a.id.startsWith(`${reverseHost(domain)}.`)) {
      at('/id', `${a.id} must begin with ${reverseHost(domain)}., its publisher's domain reversed`);
    }
    for (const [field, value] of [['name', a.name], ['summary', a.summary]] as const) {
      const t = textProblem(value);
      if (t) at(`/${field}`, t);
    }
    if (a.verified) {
      const t = textProblem(a.verified.by);
      if (t) at('/verified/by', t);
    }
    if (a.kind === 'connected') {
      a.versions.forEach((v, j) => {
        const host = urlHost(v.manifest_url);
        if (!host || !appIdMatchesHost(a.id, host)) {
          at(`/versions/${j}/manifest_url`, `${a.id} must be its manifest host reversed and then one name; ${host ?? 'that address'} does not give it`);
        }
      });
      const installHost = urlHost(a.install_url);
      const manifestHosts = a.versions.map((v) => urlHost(v.manifest_url)).filter((h): h is string => !!h);
      if (!installHost || !manifestHosts.some((h) => installHost === h || installHost.endsWith(`.${h}`) || h.endsWith(`.${installHost}`))) {
        at('/install_url', 'the install address must be on the app’s own host');
      }
      const seen = new Set<string>();
      a.versions.forEach((v, j) => {
        if (seen.has(v.version)) at(`/versions/${j}/version`, `version ${v.version} is listed twice`);
        seen.add(v.version);
      });
    } else if (!urlHost(a.content.url)) {
      at('/content/url', 'must be an https address on a host name, with no port');
    }
  });
  return problems;
}

/**
 * What this repository adds to a review: a checklist it defines, real dates,
 * at most twelve months, a pinned digest. (That it is dated no later than the
 * build is `reviewDateProblem`.)
 */
export function reviewProblems(entry: CatalogEntry): string[] {
  const v = entry.verified;
  if (!v) return [];
  const out: string[] = [];
  if (!(REVIEW_CHECKLISTS as readonly string[]).includes(v.review)) out.push(`review ${v.review} is not a checklist REVIEW.md defines (${REVIEW_CHECKLISTS.join(', ')})`);
  if (!isDay(v.on)) out.push(`on ${v.on} is not a date`);
  if (!isDay(v.expires)) out.push(`expires ${v.expires} is not a date`);
  if (isDay(v.on) && isDay(v.expires)) {
    if (v.expires <= v.on) out.push('expires must be after on');
    else if (v.expires > addMonths(v.on, MAX_REVIEW_MONTHS)) out.push(`a review lasts at most ${MAX_REVIEW_MONTHS} months: expires may be ${addMonths(v.on, MAX_REVIEW_MONTHS)} at the latest`);
  }
  if (entry.kind === 'connected') {
    if (!entry.versions.some((x) => x.sha256 === v.manifest_sha256)) {
      out.push('verified.manifest_sha256 is not the digest of any version listed: the review covers a manifest this listing no longer pins. Remove the verified block or review the new manifest');
    }
  } else if (v.content_sha256 !== entry.content.sha256) {
    out.push('verified.content_sha256 is not content.sha256: the review covers a pack this listing no longer pins. Remove the verified block or review the new pack');
  }
  return out;
}

/** A review dated after `today` would outlast the twelve-month limit by however far ahead it is dated. */
export function reviewDateProblem(entry: CatalogEntry, today: string): string | null {
  const on = entry.verified?.on;
  return on && isDay(on) && on > today ? `a review cannot be dated after the build (${on} is after ${today})` : null;
}

/** The lifetime an instance accepts: issued not in the future, expiring after now and within 14 days. */
export function lifetimeProblems(c: Pick<Catalog, 'issued_at' | 'expires_at'>, now: Date): string[] {
  const out: string[] = [];
  const issued = Date.parse(c.issued_at);
  const expires = Date.parse(c.expires_at);
  if (Number.isNaN(issued) || Number.isNaN(expires)) return ['issued_at and expires_at must be date-times'];
  if (issued > now.getTime() + 5 * 60 * 1000) out.push('issued_at is in the future');
  if (expires <= now.getTime()) out.push('expires_at has passed');
  if (expires > now.getTime() + MAX_CATALOG_LIFETIME_DAYS * DAY_MS) out.push(`expires_at is more than ${MAX_CATALOG_LIFETIME_DAYS} days away, which every instance refuses`);
  return out;
}
