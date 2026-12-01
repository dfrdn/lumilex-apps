import { isHostname, urlHost, appIdMatchesHost, reverseHost, RESERVED_ID_PREFIXES, CONNECTED_APP_ID } from './rules.ts';

/*
 * What an instance checks in a connected app's manifest beyond its JSON
 * Schema, against the address it was fetched from: a port of
 * `parseConnectedManifest` (lib/apps/connected-manifest.ts in dfrdn/lumilex)
 * and the pieces it reads (lib/apps/scopes.ts, lib/apps/outbound-url.ts
 * `checkOutboundUrl`, lib/events/catalog.ts, lib/apps/panels.ts). Every
 * install, authorization and manifest refresh goes through that function, so
 * a manifest that breaks one of these rules is listed but can never be
 * installed: the build refuses it first.
 *
 * The lists below are copies. test/instance.test.ts compares each with the
 * Lumilex checkout, and runs the instance's own parser over every manifest
 * the fixture catalog pins, so a change on either side fails CI.
 *
 * What this cannot check is an instance's own hosts (its address and its
 * firms' domains), which no app may use: those are known only to that
 * instance.
 */

export const SCOPES = [
  'clients:read',
  'matters:read',
  'matters:write',
  'subjects:read',
  'deliverables:read',
  'deliverables:write',
  'tasks:read',
  'tasks:write',
  'calendar:read',
  'files:read',
  'files:content',
  'files:write',
  'time:read',
  'invoices:read',
  'people:read',
  'library:read',
  'webhooks:manage',
  'proposals:write',
] as const;
export type Scope = (typeof SCOPES)[number];

/** Records no app is ever granted. */
export const NEVER_GRANTABLE = ['settings', 'audit', 'expenses'] as const;

/** Each event an app may subscribe to, and the read scope it needs. */
export const EVENT_SCOPES: Record<string, Scope> = {
  'matter.created': 'matters:read',
  'matter.status_changed': 'matters:read',
  'client.created': 'clients:read',
  'deliverable.created': 'deliverables:read',
  'deliverable.status_changed': 'deliverables:read',
  'deliverable.assigned': 'deliverables:read',
  'deliverable.filed': 'deliverables:read',
  'task.created': 'tasks:read',
  'task.assigned': 'tasks:read',
  'task.completed': 'tasks:read',
  'hearing.scheduled': 'calendar:read',
  'hearing.rescheduled': 'calendar:read',
  'hearing.cancelled': 'calendar:read',
  'meeting.scheduled': 'calendar:read',
  'time_entry.created': 'time:read',
  'invoice.sent': 'invoices:read',
  'payment.recorded': 'invoices:read',
  'file.uploaded': 'files:read',
  'subject.status_changed': 'subjects:read',
};

/** The read scope a panel or action at each location needs. */
export const LOCATION_SCOPE: Record<string, Scope> = {
  matter: 'matters:read',
  client: 'clients:read',
  deliverable: 'deliverables:read',
  'subject:corporation': 'subjects:read',
  'subject:trademark': 'subjects:read',
  'subject:case': 'subjects:read',
};

/** Top-level names that never mean a server on the internet. */
export const SPECIAL_SUFFIXES = ['localhost', 'local', 'internal', 'arpa', 'invalid', 'test', 'example', 'onion'] as const;

export const MAX_ICON_BYTES = 48 * 1024;
export const ICON_MIN_PX = 64;
export const ICON_MAX_PX = 256;
export const MAX_OUTBOUND_URL_LENGTH = 2000;

const IPV4_LITERAL = /^\d{1,3}(\.\d{1,3}){3}$/;

function isScope(value: string): value is Scope {
  return (SCOPES as readonly string[]).includes(value);
}

function scopeCovers(held: readonly string[], required: Scope): boolean {
  return held.includes(required) || (required === 'files:read' && held.includes('files:content'));
}

/** `validateScopes`: known, grantable, and for an app with agents only reads, suggestions and its webhooks. */
export function scopeProblems(requested: readonly string[], agents: boolean): string[] {
  const problems: string[] = [];
  for (const raw of requested) {
    const resource = raw.split(':')[0];
    if ((NEVER_GRANTABLE as readonly string[]).includes(resource)) problems.push(`${raw}: ${resource} is never granted to an app`);
    else if (!isScope(raw)) problems.push(`${raw}: not a scope`);
    else if (agents && !(raw.endsWith(':read') || raw === 'proposals:write' || raw === 'webhooks:manage')) {
      problems.push(`${raw}: an app with agents may only read, file suggestions and manage its webhooks`);
    }
  }
  if (problems.length === 0 && requested.length === 0) problems.push('at least one scope is needed');
  return problems;
}

export type OutboundUrlCheck = { ok: true; url: string; host: string } | { ok: false; problem: string };

/** `checkOutboundUrl` without an instance's own hosts: https on 443, a DNS name on the internet, on an allowed host. */
export function checkOutboundUrl(raw: string, allowedHosts: readonly string[]): OutboundUrlCheck {
  if (typeof raw !== 'string' || raw.length === 0) return { ok: false, problem: 'A URL is required.' };
  if (raw.length > MAX_OUTBOUND_URL_LENGTH) return { ok: false, problem: `At most ${MAX_OUTBOUND_URL_LENGTH} characters.` };
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { ok: false, problem: 'Not a URL.' };
  }
  if (u.protocol !== 'https:') return { ok: false, problem: 'Only https:// addresses.' };
  if (u.username || u.password) return { ok: false, problem: 'No user name or password in the address.' };
  if (u.port !== '' || /^https:\/\/[^/?#]*:\d*(?:[/?#]|$)/i.test(raw)) return { ok: false, problem: 'Only the standard https port (443), written without a port.' };
  const host = u.hostname.toLowerCase();
  if (host.startsWith('[') || IPV4_LITERAL.test(host) || host.includes(':')) return { ok: false, problem: 'A host name, not an IP address.' };
  if (!isHostname(host)) return { ok: false, problem: 'Not a host name such as hooks.example.com.' };
  const tld = host.split('.').pop() ?? '';
  if (host === 'localhost' || (SPECIAL_SUFFIXES as readonly string[]).includes(tld)) return { ok: false, problem: 'Not a host on the internet.' };
  if (!allowedHosts.some((a) => host === a || host.endsWith(`.${a}`))) return { ok: false, problem: `${host} is not a host this app was approved to send to.` };
  u.hash = '';
  return { ok: true, url: u.href, host };
}

/** The width and height of a PNG, read from its header, or null when it is not one. */
export function pngSize(bytes: Uint8Array): { width: number; height: number } | null {
  const signature = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (bytes.length < 33 || signature.some((b, i) => bytes[i] !== b)) return null;
  const len = (bytes[8] << 24) | (bytes[9] << 16) | (bytes[10] << 8) | bytes[11];
  const type = String.fromCharCode(bytes[12], bytes[13], bytes[14], bytes[15]);
  if (len !== 13 || type !== 'IHDR') return null;
  const read = (o: number) => ((bytes[o] << 24) | (bytes[o + 1] << 16) | (bytes[o + 2] << 8) | bytes[o + 3]) >>> 0;
  return { width: read(16), height: read(20) };
}

function decodeBase64(text: string): Uint8Array | null {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) return null;
  return new Uint8Array(Buffer.from(text, 'base64'));
}

/** The fields an instance trims before requiring them non-empty. */
function blankProblems(m: Manifest): ManifestProblem[] {
  const out: ManifestProblem[] = [];
  const need = (pointer: string, value: unknown) => {
    if (typeof value === 'string' && value.trim() === '') out.push({ pointer, detail: 'Must not be blank.' });
  };
  need('/name', m.name);
  need('/description', m.description);
  need('/publisher/name', m.publisher?.name);
  m.scopes.forEach((s, i) => need(`/scopes/${i}/why`, s.why));
  (m.agents ?? []).forEach((a, i) => {
    need(`/agents/${i}/name`, a.name);
    need(`/agents/${i}/description`, a.description);
  });
  (m.panels ?? []).forEach((p, i) => need(`/panels/${i}/title`, p.title));
  (m.actions ?? []).forEach((p, i) => need(`/actions/${i}/label`, p.label));
  return out;
}

/** What the manifest schema has already admitted. */
export interface Manifest {
  id: string;
  version: string;
  name: string;
  description: string;
  publisher: { name: string };
  icon: { png_base64: string };
  redirectUris: string[];
  jwks: { keys: { kid: string }[] };
  principal: 'service' | 'delegate' | 'both';
  serviceRole?: string;
  scopes: { scope: string; why: string }[];
  disclosures: { id: string }[];
  webhookHosts?: string[];
  events?: string[];
  panels?: { id: string; location: string; url: string; title: string }[];
  actions?: { id: string; location: string; url: string; label: string }[];
  agents?: { key: string; name: string; description: string; proposes: string[] }[];
}

export interface ManifestProblem {
  /** A JSON pointer into the manifest. */
  pointer: string;
  detail: string;
}

/** `parseConnectedManifest`'s rules past its schema, for a manifest fetched from `manifestUrl`. */
export function connectedManifestProblems(m: Manifest, manifestUrl: string): ManifestProblem[] {
  const host = urlHost(manifestUrl);
  if (!host) return [{ pointer: '', detail: 'The manifest must be served over https:// from a host name, on the standard port.' }];
  const problems: ManifestProblem[] = [...blankProblems(m)];
  const add = (pointer: string, detail: string) => problems.push({ pointer, detail });

  if (!CONNECTED_APP_ID.test(m.id) || RESERVED_ID_PREFIXES.some((p) => m.id.startsWith(p))) add('/id', 'This id is reserved.');
  else if (!appIdMatchesHost(m.id, host)) add('/id', `The id must be ${reverseHost(host)}. and then one name, because the manifest is on ${host}.`);

  const seenRedirects = new Set<string>();
  m.redirectUris.forEach((uri, i) => {
    const pointer = `/redirectUris/${i}`;
    if (uri.includes('#')) add(pointer, 'No fragment (#…) in a redirect URI.');
    if (uri.includes('*')) add(pointer, 'No wildcard in a redirect URI: list each address exactly.');
    const checked = checkOutboundUrl(uri, [host]);
    if (!checked.ok) add(pointer, checked.problem);
    else if (checked.url !== uri) add(pointer, `Write it exactly as it will be sent: ${checked.url}`);
    if (seenRedirects.has(uri)) add(pointer, 'Listed twice.');
    seenRedirects.add(uri);
  });

  (m.webhookHosts ?? []).forEach((h, i) => {
    const pointer = `/webhookHosts/${i}`;
    if (h.toLowerCase() !== h || !isHostname(h)) add(pointer, 'A lowercase host name such as hooks.example.com.');
    else if (!(h === host || h.endsWith(`.${host}`))) add(pointer, `Must be ${host} or a host under it.`);
  });

  const kids = new Set<string>();
  m.jwks.keys.forEach((k, i) => {
    if (kids.has(k.kid)) add(`/jwks/keys/${i}/kid`, 'Each key needs its own kid.');
    kids.add(k.kid);
  });

  const requested = m.scopes.map((s) => s.scope);
  if (new Set(requested).size !== requested.length) add('/scopes', 'A scope is listed twice.');
  const agents = m.agents ?? [];
  const scopeIssues = scopeProblems(requested, agents.length > 0);
  if (scopeIssues.length > 0) {
    for (const p of scopeIssues) {
      const at = requested.findIndex((s) => p.startsWith(`${s}:`));
      add(at >= 0 ? `/scopes/${at}/scope` : '/scopes', p);
    }
  } else if (requested.includes('proposals:write') && agents.length === 0) {
    add('/scopes', 'proposals:write: only an app that declares agents files suggestions.');
  }
  if (agents.length > 0) {
    if (!requested.includes('proposals:write')) add('/agents', 'An app with agents asks for proposals:write: it is how their suggestions reach a person.');
    if (m.principal === 'delegate') add('/agents', 'Agents file suggestions as the app’s own account: use "service" or "both".');
    const keys = new Set<string>();
    agents.forEach((a, i) => {
      if (keys.has(a.key)) add(`/agents/${i}/key`, 'Each agent needs its own key.');
      keys.add(a.key);
      if (new Set(a.proposes).size !== a.proposes.length) add(`/agents/${i}/proposes`, 'A kind is listed twice.');
    });
  }

  const events = m.events ?? [];
  events.forEach((e, i) => {
    const needs = Object.prototype.hasOwnProperty.call(EVENT_SCOPES, e) ? EVENT_SCOPES[e] : undefined;
    if (!needs) add(`/events/${i}`, `${e} is not an event.`);
    else if (!scopeCovers(requested, needs)) add(`/events/${i}`, `${e} needs ${needs}.`);
  });
  if (events.length > 0 && !requested.includes('webhooks:manage')) add('/events', 'An app that receives events needs webhooks:manage to register where.');
  if (m.principal === 'delegate' && (requested.includes('webhooks:manage') || events.length > 0)) {
    add('/events', 'Events are checked against the app’s own account before they are sent, so an app that acts only as each person receives none: use "both".');
  }
  if (events.length > 0 && (m.webhookHosts ?? []).length === 0) add('/webhookHosts', 'Name the hosts events are sent to.');

  const placements = [
    ...(m.panels ?? []).map((p, i) => ({ p, pointer: `/panels/${i}`, kind: 'panels' })),
    ...(m.actions ?? []).map((p, i) => ({ p, pointer: `/actions/${i}`, kind: 'actions' })),
  ];
  const placementIds = new Set<string>();
  for (const { p, pointer, kind } of placements) {
    const key = `${kind}:${p.id}`;
    if (placementIds.has(key)) add(`${pointer}/id`, 'Each needs its own id.');
    placementIds.add(key);
    if (p.url.includes('#')) add(`${pointer}/url`, 'No fragment (#…) in the address.');
    const checked = checkOutboundUrl(p.url, [host]);
    if (!checked.ok) add(`${pointer}/url`, checked.problem);
    else if (checked.url !== p.url) add(`${pointer}/url`, `Write it exactly as it will be used: ${checked.url}`);
    const needs = LOCATION_SCOPE[p.location];
    if (needs && !scopeCovers(requested, needs)) add(`${pointer}/location`, `Showing on ${p.location} needs ${needs}.`);
  }

  const reads = requested.some((s) => s.endsWith(':read') || s === 'files:content');
  if (reads && m.disclosures.length === 0) add('/disclosures', 'An app that reads the firm’s records says where what it reads goes: at least one disclosure.');
  const ids = new Set<string>();
  m.disclosures.forEach((d, i) => {
    if (ids.has(d.id)) add(`/disclosures/${i}/id`, 'Each disclosure needs its own id.');
    ids.add(d.id);
  });

  if (m.principal !== 'delegate' && !m.serviceRole) add('/serviceRole', 'An app that acts as its own account names its access level: lawyer, finance or admin.');
  if (m.principal === 'delegate' && m.serviceRole) add('/serviceRole', 'An app that acts only as each person who connects it has no access level of its own.');

  const icon = decodeBase64(m.icon.png_base64);
  if (!icon) add('/icon/png_base64', 'Not base64.');
  else if (icon.length > MAX_ICON_BYTES) add('/icon/png_base64', `At most ${MAX_ICON_BYTES / 1024} KB.`);
  else {
    const size = pngSize(icon);
    if (!size) add('/icon/png_base64', 'Not a PNG.');
    else if (size.width !== size.height || size.width < ICON_MIN_PX || size.width > ICON_MAX_PX) {
      add('/icon/png_base64', `A square PNG of ${ICON_MIN_PX} to ${ICON_MAX_PX} pixels; this is ${size.width}×${size.height}.`);
    }
  }
  return problems;
}
