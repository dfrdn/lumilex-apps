import { servedFiles } from './helpers.ts';

/*
 * One broken manifest and one broken pack per rule an instance applies at
 * install. build.test.ts asserts the build refuses each; instance.test.ts
 * asserts Lumilex's own parser refuses each too, and accepts the unbroken
 * fixtures, so a rule that exists on one side only fails a test.
 */

export const MANIFEST_URL = 'https://acme.example.com/lumilex.json';
export const PACK_URL = 'https://lawyer.example/nlrc-2026.json';

type Json = Record<string, any>;

export function fixtureManifest(): Json {
  return JSON.parse(Buffer.from(servedFiles().get(MANIFEST_URL)!).toString('utf8'));
}

export function fixturePack(): Json[] {
  return JSON.parse(Buffer.from(servedFiles().get(PACK_URL)!).toString('utf8'));
}

/** A 1×1 PNG, base64. */
const TINY_PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==';

export const MANIFEST_CASES: [string, (m: Json) => void][] = [
  ['a redirect URI on a reserved top-level name', (m) => { m.redirectUris = ['https://acme.example/oauth/callback']; }],
  ['a redirect URI off the manifest host', (m) => { m.redirectUris = ['https://elsewhere.example.com/oauth/callback']; }],
  ['a redirect URI not in canonical form', (m) => { m.redirectUris = ['https://ACME.example.com/oauth/callback']; }],
  ['a redirect URI with a port', (m) => { m.redirectUris = ['https://acme.example.com:8443/oauth/callback']; }],
  ['a redirect URI listed twice', (m) => { m.redirectUris = [m.redirectUris[0], m.redirectUris[0]]; }],
  ['a webhook host off the manifest host', (m) => { m.webhookHosts = ['hooks.elsewhere.com']; }],
  ['a jwks kid listed twice', (m) => { m.jwks.keys = [m.jwks.keys[0], { ...m.jwks.keys[0] }]; }],
  ['a scope listed twice', (m) => { m.scopes = [...m.scopes, m.scopes[0]]; }],
  ['a scope that does not exist', (m) => { m.scopes = [...m.scopes, { scope: 'matters:delete', why: 'To tidy up.' }]; }],
  ['a scope never granted', (m) => { m.scopes = [...m.scopes, { scope: 'settings:read', why: 'To read settings.' }]; }],
  ['an event its scopes do not cover', (m) => { m.events = [...m.events, 'invoice.sent']; }],
  ['an event that does not exist', (m) => { m.events = [...m.events, 'matter.deleted']; }],
  ['events without webhooks:manage', (m) => { m.scopes = m.scopes.filter((s: Json) => s.scope !== 'webhooks:manage'); }],
  ['events without webhook hosts', (m) => { delete m.webhookHosts; }],
  ['proposals:write without agents', (m) => { m.scopes = [...m.scopes, { scope: 'proposals:write', why: 'To suggest.' }]; }],
  ['a service app without a serviceRole', (m) => { delete m.serviceRole; }],
  ['a delegate app with a serviceRole', (m) => { m.principal = 'delegate'; m.events = []; m.scopes = m.scopes.filter((s: Json) => s.scope !== 'webhooks:manage'); }],
  ['an app that reads with no disclosures', (m) => { m.disclosures = []; }],
  ['a disclosure id listed twice', (m) => { m.disclosures = [m.disclosures[0], { ...m.disclosures[0] }]; }],
  ['an icon that is not a PNG', (m) => { m.icon.png_base64 = Buffer.from('GIF89a, not a png at all, long enough to pass').toString('base64'); }],
  ['an icon that is too small', (m) => { m.icon.png_base64 = TINY_PNG; }],
  ['an icon that is not base64', (m) => { m.icon.png_base64 = 'not base64!'; }],
  ['a panel off the manifest host', (m) => { m.panels = [{ id: 'p', location: 'matter', title: 'Panel', url: 'https://elsewhere.example.com/p', height: 200 }]; }],
  ['a panel where it may not read', (m) => { m.panels = [{ id: 'p', location: 'client', title: 'Panel', url: 'https://acme.example.com/p', height: 200 }]; }],
  ['agents without proposals:write', (m) => { m.agents = [{ key: 'a', name: 'Agent', description: 'Suggests.', proposes: ['task'] }]; }],
  ['a blank why', (m) => { m.scopes[0].why = '   '; }],
];

export const PACK_CASES: [string, (p: Json[]) => void][] = [
  ['an HTML tag in a plain-text field', (p) => { p[0].deadlines[0].label = 'File the <b>appeal</b>'; }],
  ['an HTML tag in a source title', (p) => { p[0].sources[0].title = '<script>x</script>'; }],
  ['a check dated after today', (p) => { p[0].checkedBy[0].on = '2099-01-01'; }],
  ['a check on a day that does not exist', (p) => { p[0].checkedBy[0].on = '2026-02-30'; }],
  ['a TODO', (p) => { p[0].deadlines[0].notes = 'TODO check the period'; }],
  ['a period of 0 days', (p) => { p[0].deadlines[0].daysFromTrigger = 0; }],
  ['a period over ten years', (p) => { p[0].deadlines[0].daysFromTrigger = 3651; }],
  ['a deadline id used twice', (p) => { p[0].deadlines.push({ ...p[0].deadlines[0] }); }],
  ['a deadline that runs from itself', (p) => { p[0].deadlines[0].dependsOn = p[0].deadlines[0].id; }],
  ['a deadline that runs from one that is not there', (p) => { p[0].deadlines[0].dependsOn = 'nowhere'; }],
  ['deadlines that run from each other', (p) => {
    p[0].deadlines = [
      { ...p[0].deadlines[0], id: 'a', dependsOn: 'b' },
      { ...p[0].deadlines[0], id: 'b', dependsOn: 'a' },
    ];
  }],
  ['a deadline that runs from a later one', (p) => {
    p[0].deadlines = [
      { ...p[0].deadlines[0], id: 'a', dependsOn: 'b' },
      { ...p[0].deadlines[0], id: 'b' },
    ];
  }],
  ['a hearing with no type', (p) => { p[0].deadlines[0].entityType = 'hearing'; }],
  ['a reglementary deadline with no legal basis', (p) => { p[0].deadlines[0].legalBasis = '  '; }],
  ['nobody who checked it', (p) => { p[0].checkedBy = []; }],
  ['no source', (p) => { p[0].sources = []; }],
  ['a set id twice in the pack', (p) => { p.push(structuredClone(p[0])); }],
];
