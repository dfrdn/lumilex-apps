/**
 * The catalog's build, in one command with five verbs.
 *
 *   npm run check
 *       Everything the build checks, writing nothing: the schemas, the rules
 *       an instance applies, every pinned digest against what its address
 *       serves now, and each publisher's domain proof. Pull requests run this.
 *
 *   npm run build -- [--out dist] [--pages] [--sign] [--keys keys.json] [--previous-url <url>]
 *       The same checks, then writes <out>/catalog.json. --pages adds
 *       index.html, keys.json and CNAME for GitHub Pages. --sign signs it
 *       (below) and writes catalog.json.sig. --previous-url reads the catalog
 *       published now so the new sequence is above its sequence.
 *
 *   npm run sign -- <catalog.json> [--keys keys.json]
 *       Signs a built catalog with CATALOG_SIGNING_KEY as CATALOG_KID, after
 *       checking it again, and writes <catalog.json>.sig.
 *
 *   npm run pin -- <app-id> [--write]
 *       Fetches what a listing's addresses serve now and prints each digest
 *       beside the pinned one. --write puts the new digests in the listing,
 *       for a maintainer to review in a pull request.
 *
 *   npm run keygen -- <kid> [--out <path>]
 *       Makes an Ed25519 signing key. The private key (PKCS#8 PEM, mode 600) is
 *       written to --out, by default ~/.lumilex-catalog/<kid>.pem, and never
 *       inside this repository. Prints the public half to add to keys.json.
 */
import { mkdirSync, readFileSync, writeFileSync, copyFileSync, existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assemble, liveNetwork, readSources, sha256Hex, type Report } from '../src/build.ts';
import { safeFetch } from '../src/fetch.ts';
import { MAX_CATALOG_BYTES, MAX_CONTENT_PACK_BYTES, MAX_MANIFEST_BYTES, type CatalogEntry, type Problem } from '../src/rules.ts';
import { KID, generateKey, loadSigningKey, readKeysFile, signCatalog } from '../src/sign.ts';

export const PAGES_HOST = 'apps.lumilex.co';
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function flags(args: string[]): { positional: string[]; opts: Map<string, string | true> } {
  const positional: string[] = [];
  const opts = new Map<string, string | true>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith('--')) {
      positional.push(a);
      continue;
    }
    const [name, inline] = a.slice(2).split('=', 2);
    if (inline !== undefined) opts.set(name, inline);
    else if (['out', 'keys', 'previous-url', 'root'].includes(name)) {
      const v = args[++i];
      if (v === undefined) fail(`--${name} needs a value`);
      opts.set(name, v);
    } else opts.set(name, true);
  }
  return { positional, opts };
}

function fail(message: string): never {
  console.error(message);
  process.exit(2);
}

function printProblems(problems: Problem[]): void {
  for (const p of problems) console.error(`  ${p.file}${p.pointer ? ` ${p.pointer}` : ''}: ${p.message}`);
}

function str(v: string | true | undefined): string | undefined {
  return typeof v === 'string' ? v : undefined;
}

async function previousSequence(url: string | undefined): Promise<number | undefined> {
  if (!url) return undefined;
  try {
    const bytes = await safeFetch(url, { maxBytes: MAX_CATALOG_BYTES });
    const seq = (JSON.parse(Buffer.from(bytes).toString('utf8')) as { sequence?: unknown }).sequence;
    if (typeof seq === 'number' && Number.isSafeInteger(seq)) {
      console.log(`the catalog published now has sequence ${seq}`);
      return seq;
    }
    console.log(`note: ${url} has no sequence; the new one is the current time in seconds`);
  } catch (e) {
    console.log(`note: could not read ${url} (${(e as Error).message}); the new sequence is the current time in seconds`);
  }
  return undefined;
}

async function runAssemble(root: string, previousUrl?: string): Promise<Report> {
  const { sources, problems } = readSources(root);
  if (problems.length > 0) return { problems, notes: [] };
  return assemble(sources, { now: new Date(), network: liveNetwork(), previousSequence: await previousSequence(previousUrl) });
}

function report(r: Report): void {
  for (const n of r.notes) console.log(`note: ${n}`);
  if (r.problems.length > 0) {
    console.error(`${r.problems.length} problem${r.problems.length === 1 ? '' : 's'}:`);
    printProblems(r.problems);
    process.exit(1);
  }
  const c = r.catalog!;
  console.log(`catalog: ${c.publishers.length} publisher(s), ${c.apps.length} listing(s), ${c.revoked.length} revocation(s); sequence ${c.sequence}, expires ${c.expires_at}`);
}

function signTo(catalogPath: string, bytes: Uint8Array, keysPath: string): void {
  const kid = process.env.CATALOG_KID?.trim();
  const secret = process.env.CATALOG_SIGNING_KEY;
  if (!kid || !secret) fail('set CATALOG_SIGNING_KEY (the PKCS#8 private key) and CATALOG_KID to sign');
  let key;
  try {
    key = loadSigningKey(secret);
  } catch (e) {
    fail((e as Error).message);
  }
  let pinned;
  try {
    pinned = readKeysFile(keysPath);
  } catch (e) {
    fail((e as Error).message);
  }
  const result = signCatalog(bytes, key, kid, pinned, new Date());
  if (!result.ok) {
    console.error('refusing to sign:');
    printProblems(result.problems);
    process.exit(1);
  }
  writeFileSync(`${catalogPath}.sig`, result.signatureFile);
  console.log(`wrote ${catalogPath}.sig (kid ${kid})`);
}

const [cmd, ...rest] = process.argv.slice(2);
const { positional, opts } = flags(rest);
const root = resolve(str(opts.get('root')) ?? repoRoot);
const keysPath = resolve(str(opts.get('keys')) ?? join(root, 'keys.json'));

if (cmd === 'check') {
  report(await runAssemble(root));
} else if (cmd === 'build') {
  const r = await runAssemble(root, str(opts.get('previous-url')));
  report(r);
  const out = resolve(str(opts.get('out')) ?? join(root, 'dist'));
  mkdirSync(out, { recursive: true });
  const catalogPath = join(out, 'catalog.json');
  writeFileSync(catalogPath, r.bytes!);
  console.log(`wrote ${catalogPath} (sha256 ${sha256Hex(r.bytes!)})`);
  if (opts.has('pages')) {
    copyFileSync(join(root, 'site', 'index.html'), join(out, 'index.html'));
    copyFileSync(keysPath, join(out, 'keys.json'));
    writeFileSync(join(out, 'CNAME'), `${PAGES_HOST}\n`);
    console.log(`wrote index.html, keys.json and CNAME (${PAGES_HOST}) beside it`);
  }
  if (opts.has('sign')) signTo(catalogPath, r.bytes!, keysPath);
} else if (cmd === 'sign') {
  const file = positional[0];
  if (!file) fail('usage: sign <catalog.json> [--keys keys.json]');
  signTo(resolve(file), readFileSync(resolve(file)), keysPath);
} else if (cmd === 'pin') {
  const id = positional[0];
  if (!id) fail('usage: pin <app-id> [--write]');
  const path = join(root, 'apps', `${id}.json`);
  if (!existsSync(path)) fail(`no listing apps/${id}.json`);
  const entry = JSON.parse(readFileSync(path, 'utf8')) as CatalogEntry;
  const net = liveNetwork();
  const targets = entry.kind === 'connected'
    ? entry.versions.map((v) => ({ label: `version ${v.version}`, url: v.manifest_url, listed: v.sha256, max: MAX_MANIFEST_BYTES, set: (d: string) => { v.sha256 = d; } }))
    : [{ label: 'content', url: entry.content.url, listed: entry.content.sha256, max: MAX_CONTENT_PACK_BYTES, set: (d: string) => { entry.content.sha256 = d; } }];
  let changed = 0;
  let failed = 0;
  for (const t of targets) {
    try {
      const digest = sha256Hex(await net.fetchBytes(t.url, t.max));
      const same = digest === t.listed;
      console.log(`${t.label}  ${t.url}\n  listed  ${t.listed}\n  serves  ${digest}${same ? '  (same)' : '  (CHANGED)'}`);
      if (!same) {
        changed++;
        t.set(digest);
      }
    } catch (e) {
      failed++;
      console.error(`${t.label}  ${t.url} ${(e as Error).message}`);
    }
  }
  if (opts.has('write') && changed > 0 && failed === 0) {
    writeFileSync(path, `${JSON.stringify(entry, null, 2)}\n`);
    console.log(`updated apps/${id}.json. A review covers one digest: if this listing has a verified block for the old one, it no longer applies — remove it or review again.`);
  } else if (changed > 0) {
    console.log('nothing written (pass --write to update the listing)');
  }
  if (failed > 0) process.exit(1);
} else if (cmd === 'keygen') {
  const kid = positional[0];
  if (!kid || !KID.test(kid)) fail('usage: keygen <kid> [--out <path>]   (kid: letters, digits, dot, dash or underscore, e.g. 2027-1)');
  const target = resolve(str(opts.get('out')) ?? join(homedir(), '.lumilex-catalog', `${kid}.pem`));
  if (target === repoRoot || target.startsWith(`${repoRoot}${sep}`)) fail(`refusing to write a private key inside this repository (${target})`);
  mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
  const { privatePem, publicSpkiB64 } = generateKey();
  try {
    writeFileSync(target, privatePem, { mode: 0o600, flag: 'wx' });
  } catch (e) {
    fail(`could not write ${target}: ${(e as Error).message}`);
  }
  console.log(`wrote the private key to ${target} (mode 600). Keep it off this repository.`);
  console.log('Add this to keys.json, and give it to operators to pin:');
  console.log(JSON.stringify({ kid, ed25519_spki_b64: publicSpkiB64 }, null, 2));
  console.log(`Then set the repository secrets CATALOG_KID=${kid} and CATALOG_SIGNING_KEY=<the contents of that file>.`);
} else {
  fail('usage: catalog.ts check | build [--out dir] [--pages] [--sign] [--previous-url url] | sign <catalog.json> | pin <app-id> [--write] | keygen <kid> [--out path]');
}
