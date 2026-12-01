/**
 * The catalog's build, in one command with five verbs.
 *
 *   npm run check
 *       Everything the build checks, writing nothing: the schemas, the rules
 *       an instance applies, every pinned digest against what its address
 *       serves now, and each publisher's domain proof. Pull requests run this.
 *
 *   npm run build -- [--out dist] [--pages] [--sign] [--keys keys.json] [--previous-url <url>] [--drop-failing-listings]
 *       The same checks, then writes <out>/catalog.json. --pages adds
 *       index.html and keys.json, and a CNAME file that is only a record of
 *       the intended host: a site deployed by GitHub Actions ignores it, and
 *       the custom domain is set in the repository's Pages settings. --sign
 *       signs it (below) and writes catalog.json.sig. --previous-url reads the
 *       catalog published now, and if its signature verifies with a key in
 *       keys.json, puts the new sequence above its sequence.
 *       --drop-failing-listings leaves out, with a note, a listing whose
 *       pinned address fails, instead of failing the build.
 *
 *   npm run authors -- --login <github login> <changed file>...
 *       Notes each publisher a pull request touches whose `github` is not the
 *       pull request's author, for the maintainer. Never fails.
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
 *       inside this repository or any other git work tree. Prints the public
 *       half to add to keys.json.
 */
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, realpathSync, writeFileSync, copyFileSync, existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { authorNotes } from '../src/authors.ts';
import { assemble, liveNetwork, readSources, sha256Hex, type Report } from '../src/build.ts';
import { readPreviousSequence } from '../src/previous.ts';
import { MAX_CONTENT_PACK_BYTES, MAX_MANIFEST_BYTES, type CatalogEntry, type Problem } from '../src/rules.ts';
import { KID, generateKey, loadSigningKey, readKeysFile, signCatalog, type PinnedKey } from '../src/sign.ts';

export const PAGES_HOST = 'apps.lumilex.co';
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const VALUE_OPTIONS = ['out', 'keys', 'previous-url', 'root', 'login'];
const SWITCHES = ['pages', 'sign', 'write', 'drop-failing-listings'];

function flags(args: string[]): { positional: string[]; opts: Map<string, string | true> } {
  const positional: string[] = [];
  const opts = new Map<string, string | true>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith('--')) {
      positional.push(a);
      continue;
    }
    const eq = a.indexOf('=');
    const name = eq < 0 ? a.slice(2) : a.slice(2, eq);
    const inline = eq < 0 ? undefined : a.slice(eq + 1);
    if (VALUE_OPTIONS.includes(name)) {
      const v = inline ?? args[++i];
      if (v === undefined || v === '') fail(`--${name} needs a value`);
      opts.set(name, v);
    } else if (SWITCHES.includes(name)) {
      if (inline !== undefined) fail(`--${name} takes no value`);
      opts.set(name, true);
    } else {
      fail(`unknown option --${name}`);
    }
  }
  return { positional, opts };
}

/** Refuse what a command does not take, so a typo is never silently ignored. */
function accept(cmd: string, positional: string[], count: number, allowed: string[], opts: Map<string, string | true>): void {
  if (positional.length > count) fail(`${cmd} takes ${count === 0 ? 'no arguments' : `${count} argument${count === 1 ? '' : 's'}`}; got ${positional.join(' ')}`);
  for (const name of opts.keys()) if (!allowed.includes(name)) fail(`${cmd} does not take --${name}`);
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

function readKeys(path: string): PinnedKey[] {
  try {
    return readKeysFile(path);
  } catch (e) {
    fail((e as Error).message);
  }
}

async function previousSequence(url: string | undefined, keysPath: string, now: Date): Promise<number | undefined> {
  if (!url) return undefined;
  const net = liveNetwork();
  const r = await readPreviousSequence(url, { pinned: readKeys(keysPath), now, fetchBytes: net.fetchBytes });
  if (!r.ok) fail(`refusing to build: ${r.message}`);
  console.log(r.sequence === undefined && !r.message.startsWith('warning:') ? `note: ${r.message}` : r.message);
  return r.sequence;
}

async function runAssemble(root: string, opts: { previousUrl?: string; keysPath: string; dropFailingListings?: boolean }): Promise<Report> {
  const { sources, problems } = readSources(root);
  if (problems.length > 0) return { problems, notes: [] };
  const now = new Date();
  const previous = await previousSequence(opts.previousUrl, opts.keysPath, now);
  return assemble(sources, { now, network: liveNetwork(), previousSequence: previous, dropFailingListings: opts.dropFailingListings });
}

/** The nearest directory that exists at or above `path`, resolved through symlinks, with the rest appended. */
function realTarget(path: string): string {
  let existing = path;
  while (!existsSync(existing)) {
    const up = dirname(existing);
    if (up === existing) break;
    existing = up;
  }
  return join(realpathSync(existing), relative(existing, path));
}

function insideGitWorkTree(path: string): boolean {
  let dir = path;
  while (!existsSync(dir)) dir = dirname(dir);
  try {
    return execFileSync('git', ['-C', dir, 'rev-parse', '--is-inside-work-tree'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() === 'true';
  } catch {
    return false;
  }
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
  const pinned = readKeys(keysPath);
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
  accept(cmd, positional, 0, ['root', 'keys'], opts);
  report(await runAssemble(root, { keysPath }));
} else if (cmd === 'build') {
  accept(cmd, positional, 0, ['root', 'keys', 'out', 'pages', 'sign', 'previous-url', 'drop-failing-listings'], opts);
  const r = await runAssemble(root, { previousUrl: str(opts.get('previous-url')), keysPath, dropFailingListings: opts.has('drop-failing-listings') });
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
    console.log(`wrote index.html, keys.json and CNAME (${PAGES_HOST}, for the record: set the custom domain in the Pages settings) beside it`);
  }
  if (opts.has('sign')) signTo(catalogPath, r.bytes!, keysPath);
} else if (cmd === 'sign') {
  accept(cmd, positional, 1, ['root', 'keys'], opts);
  const file = positional[0];
  if (!file) fail('usage: sign <catalog.json> [--keys keys.json]');
  signTo(resolve(file), readFileSync(resolve(file)), keysPath);
} else if (cmd === 'pin') {
  accept(cmd, positional, 1, ['root', 'write'], opts);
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
  accept(cmd, positional, 1, ['out'], opts);
  const kid = positional[0];
  if (!kid || !KID.test(kid)) fail('usage: keygen <kid> [--out <path>]   (kid: letters, digits, dot, dash or underscore, e.g. 2027-1)');
  const target = resolve(str(opts.get('out')) ?? join(homedir(), '.lumilex-catalog', `${kid}.pem`));
  const real = realTarget(target);
  const realRepo = realpathSync(repoRoot);
  for (const [path, base] of [[target, repoRoot], [real, realRepo]]) {
    if (path === base || path.startsWith(`${base}${sep}`)) fail(`refusing to write a private key inside this repository (${target})`);
  }
  if (insideGitWorkTree(dirname(target))) fail(`refusing to write a private key inside a git work tree (${target}): a key there is one \`git add\` from being published`);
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
  console.log(`Then set the secrets of the catalog-signing environment: CATALOG_KID=${kid} and CATALOG_SIGNING_KEY=<the contents of that file>.`);
} else if (cmd === 'authors') {
  accept(cmd, positional, Infinity, ['root', 'login'], opts);
  const login = str(opts.get('login'));
  if (!login) fail('usage: authors --login <github login> <changed file>...');
  const { sources } = readSources(root);
  // Escaped as GitHub's workflow commands require, so a file name cannot start a command of its own.
  const escape = (t: string) => t.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
  for (const n of authorNotes(login, positional, sources)) console.log(`::warning::${escape(n)}`);
} else {
  fail('usage: catalog.ts check | build [--out dir] [--pages] [--sign] [--previous-url url] [--drop-failing-listings] | sign <catalog.json> | pin <app-id> [--write] | keygen <kid> [--out path] | authors --login <login> <file>...');
}
