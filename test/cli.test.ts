import { afterEach, describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

/* The command line: options it does not know are refused, and keygen never writes a key into a git work tree. */

const REPO = fileURLToPath(new URL('..', import.meta.url));
const tsx = join(REPO, 'node_modules', '.bin', 'tsx');

function run(args: string[]) {
  const r = spawnSync(tsx, [join(REPO, 'scripts', 'catalog.ts'), ...args], { cwd: REPO, encoding: 'utf8' });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

const dirs: string[] = [];
function scratch(): string {
  const d = mkdtempSync(join(tmpdir(), 'lumilex-cli-'));
  dirs.push(d);
  return d;
}
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe('options', () => {
  it('refuses an option it does not know, rather than ignoring it', () => {
    const r = run(['build', '--previous_url', 'https://apps.lumilex.co/catalog.json']);
    expect(r.status).toBe(2);
    expect(r.out).toMatch(/unknown option --previous_url/);
  });

  it('refuses an argument a command does not take', () => {
    expect(run(['check', 'extra'])).toMatchObject({ status: 2, out: expect.stringMatching(/check takes no arguments; got extra/) });
    expect(run(['check', '--sign'])).toMatchObject({ status: 2, out: expect.stringMatching(/check does not take --sign/) });
    expect(run(['build', '--pages=yes'])).toMatchObject({ status: 2, out: expect.stringMatching(/--pages takes no value/) });
  });

  it('keeps everything after the first = in an inline value', () => {
    const d = scratch();
    // An empty repository at x=y builds; a broken one at x would not.
    mkdirSync(join(d, 'x=y'));
    mkdirSync(join(d, 'x', 'publishers'), { recursive: true });
    writeFileSync(join(d, 'x', 'publishers', 'broken.json'), '{');
    const r = run(['check', `--root=${join(d, 'x=y')}`]);
    expect(r.out).toMatch(/catalog: 0 publisher\(s\), 0 listing\(s\)/);
    expect(r.status).toBe(0);
  });
});

describe('keygen', () => {
  it('writes outside any work tree, and prints only the public half', () => {
    const d = scratch();
    const r = run(['keygen', 'cli-ok', '--out', join(d, 'k.pem')]);
    expect(r.status).toBe(0);
    expect(existsSync(join(d, 'k.pem'))).toBe(true);
    expect(r.out).not.toMatch(/PRIVATE KEY/);
  });

  it('refuses a path into this repository through a symlink', () => {
    const d = scratch();
    symlinkSync(REPO, join(d, 'link'));
    const before = readdirSync(REPO).sort();
    const r = run(['keygen', 'cli-link', '--out', join(d, 'link', 'zz-symtest.pem')]);
    expect(r.status).toBe(2);
    expect(r.out).toMatch(/refusing to write a private key inside this repository/);
    expect(existsSync(join(REPO, 'zz-symtest.pem'))).toBe(false);
    expect(readdirSync(REPO).sort()).toEqual(before);
  });

  it('refuses a path inside another git work tree, even one not made yet', () => {
    const d = scratch();
    execFileSync('git', ['init', '-q', d]);
    const r = run(['keygen', 'cli-git', '--out', join(d, 'keys', 'k.pem')]);
    expect(r.status).toBe(2);
    expect(r.out).toMatch(/refusing to write a private key inside a git work tree/);
    expect(existsSync(join(d, 'keys'))).toBe(false);
  });
});
