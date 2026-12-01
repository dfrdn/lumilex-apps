import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';

/* The copies in schemas/ must match the schemas Lumilex enforces. Needs a Lumilex checkout (see instance.test.ts). */

const SRC = process.env.LUMILEX_SRC_RESOLVED ?? '';

describe.skipIf(!SRC)('schemas/ matches the Lumilex checkout', () => {
  for (const name of ['catalog.v1.json', 'app-manifest.v1.json', 'rule-set.v1.json']) {
    it(name, () => {
      const { $comment, ...copy } = JSON.parse(readFileSync(new URL(`../schemas/${name}`, import.meta.url), 'utf8'));
      expect($comment).toMatch(new RegExp(`public/schemas/${name.replace(/\./g, '\\.')}`));
      expect(copy, `schemas/${name} differs from ${SRC}/public/schemas/${name}: copy it again`).toEqual(JSON.parse(readFileSync(`${SRC}/public/schemas/${name}`, 'utf8')));
    });
  }
});
