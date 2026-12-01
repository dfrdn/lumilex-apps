import { defineConfig } from 'vitest/config';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';

// The instance's own catalog check is imported from a checkout of
// dfrdn/lumilex, whose imports resolve through `@/` (its tsconfig path).
// LUMILEX_SRC names the checkout; ../lumilex beside this repository is the
// default. Without one, test/instance.test.ts and test/schemas.test.ts skip,
// and REQUIRE_INSTANCE=1 makes that a failure.
const lumilex = resolve(process.env.LUMILEX_SRC ?? resolve(import.meta.dirname, '../lumilex'));
const found = existsSync(resolve(lumilex, 'lib/apps/catalog-verify.ts'));
if (!found) {
  console.warn(`\n  SKIPPING the instance-acceptance tests: no Lumilex checkout at ${lumilex}. Set LUMILEX_SRC to one that holds lib/apps/catalog-verify.ts.\n`);
}

export default defineConfig({
  test: {
    environment: 'node',
    include: ['test/**/*.test.ts'],
    env: { LUMILEX_SRC_RESOLVED: found ? lumilex : '' },
    testTimeout: 30_000,
  },
  resolve: {
    alias: [{ find: /^@\//, replacement: `${lumilex}/` }],
  },
});
