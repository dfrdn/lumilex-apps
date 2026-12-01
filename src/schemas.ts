import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import type { ErrorObject, ValidateFunction } from 'ajv';
import type { Problem } from './rules.ts';

/*
 * The JSON Schemas in schemas/: three copied from dfrdn/lumilex (the catalog,
 * the connected-app manifest, the rule set) and this repository's own
 * publisher file. A listing in apps/ is checked against the catalog schema's
 * own `apps` item, so a field the catalog would refuse is refused here.
 */

const require = createRequire(import.meta.url);
const Ajv2020 = require('ajv/dist/2020').default as typeof import('ajv/dist/2020.js').default;
const addFormats = require('ajv-formats').default as typeof import('ajv-formats').default;

const schemaDir = fileURLToPath(new URL('../schemas/', import.meta.url));
const load = (name: string) => JSON.parse(readFileSync(`${schemaDir}${name}`, 'utf8')) as Record<string, unknown>;

const ajv = new Ajv2020({ allErrors: true, strict: true });
addFormats(ajv);
for (const name of ['catalog.v1.json', 'app-manifest.v1.json', 'rule-set.v1.json', 'publisher.v1.json']) ajv.addSchema(load(name));

const ref = (r: string): ValidateFunction => ajv.compile({ $ref: r });

export const validators = {
  catalog: ref('/schemas/catalog.v1.json'),
  listing: ref('/schemas/catalog.v1.json#/properties/apps/items'),
  revocations: ref('/schemas/catalog.v1.json#/properties/revoked'),
  publisher: ref('/schemas/publisher.v1.json'),
  manifest: ref('/schemas/app-manifest.v1.json'),
  ruleSet: ref('/schemas/rule-set.v1.json'),
};

/**
 * The errors of a failed validation, one per pointer. A listing is checked
 * against a oneOf (connected or content), which reports the mismatches of
 * both branches; only the branch its `kind` names is kept.
 */
export function schemaProblems(v: ValidateFunction, value: unknown, file: string, base = ''): Problem[] {
  if (v(value)) return [];
  let errors: ErrorObject[] = v.errors ?? [];
  const kind = value && typeof value === 'object' ? (value as { kind?: unknown }).kind : undefined;
  if (v === validators.listing && (kind === 'connected' || kind === 'content')) {
    const branch = kind === 'connected' ? '/oneOf/0/' : '/oneOf/1/';
    const kept = errors.filter((e) => e.schemaPath.includes(branch));
    if (kept.length > 0) errors = kept;
  }
  const seen = new Set<string>();
  const out: Problem[] = [];
  for (const e of errors) {
    if (e.keyword === 'oneOf' && errors.length > 1) continue;
    const extra = e.keyword === 'additionalProperties' ? ` (${(e.params as { additionalProperty: string }).additionalProperty})` : '';
    const message = `${e.message ?? 'is not valid'}${extra}`;
    const key = `${e.instancePath}|${message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ file, pointer: `${base}${e.instancePath}`, message });
  }
  return out;
}
