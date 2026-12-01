import { MAX_PACK_SETS, isDay, type Problem } from './rules.ts';
import { schemaProblems, validators } from './schemas.ts';

/*
 * What an instance checks in a content pack past the rule-set JSON Schema: a
 * port of `checkRuleSetFile` (lib/content/check.ts in dfrdn/lumilex), which
 * `parseContentPack` (lib/apps/catalog-content.ts) runs on every set when a
 * pack is added. A pack that breaks one is refused with content_invalid on
 * every instance, so the build refuses it first. test/instance.test.ts runs
 * the instance's own parser over every pack the fixture catalog pins, and
 * over one broken pack per rule, so the two cannot drift apart unseen.
 *
 * One rule is stricter than the instance's: a pack may not carry
 * `carriedOverFrom`, which marks only the sets built into Lumilex itself.
 */

/** The longest period a deadline may run, in days. */
export const MAX_DAYS = 3650;

const TAG = /<\/?[a-z!?][^>]*>?/i;
const TODO = /\bTODO\b/;

/** Today in Manila, YYYY-MM-DD: the day an instance holds a check's date against. */
export function manilaDay(now: Date): string {
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Manila', year: 'numeric', month: '2-digit', day: '2-digit' }).format(now);
}

interface Deadline {
  id: string;
  label: string;
  legalBasis: string;
  daysFromTrigger: number;
  dependsOn?: string;
  entityType: 'deliverable' | 'hearing';
  hearingType?: string;
  isReglementary: boolean;
  notes?: string;
}

interface RuleSet {
  id: string;
  name: string;
  triggerEventLabel: string;
  applicableMatterTypes: string[];
  sources: { instrument: string; title: string }[];
  contributors: { name: string }[];
  checkedBy: { name: string; on: string }[];
  carriedOverFrom?: string;
  deadlines: Deadline[];
}

/** The deadlines that run from each other in a circle, as [a, b, a], or null. */
export function findCycle(deadlines: readonly { id: string; dependsOn?: string }[]): string[] | null {
  const parent = new Map(deadlines.map((d) => [d.id, d.dependsOn]));
  for (const start of parent.keys()) {
    const seen: string[] = [];
    let at: string | undefined = start;
    while (at !== undefined && parent.has(at)) {
      const i = seen.indexOf(at);
      if (i >= 0) return [...seen.slice(i), at];
      seen.push(at);
      at = parent.get(at);
    }
  }
  return null;
}

/** Every string anywhere in the set still marked TODO. */
function todoPointers(value: unknown, path = ''): string[] {
  if (typeof value === 'string') return TODO.test(value) ? [path] : [];
  if (Array.isArray(value)) return value.flatMap((v, i) => todoPointers(v, `${path}/${i}`));
  if (value && typeof value === 'object') return Object.entries(value).flatMap(([k, v]) => todoPointers(v, `${path}/${k.replace(/~/g, '~0').replace(/\//g, '~1')}`));
  return [];
}

/** The plain-text fields of a set (Lumilex's `plain()`), each with its pointer. */
function plainFields(r: RuleSet): [string, string][] {
  return [
    ['/name', r.name],
    ['/triggerEventLabel', r.triggerEventLabel],
    ...r.applicableMatterTypes.map((t, i): [string, string] => [`/applicableMatterTypes/${i}`, t]),
    ...r.sources.flatMap((s, i): [string, string][] => [[`/sources/${i}/instrument`, s.instrument], [`/sources/${i}/title`, s.title]]),
    ...r.contributors.map((c, i): [string, string] => [`/contributors/${i}/name`, c.name]),
    ...r.checkedBy.map((c, i): [string, string] => [`/checkedBy/${i}/name`, c.name]),
    ...r.deadlines.flatMap((d, i) => {
      const here = `/deadlines/${i}`;
      const out: [string, string][] = [[`${here}/label`, d.label], [`${here}/legalBasis`, d.legalBasis]];
      if (d.hearingType !== undefined) out.push([`${here}/hearingType`, d.hearingType]);
      if (d.notes !== undefined) out.push([`${here}/notes`, d.notes]);
      return out;
    }),
  ];
}

/** One rule set, already admitted by the schema: what `checkRuleSetFile` and this repository add. */
function ruleSetProblems(r: RuleSet, today: string): { pointer: string; message: string }[] {
  const out: { pointer: string; message: string }[] = [];
  const at = (pointer: string, message: string) => out.push({ pointer, message });

  for (const [pointer, value] of plainFields(r)) if (TAG.test(value)) at(pointer, 'must be plain text, without HTML tags');
  for (const pointer of todoPointers(r)) at(pointer, 'is still a TODO; settle it against the source');

  if (r.sources.length === 0) at('/sources', 'names no source');
  if (r.checkedBy.length === 0) at('/checkedBy', 'names nobody who checked it against a source');
  if (r.carriedOverFrom !== undefined) at('/carriedOverFrom', 'marks a set built into Lumilex, which a pack may not');
  r.checkedBy.forEach((c, i) => {
    if (!isDay(c.on)) at(`/checkedBy/${i}/on`, `${c.on} is not a date`);
    else if (c.on > today) at(`/checkedBy/${i}/on`, `is ${c.on}, after today in Manila (${today}); record the day the check was made`);
  });

  const ids = r.deadlines.map((d) => d.id);
  const seen = new Set<string>();
  r.deadlines.forEach((d, i) => {
    const here = `/deadlines/${i}`;
    if (seen.has(d.id)) at(`${here}/id`, `"${d.id}" is used by another deadline in this rule set`);
    seen.add(d.id);
    if (d.daysFromTrigger < 1 || d.daysFromTrigger > MAX_DAYS) at(`${here}/daysFromTrigger`, `is ${d.daysFromTrigger}; a period must be between 1 and ${MAX_DAYS} days`);
    if (d.entityType === 'hearing' && !d.hearingType?.trim()) at(`${here}/hearingType`, 'a hearing needs its type, such as "Initial Hearing"');
    if (d.isReglementary && !d.legalBasis.trim()) at(`${here}/legalBasis`, 'a reglementary deadline needs the rule that sets it');
    if (d.dependsOn !== undefined) {
      if (d.dependsOn === d.id) at(`${here}/dependsOn`, 'a deadline cannot run from itself');
      else if (!ids.includes(d.dependsOn)) at(`${here}/dependsOn`, `"${d.dependsOn}" is not a deadline in this rule set`);
    }
  });
  const cycle = findCycle(r.deadlines.filter((d) => d.dependsOn !== d.id));
  if (cycle) {
    at('/deadlines', `these deadlines run from each other in a circle: ${cycle.join(' → ')}`);
  } else {
    r.deadlines.forEach((d, i) => {
      const from = d.dependsOn ? ids.indexOf(d.dependsOn) : -1;
      if (from > i) at(`/deadlines/${i}/dependsOn`, `"${d.dependsOn}" comes later in the list; put the deadline it runs from first`);
    });
  }
  return out;
}

/**
 * A content pack, parsed: a JSON array of 1 to 50 rule sets, each valid by
 * the schema and by every rule an instance adds. `today` is the build's day in
 * Manila (`manilaDay`).
 */
export function packValueProblems(value: unknown, file: string, today: string, at = '/content/url'): Problem[] {
  if (!Array.isArray(value)) return [{ file, pointer: at, message: 'the pack must be a JSON array of rule sets' }];
  if (value.length === 0 || value.length > MAX_PACK_SETS) return [{ file, pointer: at, message: `the pack must hold 1 to ${MAX_PACK_SETS} rule sets` }];
  const out: Problem[] = [];
  const ids = new Set<string>();
  value.forEach((set, i) => {
    const where = `${file} → pack/${i}`;
    const found = schemaProblems(validators.ruleSet, set, where);
    out.push(...found);
    if (found.length > 0) return;
    const r = set as RuleSet;
    if (ids.has(r.id)) out.push({ file: where, pointer: '/id', message: `${r.id} is in the pack twice` });
    ids.add(r.id);
    for (const p of ruleSetProblems(r, today)) out.push({ file: where, ...p });
  });
  return out;
}
