/*
 * Run by rules.test.ts in a child process under another locale: builds a
 * catalog whose ids sort differently by locale and prints its sha256 and ids.
 */
import { assemble, sha256Hex } from '../../src/build.ts';
import { NOW, fakeNetwork } from '../helpers.ts';
import { localeSources } from '../locale-sources.ts';

const r = await assemble(localeSources(), { now: NOW, network: fakeNetwork() });
if (r.problems.length > 0) throw new Error(JSON.stringify(r.problems));
console.log(JSON.stringify({ sha256: sha256Hex(r.bytes!), ids: r.catalog!.apps.map((a) => a.id) }));
