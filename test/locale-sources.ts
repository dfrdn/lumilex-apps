import type { Sources } from '../src/build.ts';
import { fixtureSources } from './helpers.ts';

/** Ids that sort differently under en_US, et_EE (z before t), lt_LT (y before j) and da_DK (aa last). */
export const LOCALE_IDS = ['example.lawyer.z', 'example.lawyer.y', 'example.lawyer.t', 'example.lawyer.s', 'example.lawyer.j', 'example.lawyer.i', 'example.lawyer.ab', 'example.lawyer.aa'];

/** The fixture sources with the pack listed again under each of LOCALE_IDS, and no reviews. */
export function localeSources(): Sources {
  const s = fixtureSources();
  const pack = s.apps.find((a) => (a.data as { kind: string }).kind === 'content')!.data as Record<string, unknown>;
  const { verified: _verified, ...bare } = pack;
  s.apps = [
    ...s.apps.filter((a) => a.data !== pack),
    ...LOCALE_IDS.map((id) => ({ file: `apps/${id}.json`, data: { ...structuredClone(bare), id } })),
  ];
  return s;
}
