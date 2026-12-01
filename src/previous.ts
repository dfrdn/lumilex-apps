import { MAX_CATALOG_BYTES } from './rules.ts';
import { signatureVerifies, type PinnedKey } from './sign.ts';

/*
 * The sequence of the catalog published now, so the next one is above it. It
 * is taken only from a catalog whose signature verifies with a key keys.json
 * lists: anyone who could serve other bytes at the published address (a DNS
 * or Pages takeover) could otherwise push the sequence to its maximum and stop
 * every later signing, or ratchet instances upward for good.
 */

/** How far ahead of the clock a verified sequence may be (a day, in seconds) before the build refuses it. */
export const SEQUENCE_SLACK_SECONDS = 86_400;

export type PreviousSequence =
  | { ok: true; sequence?: number; message: string }
  | { ok: false; message: string };

export async function readPreviousSequence(
  url: string,
  opts: { pinned: readonly PinnedKey[]; now: Date; fetchBytes: (url: string, maxBytes: number) => Promise<Uint8Array> },
): Promise<PreviousSequence> {
  const fallback = (why: string): PreviousSequence => ({ ok: true, message: `${why}; the new sequence is the current time in seconds` });
  let bytes: Uint8Array;
  let sig: Uint8Array;
  try {
    [bytes, sig] = await Promise.all([opts.fetchBytes(url, MAX_CATALOG_BYTES), opts.fetchBytes(`${url}.sig`, 4 * 1024)]);
  } catch (e) {
    return fallback(`could not read ${url} and its .sig (${(e as Error).message})`);
  }
  if (!signatureVerifies(bytes, Buffer.from(sig).toString('utf8'), opts.pinned)) {
    return fallback(`warning: ${url} does not verify with a key keys.json lists, so its sequence is not used`);
  }
  let seq: unknown;
  try {
    seq = (JSON.parse(Buffer.from(bytes).toString('utf8')) as { sequence?: unknown }).sequence;
  } catch {
    return fallback(`${url} is not JSON`);
  }
  if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) return fallback(`${url} has no sequence`);
  const limit = Math.floor(opts.now.getTime() / 1000) + SEQUENCE_SLACK_SECONDS;
  if (seq > limit) {
    return { ok: false, message: `the published catalog verifies but its sequence ${seq} is more than a day ahead of the clock (${limit}): refusing to build above it. Find out how it was signed before anything else is.` };
  }
  return { ok: true, sequence: seq, message: `the catalog published now has sequence ${seq}` };
}
