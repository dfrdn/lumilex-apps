import { urlHost } from './rules.ts';

/*
 * Every address the build reads — a manifest, a content pack, a publisher's
 * well-known file — is fetched the same way: https on a host name only, no
 * redirect followed, a deadline, and a cap on the bytes read. A listing pins
 * the exact bytes at an address, so an address that redirects is refused
 * rather than followed: list the final address instead.
 */

export type FetchImpl = (url: string, init: RequestInit) => Promise<Response>;

export interface FetchOptions {
  maxBytes: number;
  timeoutMs?: number;
  fetchImpl?: FetchImpl;
}

export class FetchRefused extends Error {}

export const DEFAULT_TIMEOUT_MS = 15_000;

export async function safeFetch(url: string, opts: FetchOptions): Promise<Uint8Array> {
  if (!urlHost(url)) throw new FetchRefused('only https addresses on a host name, with no port or credentials, are fetched');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  try {
    let res: Response;
    try {
      res = await (opts.fetchImpl ?? fetch)(url, {
        redirect: 'manual',
        signal: controller.signal,
        headers: { accept: 'application/json, text/plain;q=0.9, */*;q=0.1', 'user-agent': 'lumilex-apps-catalog-build' },
      });
    } catch (e) {
      if (controller.signal.aborted) throw new FetchRefused(`no answer within ${(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS) / 1000}s`);
      throw new FetchRefused(`could not be fetched: ${(e as Error).message}`);
    }
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      await res.body?.cancel().catch(() => {});
      const to = res.headers.get('location');
      throw new FetchRefused(`redirects${to ? ` to ${to}` : ''}; redirects are not followed, so list the final address`);
    }
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      throw new FetchRefused(`answered ${res.status}, not 200`);
    }
    const declared = Number(res.headers.get('content-length'));
    if (Number.isFinite(declared) && declared > opts.maxBytes) {
      await res.body?.cancel().catch(() => {});
      throw new FetchRefused(`is ${declared} bytes, more than the ${opts.maxBytes} allowed`);
    }
    if (!res.body) return new Uint8Array();
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      let step: ReadableStreamReadResult<Uint8Array>;
      try {
        step = await reader.read();
      } catch (e) {
        if (controller.signal.aborted) throw new FetchRefused(`no complete answer within ${(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS) / 1000}s`);
        throw new FetchRefused(`could not be read: ${(e as Error).message}`);
      }
      if (step.done) break;
      total += step.value.byteLength;
      if (total > opts.maxBytes) {
        await reader.cancel().catch(() => {});
        throw new FetchRefused(`is more than the ${opts.maxBytes} bytes allowed`);
      }
      chunks.push(step.value);
    }
    const out = new Uint8Array(total);
    let at = 0;
    for (const c of chunks) {
      out.set(c, at);
      at += c.byteLength;
    }
    return out;
  } finally {
    clearTimeout(timer);
  }
}
