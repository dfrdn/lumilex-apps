import { MAX_CATALOG_BYTES } from './rules.ts';

/*
 * A publisher proves it controls the domain it claims in one of two ways,
 * each carrying the same token, `lumilex-publisher=<publisher id>`:
 *
 *   well-known  https://<domain>/.well-known/lumilex-publisher.txt holds the
 *               token on a line of its own
 *   dns         a TXT record at _lumilex-publisher.<domain> holds the token
 *
 * The token names the publisher id, so one domain's proof cannot be borrowed
 * by another publisher file. The proof is checked at every build: a domain
 * that stops proving it loses `verified_domain` (and with it every Verified
 * mark on its apps) at the next weekly signing.
 */

export const WELL_KNOWN_PATH = '/.well-known/lumilex-publisher.txt';
export const DNS_LABEL = '_lumilex-publisher';
const MAX_WELL_KNOWN_BYTES = 4 * 1024;

export interface ProofNetwork {
  fetchBytes(url: string, maxBytes: number): Promise<Uint8Array>;
  resolveTxt(name: string): Promise<string[][]>;
}

export type ProofMethod = 'well-known' | 'dns';

export function proofToken(publisherId: string): string {
  return `lumilex-publisher=${publisherId}`;
}

export function proofLocation(domain: string, method: ProofMethod): string {
  return method === 'dns' ? `TXT ${DNS_LABEL}.${domain}` : `https://${domain}${WELL_KNOWN_PATH}`;
}

/** Null when the proof holds, else why it does not. */
export async function checkProof(publisherId: string, domain: string, method: ProofMethod, net: ProofNetwork): Promise<string | null> {
  const token = proofToken(publisherId);
  if (method === 'dns') {
    let records: string[][];
    try {
      records = await net.resolveTxt(`${DNS_LABEL}.${domain}`);
    } catch (e) {
      return `no TXT record at ${DNS_LABEL}.${domain} (${(e as { code?: string }).code ?? (e as Error).message})`;
    }
    return records.some((chunks) => chunks.join('').trim() === token)
      ? null
      : `no TXT record at ${DNS_LABEL}.${domain} reads ${token}`;
  }
  let bytes: Uint8Array;
  try {
    bytes = await net.fetchBytes(`https://${domain}${WELL_KNOWN_PATH}`, Math.min(MAX_WELL_KNOWN_BYTES, MAX_CATALOG_BYTES));
  } catch (e) {
    return `https://${domain}${WELL_KNOWN_PATH} ${(e as Error).message}`;
  }
  const lines = Buffer.from(bytes).toString('utf8').split(/\r?\n/).map((l) => l.trim());
  return lines.includes(token) ? null : `https://${domain}${WELL_KNOWN_PATH} has no line reading ${token}`;
}
