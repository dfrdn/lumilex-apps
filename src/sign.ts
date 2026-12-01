import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { checkCatalogBytes } from './build.ts';
import type { Problem } from './rules.ts';

/*
 * Signing, in the shape Lumilex's own scripts/catalog-sign.ts writes and every
 * instance reads: catalog.json.sig is `{ "kid", "sig" }`, the signature
 * Ed25519 over the exact bytes of catalog.json, in base64. The private key is
 * PKCS#8 (the PEM catalog-sign.ts keygen writes, or the same as base64); the
 * public half an operator pins is SubjectPublicKeyInfo DER, base64.
 *
 * keys.json lists the public keys this catalog publishes for operators to pin.
 * A catalog is signed only with a key listed there, and the signature is
 * verified with the listed public key before it is written, so what is served
 * always verifies with what is published.
 */

export const KID = /^[A-Za-z0-9._-]{1,64}$/;

export interface PinnedKey {
  kid: string;
  ed25519_spki_b64: string;
}

export function publicKeyB64(key: KeyObject): string {
  return createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('base64');
}

export function generateKey(): { privatePem: string; publicSpkiB64: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    privatePem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
    publicSpkiB64: publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
  };
}

/** The Ed25519 private key in CATALOG_SIGNING_KEY: a PKCS#8 PEM, that PEM in base64, or PKCS#8 DER in base64. */
export function loadSigningKey(value: string): KeyObject {
  const text = value.trim();
  if (!text) throw new Error('CATALOG_SIGNING_KEY is empty');
  let key: KeyObject;
  try {
    if (text.includes('-----BEGIN')) {
      key = createPrivateKey(text);
    } else {
      const raw = Buffer.from(text, 'base64');
      const asText = raw.toString('utf8');
      key = asText.includes('-----BEGIN') ? createPrivateKey(asText) : createPrivateKey({ key: raw, format: 'der', type: 'pkcs8' });
    }
  } catch {
    throw new Error('CATALOG_SIGNING_KEY is not a PKCS#8 private key (PEM, or base64)');
  }
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('CATALOG_SIGNING_KEY is not an Ed25519 key');
  return key;
}

export function readKeysFile(path: string): PinnedKey[] {
  const raw = JSON.parse(readFileSync(path, 'utf8')) as unknown;
  const keys = (raw as { keys?: unknown })?.keys;
  if (!Array.isArray(keys) || keys.length > 5 || Object.keys(raw as object).some((k) => k !== 'keys' && k !== '$comment')) {
    throw new Error(`${path} must be { "keys": [ { "kid", "ed25519_spki_b64" } ] }, with at most five keys`);
  }
  const seen = new Set<string>();
  for (const k of keys as PinnedKey[]) {
    if (!k || typeof k !== 'object' || Object.keys(k).sort().join() !== 'ed25519_spki_b64,kid' || !KID.test(k.kid) || typeof k.ed25519_spki_b64 !== 'string') {
      throw new Error(`${path}: each key is { "kid", "ed25519_spki_b64" }, the kid letters, digits, dot, dash or underscore`);
    }
    if (seen.has(k.kid)) throw new Error(`${path}: kid ${k.kid} is listed twice`);
    seen.add(k.kid);
    try {
      const pub = createPublicKey({ key: Buffer.from(k.ed25519_spki_b64, 'base64'), format: 'der', type: 'spki' });
      if (pub.asymmetricKeyType !== 'ed25519') throw new Error();
    } catch {
      throw new Error(`${path}: the key ${k.kid} is not an Ed25519 public key (SubjectPublicKeyInfo, base64)`);
    }
  }
  return keys as PinnedKey[];
}

export type SignResult = { ok: true; signatureFile: string } | { ok: false; problems: Problem[] };

/**
 * Sign the exact bytes of a catalog, refusing one that fails any check an
 * instance runs (schema, cross-listing rules, a lifetime of at most 14 days),
 * a kid that keys.json does not list, or a key that is not the one listed.
 */
export function signCatalog(bytes: Uint8Array, key: KeyObject, kid: string, pinned: readonly PinnedKey[], now: Date): SignResult {
  const at = (message: string): SignResult => ({ ok: false, problems: [{ file: 'catalog.json.sig', pointer: '', message }] });
  if (!KID.test(kid)) return at('CATALOG_KID must be letters, digits, dot, dash or underscore, at most 64');
  const checked = checkCatalogBytes(bytes, now);
  if (checked.problems.length > 0) return { ok: false, problems: checked.problems };
  const listed = pinned.find((k) => k.kid === kid);
  if (!listed) return at(`kid ${kid} is not in keys.json: publish the public key there first, so operators can pin it before anything is signed with it`);
  if (publicKeyB64(key) !== listed.ed25519_spki_b64) return at(`CATALOG_SIGNING_KEY is not the key keys.json lists as ${kid}`);
  const sig = sign(null, Buffer.from(bytes), key);
  const pub = createPublicKey({ key: Buffer.from(listed.ed25519_spki_b64, 'base64'), format: 'der', type: 'spki' });
  if (!verify(null, Buffer.from(bytes), pub, sig)) return at('the signature does not verify with the listed key');
  return { ok: true, signatureFile: JSON.stringify({ kid, sig: sig.toString('base64') }) };
}

/** Whether a catalog.json.sig verifies the exact bytes with a key keys.json lists. */
export function signatureVerifies(bytes: Uint8Array, signatureFile: string, pinned: readonly PinnedKey[]): boolean {
  let parsed: { kid?: unknown; sig?: unknown };
  try {
    parsed = JSON.parse(signatureFile) as { kid?: unknown; sig?: unknown };
  } catch {
    return false;
  }
  if (!parsed || typeof parsed.kid !== 'string' || typeof parsed.sig !== 'string') return false;
  const listed = pinned.find((k) => k.kid === parsed.kid);
  if (!listed) return false;
  try {
    const pub = createPublicKey({ key: Buffer.from(listed.ed25519_spki_b64, 'base64'), format: 'der', type: 'spki' });
    return verify(null, Buffer.from(bytes), pub, Buffer.from(parsed.sig, 'base64'));
  } catch {
    return false;
  }
}
