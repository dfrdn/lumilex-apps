# Lumilex catalog

The signed list of connected apps and content packs that a [Lumilex](https://github.com/dfrdn/lumilex) instance can trust. A connected app is software from outside a firm that a firm's partner lets read or act in its Lumilex; a content pack is a set of deadline rule sets someone maintains and has checked against a source.

Published at:

- `https://apps.lumilex.co/catalog.json` — the catalog, in the format [`lumilex.catalog/1`](https://github.com/dfrdn/lumilex/blob/main/docs/developers/catalog.md)
- `https://apps.lumilex.co/catalog.json.sig` — `{ "kid", "sig" }`, an Ed25519 signature over the exact bytes of `catalog.json`
- `https://apps.lumilex.co/keys.json` — the public keys it is signed with (also in [keys.json](keys.json) here)

The repository starts empty: no publishers, no listings.

## For instance operators

On `/platform/apps`, **Use the Lumilex catalog** fills in the address. You then pin the signing key: paste the `kid` and public key below. **Check the key here, in this repository's history, not only on the page you copied it from.** Whoever holds the matching private key decides what the firms on your instance may install from this catalog.

An instance keeps a catalog only when its signature verifies with a key you pinned, its `sequence` is higher than the last one it accepted, it is not issued in the future, and it expires in the future but no more than 14 days away. A refused catalog leaves the last good copy in place.

Trusting a catalog is optional. A firm still decides what to install, and its partner reads and approves what each app may see.

### The signing key

| kid | Ed25519 public key (SubjectPublicKeyInfo, base64) |
|---|---|
| *(not generated yet)* | *(not generated yet)* |

Until a key is listed here and in [keys.json](keys.json), nothing is signed and nothing is published.

**Rotation.** A new key is added to `keys.json` and this table first, operators are told to pin it beside the old one, and only after that is anything signed with it. The old key is then removed and operators are told they can unpin it. A catalog is never signed with a key that `keys.json` does not list: the build refuses.

### Re-signing

The catalog is rebuilt, re-checked and re-signed on every merge to `main` and every Monday. Each signing sets `expires_at` seven days ahead and `sequence` to the current time in seconds (always above the published one), so the catalog an instance holds is never more than a week old. If re-signing stops, instances stop offering this catalog within seven days. Installed apps keep running; only discovery and revocation pause.

### Revocation

A version that breaks what it disclosed, or what the review checklist requires, is added to [revoked.json](revoked.json) — one version, several, or `"*"` for all — and the next signing publishes it. Each instance reads the catalog daily. A revoked version can no longer be installed, and where the operator lets revocations suspend (the default), every firm's installed copy is suspended on the next daily run: its tokens are refused and the firm's partners are told. A revoked content pack (`"*"`) can no longer be added.

## Setting it up (maintainers)

Nothing is published until these are done, in this order:

1. **Make the key, on your own machine.** `npm run keygen -- 2026-1` writes the private key to `~/.lumilex-catalog/2026-1.pem` and prints the public half. Keep the private key off this repository and out of chat; store it in your password manager.
2. **List the public half.** Add it to [keys.json](keys.json) and the table above, and merge that.
3. **Add two repository secrets** (Settings → Secrets and variables → Actions): `CATALOG_KID` = `2026-1`, and `CATALOG_SIGNING_KEY` = the contents of the `.pem` file.
4. **Turn on GitHub Pages** with the source set to GitHub Actions, and point DNS for `apps.lumilex.co` at GitHub Pages (a `CNAME` record to `dfrdn.github.io`). Each build writes the `CNAME` file for you.
5. **Wait for the catalog code to be released in Lumilex.** CI verifies every catalog with Lumilex's own code from `dfrdn/lumilex`, and the public repository carries it from the release that includes the apps platform. Until then the checks fail on purpose, and nothing is signed. To test against another ref, set the repository variable `LUMILEX_REF`.

Then run **Publish** by hand once (Actions → Publish → Run workflow), and check that `https://apps.lumilex.co/catalog.json.sig` verifies with the listed key.

## For publishers

[CONTRIBUTING.md](CONTRIBUTING.md) says how to add yourself and a listing by pull request, how to prove your domain, and how pinning works. [REVIEW.md](REVIEW.md) is the checklist a maintainer follows before a listing shows **Verified**. The formats are documented in Lumilex: [the catalog](https://github.com/dfrdn/lumilex/blob/main/docs/developers/catalog.md), [the manifest](https://github.com/dfrdn/lumilex/blob/main/docs/developers/manifest.md).

## What the build does

```sh
npm ci
npm run check                 # every check, writes nothing
npm run build -- --out dist   # writes dist/catalog.json
npm test
```

- **Assemble.** Reads `publishers/`, `apps/` and `revoked.json`, and holds each to the catalog's JSON Schema ([schemas/catalog.v1.json](schemas/catalog.v1.json), copied from Lumilex) and to the rules an instance applies that a schema cannot: every listing's publisher exists, an app's id begins with its publisher's domain reversed, a connected app's id is its manifest host reversed and one name, `install_url` is on the app's host, ids are unique and not reserved, unknown fields are refused.
- **Pins.** Fetches every `manifest_url` and content `url` (https only, 15 s, no redirects, 64 KB for a manifest and 512 KB for a pack) and fails when the sha256 of what is served differs from the listing's. It never re-pins: `npm run pin -- <id> --write` does, for a maintainer to review. Each manifest is checked against Lumilex's manifest schema and must carry the listing's id and version; each pack must be rule sets that name who checked them.
- **Proofs.** Checks each publisher's domain proof. A failed proof leaves out `verified_domain` and the `verified` blocks of that publisher's apps, and says so.
- **Emit.** Writes `catalog.json` with `issued_at` now, `expires_at` seven days on, `sequence` the current Unix time in seconds, publishers, listings and revocations in id order and every object's keys in a fixed order.
- **Sign** (`--sign`, or `npm run sign -- dist/catalog.json`). Ed25519 over the exact bytes, with the PKCS#8 private key in `CATALOG_SIGNING_KEY` (PEM, or base64) as `CATALOG_KID`. It checks the catalog again first and refuses one that fails any check, an expiry more than 14 days out, or a kid `keys.json` does not list; it then verifies the signature with the listed public key before writing `catalog.json.sig`.
- **Key.** `npm run keygen -- <kid>` writes a new private key to `~/.lumilex-catalog/<kid>.pem` (or `--out <path>`, never inside this repository) and prints the public half to add to `keys.json`.

`npm test` builds and signs a fixture catalog and verifies it with Lumilex's own `lib/apps/catalog-verify.ts`, then checks that the instance refuses it with a byte changed, an unpinned kid, an older sequence, an expiry more than 14 days away and an id that breaks the prefix rule. It needs a Lumilex checkout: `LUMILEX_SRC=<path> npm test` (by default `../lumilex`). Without one those tests are skipped and say so; CI sets `REQUIRE_INSTANCE=1` so they cannot be.

## License

Copyright © 2026 dfrdn.

Free software under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`). It comes with no warranty. A listing describes an app; it does not make the app part of this repository, and the app is licensed however its publisher chooses.
