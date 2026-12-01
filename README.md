# Lumilex catalog

The signed list of connected apps and content packs that a [Lumilex](https://github.com/dfrdn/lumilex) instance can trust. A connected app is software from outside a firm that a firm's partner lets read or act in its Lumilex; a content pack is a set of deadline rule sets someone maintains and has checked against a source.

Published at:

- `https://apps.lumilex.co/catalog.json` — the catalog, in the format [`lumilex.catalog/1`](https://github.com/dfrdn/lumilex/blob/main/docs/developers/catalog.md)
- `https://apps.lumilex.co/catalog.json.sig` — `{ "kid", "sig" }`, an Ed25519 signature over the exact bytes of `catalog.json`
- `https://apps.lumilex.co/keys.json` — the public keys it is signed with (also in [keys.json](keys.json) here)

The repository starts empty: no publishers, no listings.

> **Not released yet.** The catalog support in Lumilex (the Catalogs section of `/platform/apps`, and the format and manifest documents linked here) ships in the Lumilex release that includes the apps platform. Until that release, those links and that page do not exist.

## For instance operators

On `/platform/apps`, **Use the Lumilex catalog** fills in the address. You then pin the signing key: paste the `kid` and public key below. **Check the key here, in this repository's history, not only on the page you copied it from.** Whoever holds the matching private key decides what the firms on your instance may install from this catalog.

An instance keeps a catalog only when its signature verifies with a key you pinned, its `sequence` is higher than the last one it accepted, it is not issued in the future, and it expires in the future but no more than 14 days away. A refused catalog leaves the last good copy in place, but only until that copy expires: an expired catalog is no longer offered.

Trusting a catalog is optional. A firm still decides what to install, and its partner reads and approves what each app may see.

### The signing key

| kid | Ed25519 public key (SubjectPublicKeyInfo, base64) |
|---|---|
| *(not generated yet)* | *(not generated yet)* |

Until a key is listed here and in [keys.json](keys.json), nothing is signed and nothing is published.

**Rotation.** A new key is added to `keys.json` and this table first, operators are told to pin it beside the old one, and only after that is anything signed with it. The old key is then removed and operators are told they can unpin it. A catalog is never signed with a key that `keys.json` does not list: the build refuses.

### Re-signing

The catalog is rebuilt, re-checked and re-signed on every merge to `main` and every day (03:17 UTC). Each signing sets `expires_at` ten days ahead and `sequence` to the current time in seconds (always above the published one). Instances refresh once a day, so the catalog an instance holds is at most about two days old, and a few late or failed runs do not expire it. If re-signing stops, instances stop offering this catalog within ten days. Installed apps keep running; only discovery and revocation pause.

A listing whose pinned address stops answering, or starts serving other bytes, is left out of the next signing with a note in the run's log, instead of stopping the whole catalog from being re-signed. It comes back at the first signing after its address checks out again. (A pull request's check still fails on it.)

**GitHub turns off a public repository's scheduled workflows after 60 days with no activity in the repository.** If that happens, re-enable **Publish** under Actions, or run it by hand. Watch for a failed or missing daily run, for example with GitHub's Actions failure notifications: once runs stop, the catalog every instance holds is at most ten days from expiring.

### Revocation

A version that breaks what it disclosed, or what the review checklist requires, is added to [revoked.json](revoked.json) — one version, several, or `"*"` for all — and the next signing publishes it. Each instance reads the catalog daily. A revoked version can no longer be installed, and where the operator lets revocations suspend (the default), every firm's installed copy is suspended on the next daily run: its tokens are refused and the firm's partners are told. A revoked content pack (`"*"`) can no longer be added.

## Setting it up (maintainers)

Nothing is published until these are done, in this order:

1. **Make the key, on your own machine.** `npm run keygen -- 2026-1` writes the private key to `~/.lumilex-catalog/2026-1.pem` and prints the public half. Keep the private key off this repository and out of chat; store it in your password manager.
2. **List the public half.** Add it to [keys.json](keys.json) and the table above, and merge that.
3. **Make the signing environment and its two secrets.** Under Settings → Environments, create `catalog-signing`; set its deployment branches to selected branches, allowing `main` only, and optionally require a reviewer. Add two **environment** secrets to it (not repository secrets): `CATALOG_KID` = `2026-1`, and `CATALOG_SIGNING_KEY` = the contents of the `.pem` file. Publish's signing job runs in that environment and only on `main`, so a run started by hand on another branch cannot sign it, and no workflow on another branch can read the key. If the key was ever stored as a repository secret, delete that.
4. **Turn on GitHub Pages and its custom domain.** Under Settings → Pages, set the source to GitHub Actions. Add a DNS `CNAME` record for `apps.lumilex.co` pointing to `dfrdn.github.io`. In Settings → Pages → Custom domain, enter `apps.lumilex.co` and save: a site deployed by a workflow ignores any `CNAME` file, so this setting is what serves it there (the `CNAME` file the build writes is only a record). When the certificate is issued, tick **Enforce HTTPS**: an instance fetches the catalog over https only. Optionally verify `lumilex.co` for the account, so nobody else can claim the subdomain.
5. **Turn on private vulnerability reporting** (Settings → Code security and analysis), so the private security advisory route in [CONTRIBUTING.md](CONTRIBUTING.md) works.
6. **Turn on notifications for failed workflow runs** (your GitHub notification settings, Actions), so a stopped re-signing is seen before the catalog expires.
7. **Wait for the catalog code to be released in Lumilex.** CI verifies every catalog with Lumilex's own code from `dfrdn/lumilex`, the public repository, and that code reaches it in the release that includes the apps platform. Until then the checks fail on purpose, and nothing is signed. The repository variable `LUMILEX_REF` names a branch or tag of `dfrdn/lumilex` to check against: until a release there carries the catalog code, no ref does. After it, set `LUMILEX_REF` to that release's tag, so a later change on Lumilex's `main` cannot break signing without warning.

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

- **Assemble.** Reads `publishers/`, `apps/` and `revoked.json`, and holds each to the catalog's JSON Schema ([schemas/catalog.v1.json](schemas/catalog.v1.json), copied from Lumilex) and to the rules an instance applies that a schema cannot: every listing's publisher exists, an app's id begins with its publisher's domain reversed, a connected app's id is its manifest host reversed and one name, `install_url` is on the app's host, ids are unique and not reserved, unknown fields are refused. Stricter than an instance: a content pack is served from its publisher's domain or a host under it, a review is dated no later than the build, and a content pack is revoked only with `"*"` (it has no versions).
- **Pins.** Fetches every `manifest_url` and content `url` (https only, 15 s, no redirects, 64 KB for a manifest and 512 KB for a pack) and fails when the sha256 of what is served differs from the listing's. It never re-pins: `npm run pin -- <id> --write` does, for a maintainer to review. Each manifest must carry the listing's id and version and pass every check an instance makes when it installs the app ([src/manifest.ts](src/manifest.ts)): its schema, redirect, panel and webhook addresses on its own host and on the internet, its scopes, events, principal and disclosures, and its icon. Each pack must pass every check an instance makes when it adds one ([src/pack.ts](src/pack.ts)): rule sets that name their sources and who checked them, on a day not after today, with plain text, sound periods and deadlines that run from each other in order.
- **Proofs.** Checks each publisher's domain proof. A failed proof leaves out `verified_domain` and the `verified` blocks of that publisher's apps, and says so.
- **Emit.** Writes `catalog.json` with `issued_at` now, `expires_at` ten days on, `sequence` the current Unix time in seconds, or one above the published catalog's sequence if that is higher (`--previous-url`; the published sequence is used only when its signature verifies with a key in `keys.json`, and the build refuses one more than a day ahead of the clock), publishers, listings and revocations in code-point id order and every object's keys in a fixed order, so the same sources give the same bytes on any machine.
- **Sign** (`--sign`, or `npm run sign -- dist/catalog.json`). Ed25519 over the exact bytes, with the PKCS#8 private key in `CATALOG_SIGNING_KEY` (PEM, or base64) as `CATALOG_KID`. It first runs every check an instance runs on a catalog (schema, cross-listing rules, an expiry at most 14 days out) and refuses a catalog that fails one, or a kid `keys.json` does not list; it then verifies the signature with the listed public key before writing `catalog.json.sig`. Digests and proofs are checked by `build`, not by `sign`, so sign what `build` just wrote.
- **Key.** `npm run keygen -- <kid>` writes a new private key to `~/.lumilex-catalog/<kid>.pem` (or `--out <path>`, never inside this repository or any other git work tree, symlinks resolved) and prints the public half to add to `keys.json`.

Pull requests also run `npm run authors`, which warns the maintainer when a pull request changes a publisher's file or listings and its author is not the `github` account that publisher names.

`npm test` builds and signs a fixture catalog and verifies it with Lumilex's own `lib/apps/catalog-verify.ts`, then checks that the instance refuses it with a byte changed, an unpinned kid, an older sequence, an expiry more than 14 days away and an id that breaks the prefix rule. It also runs Lumilex's own manifest and pack parsers over every manifest and pack the fixture pins, and over one broken manifest and pack per rule, so this repository's checks and an instance's cannot drift apart. It needs a Lumilex checkout with its dependencies installed (run `npm ci --ignore-scripts` in it, as CI does): `LUMILEX_SRC=<path> npm test` (by default `../lumilex`). Without one those tests are skipped and say so; CI sets `REQUIRE_INSTANCE=1` so they cannot be.

## License

Copyright © 2026 dfrdn.

Free software under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`). It comes with no warranty. A listing describes an app; it does not make the app part of this repository, and the app is licensed however its publisher chooses.
