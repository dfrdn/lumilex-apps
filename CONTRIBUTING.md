# Contributing

Listings, publishers and revocations are added by pull request. Everything in this repository is public, and so is everything it publishes.

## Adding yourself as a publisher

Add `publishers/<id>.json`, the file named after the id:

```json
{
  "id": "acme",
  "name": "Acme",
  "security_contact": "security@acme.example",
  "github": "acme",
  "domain": { "name": "acme.example", "proof": "well-known" }
}
```

- `id` is kebab-case, at most 40 characters. `security_contact` is an email address or an https address where someone answers security reports. `github` is optional, but name the account that will open your pull requests: a pull request that changes your listings from another account is flagged for the maintainer to confirm with you.
- `domain` is the domain you claim. **Every app you list must have an id that begins with that domain reversed** (`acme.example` → `example.acme.`), and a connected app's id must be its manifest host reversed and then one name.

### Proving the domain

Prove you control the domain one of two ways. Either way the token is `lumilex-publisher=<your id>`:

- `"proof": "well-known"`: serve `https://<domain>/.well-known/lumilex-publisher.txt` with the token on a line of its own, over https, with no redirect.
- `"proof": "dns"`: add a TXT record at `_lumilex-publisher.<domain>` whose value is the token.

The proof is checked at every build, including the daily re-signing. While it fails, you are listed without `verified_domain` and none of your apps shows Verified; nothing else changes. Leave it in place for as long as you are listed.

## Adding a listing

Add `apps/<app id>.json`, in the catalog's own field names ([the format](https://github.com/dfrdn/lumilex/blob/main/docs/developers/catalog.md)). Unknown fields are refused.

A connected app:

```json
{
  "id": "example.acme.hearing-notifier",
  "kind": "connected",
  "publisher": "acme",
  "name": "Hearing notifier",
  "summary": "Posts tomorrow's hearings to your team chat.",
  "categories": ["integrations"],
  "install_url": "https://acme.example/lumilex/install",
  "versions": [
    { "version": "1.2.0", "manifest_url": "https://acme.example/lumilex.json", "sha256": "<64 hex characters>" }
  ]
}
```

A content pack:

```json
{
  "id": "example.acme.nlrc-2026",
  "kind": "content",
  "publisher": "acme",
  "name": "NLRC deadlines 2026",
  "summary": "Appeal and reconsideration periods under the NLRC rules.",
  "categories": ["deadlines"],
  "content": { "format": "lumilex.rule-set/1", "url": "https://acme.example/nlrc-2026.json", "sha256": "<64 hex characters>" }
}
```

- `sha256` is the digest of the exact bytes your address serves. `npm run pin -- <id>` prints it; `npm run pin -- <id> --write` writes it into the listing. Change what the address serves only together with a new digest here: an instance refuses a manifest whose digest is not the one the catalog lists, and this repository's checks fail on a mismatch. They never re-pin on their own.
- Addresses are https on a host name, with no port, and must answer 200 directly: a redirect is refused, so list the final address. A manifest may be at most 64 KB and a pack 512 KB.
- The manifest at each `manifest_url` must carry the listing's `id` and that version's `version`, and pass every check a Lumilex instance makes when it installs the app: its schema; redirect URIs and panel and action addresses on the manifest's host, on a name on the internet (not `.example`, `.test`, `.local` and the like), written exactly as the address will be used, and none listed twice; webhook hosts on the manifest's host; real scopes, each once; events its scopes cover, with `webhooks:manage` and `webhookHosts`; `serviceRole` set unless the app is `delegate`; at least one disclosure if it reads anything; and a square PNG icon of 64–256 px, at most 48 KB.
- A pack is served from your `domain` or a host under it (serve a copy there if you use a CDN), and must be a JSON array of 1–50 rule sets that a Lumilex instance would add: each naming its sources and at least one person who checked it in `checkedBy`, on a day not after today; plain text with no HTML tags and no TODO left in; periods of 1 to 3650 days; each deadline id once; a `dependsOn` naming an earlier deadline of the same set; a type for every hearing; and a legal basis for every reglementary deadline.
- `install_url` is on your app's own host. Lumilex sends a firm's partner there with `?lumilex=<the firm's Lumilex address>`.

Leave out `verified`. A maintainer adds it after a review.

Run the checks before you open the pull request:

```sh
npm ci
npm run check
npm test
```

`npm test` checks the catalog with Lumilex's own code, so it needs a checkout of [Lumilex](https://github.com/dfrdn/lumilex) with its dependencies installed (`npm ci --ignore-scripts` in it), at `../lumilex` or wherever `LUMILEX_SRC` names. Without one, those tests are skipped and say so; CI runs them.

## Review

A listing is published once a maintainer merges it, marked **Not reviewed** on every instance. To be marked **Verified**, ask for a review in the pull request. A maintainer works through [REVIEW.md](REVIEW.md) (`security-review-v1`), writes down what they found, and adds a `verified` block for the exact digest they reviewed. A review lasts at most twelve months, and covers only that digest: a new version needs a new review.

## Revoking

To withdraw a version, or ask for one to be withdrawn, add an entry to `revoked.json`:

```json
{ "app": "example.acme.hearing-notifier", "versions": ["1.1.0"], "reason": "Sent more than it disclosed.", "on": "2026-12-01" }
```

`"versions": ["*"]` revokes every version. A content pack has no versions, so it is revoked only with `["*"]`; the build refuses anything else for one. Maintainers revoke without the publisher's agreement when a version breaks what it disclosed or what [REVIEW.md](REVIEW.md) requires. Removing a listing does not stop installed copies; a revocation does.

To report a security problem in a listed app, write to the publisher's `security_contact`, and to the maintainers through a private security advisory on this repository, not a public issue.

## Sign-off (DCO)

Contributions come in under the [Developer Certificate of Origin 1.1](https://developercertificate.org/), as they do in Lumilex itself. By adding a `Signed-off-by` line to a commit you certify that you wrote it or otherwise have the right to submit it under this repository's licence. Sign off with `git commit -s`, using your real name and an email you can be reached at:

```
Signed-off-by: Your Name <you@example.com>
```

Pull requests whose commits are not signed off are not merged. A listing is a statement made by its publisher: sign off as someone who can speak for it.
