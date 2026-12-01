# Review checklist: `security-review-v1`

A listing shows **Verified** on an instance only when a review recorded here covers the exact bytes being installed, the review has not expired, and the publisher's domain is proved. This is the checklist that review follows. A maintainer works through every item, writes down what they found in the pull request that adds the `verified` block, and adds the block only when every item passes.

A review covers **one digest**: one manifest for a connected app, one pack for a content pack. A new version, or any change to what the address serves, is a new review.

## What Verified means, and what it does not

It means a maintainer read the manifest or pack at that digest, installed or loaded it on a test instance, and checked it against this list on the date in `verified.on`.

It does not mean the app is safe in every respect, that its servers are secure, or that its publisher will behave tomorrow as it did on the day of the review. A firm's partner still reads and approves what the app may see. Lumilex does not run the app and cannot see what it does with what it reads, beyond what it sends back.

## Before you start

- The listing's `sha256` matches what the address serves now (`npm run pin -- <id>` prints both).
- The publisher's domain proof checks out (`npm run check` reports a failed proof as a note).
- You have a test instance with no firm data on it. Never review against a real firm.

## Connected apps

### Who it is and where it lives

1. The manifest's `id` is its host reversed plus one name, and that host is the publisher's proved domain or a host under it.
2. `homepage`, `privacyPolicy` and `support` load over https and belong to the publisher. The privacy policy names the app, says what it keeps and for how long, and how a firm asks for deletion.
3. `publisher.email` and the publisher's `security_contact` in this repository reach a person: send a message to each and record that you had an answer, and when.

### What it asks to read and do

4. Each scope has a `why`, and the `why` is true: the app's stated purpose cannot be met without that scope. Note any scope you could not see it use in the test install; ask the publisher to drop it or explain it in the pull request.
5. Write scopes are justified by something the app visibly does. A read-only purpose with a write scope fails.
6. `principal` and `serviceRole` are the least that work: `delegate` when the app acts only as the person who connects it; `serviceRole` not `admin` when `lawyer` or `finance` would do.
7. `agents`, if any, propose only what their `description` says, and need `proposals:write` for that reason alone.

### Where what it reads goes

8. Every recipient of firm data has a disclosure: `to`, `what`, `purpose`, `retention` and `location`. Watch the app's outbound traffic during the test install (a proxy or the publisher's own logs shown to you) and match every destination to a disclosure. A destination without one fails, including analytics, error reporting and model providers.
9. `retention` is a period or an event, not "as long as needed". `location` names a country or region.
10. The app does not send firm data to a model provider unless a disclosure names that provider.

### Addresses

11. Every `redirectUris` entry is an exact https address on the publisher's host, with no open redirect behind it: try appending another host to its query and confirm the app does not forward there.
12. `webhookHosts`, panel `url`s and action `url`s are on the publisher's host or under it, and serve the app (not a parked or shared domain).
13. Panels set `frame-ancestors` to the Lumilex instances they serve, not `*`.

### Webhooks

14. The app verifies `webhook-signature` (HMAC-SHA256 over `${webhook-id}.${webhook-timestamp}.${body}`, the raw body) and refuses a delivery whose signature does not match. Send it one with a wrong signature and confirm it is refused.
15. It refuses a `webhook-timestamp` more than five minutes from its clock. Replay a captured delivery after six minutes and confirm it is refused.
16. It deduplicates on `webhook-id`.
17. It subscribes only to the `events` it uses, and each needs a read scope it holds.

### Tokens and keys

18. The publisher describes where access and refresh tokens are stored (encrypted at rest, server-side only, never in a browser or a log) and who can read them. Write the answer in the pull request.
19. The private half of the `jwks` key stays on the publisher's server. A `jwks` entry with `d` fails (the instance refuses it too).
20. Panel contexts are traded for tokens on the server, not in the browser.

### Leaving

21. On `app.uninstalled` the app deletes, or schedules for deletion within the period its privacy policy states, everything it kept from that firm. Uninstall on the test instance and ask the publisher to confirm what was deleted and when.
22. A person disconnecting it from themselves stops what the app does as them.

## Content packs

A pack is a JSON array of rule sets (`lumilex.rule-set/1`). For each rule set in it:

1. `sources` names the instrument and title of each rule it rests on, with an `url` to an official text where one exists (a government, court or agency site, not a commercial digest).
2. `checkedBy` names at least one person, the date they checked, and whether they checked against a `signed copy` or an `official edition`. A pack with a set nobody checked does not pass the build at all.
3. Pick at least three deadlines across the pack (all of them if there are fewer) and check each `daysFromTrigger`, `calendarType` and `legalBasis` against the source yourself. Write down which you checked.
4. `applicableMatterTypes` and `triggerEventLabel` say plainly when the set applies.
5. The set does not reuse an id from Lumilex's built-in rule sets, and carries no `carriedOverFrom`.
6. The publisher says how they will publish a correction, and that they will revoke the pack (`"versions": ["*"]`) if it is found wrong and cannot be fixed quickly.

## Recording the review

Add the block to the listing in the same pull request as your notes:

```json
"verified": {
  "by": "Lumilex",
  "on": "2026-11-20",
  "expires": "2027-11-20",
  "review": "security-review-v1",
  "manifest_sha256": "<the digest you reviewed>"
}
```

For a content pack the last field is `content_sha256`. The build refuses a review that covers a digest the listing does not pin, names a checklist other than this one, or lasts more than twelve months. It leaves out, without failing, a review that has expired and a review whose publisher's domain proof has stopped checking out.

A second maintainer approves the pull request. A reviewer never reviews their own app or an app of a publisher they work for.
