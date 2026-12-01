import type { Sources } from './build.ts';

/*
 * Who is asking to change a publisher's listings. DCO certifies only that the
 * author may submit the change, not that they speak for the publisher, so a
 * pull request that adds or changes a listing under a publisher whose
 * `github` is someone else is reported for the maintainer to ask about. It is
 * a note, not a failure: a publisher may have several people, and a
 * maintainer may make the change themselves.
 */

export function authorNotes(login: string, changedFiles: readonly string[], sources: Sources): string[] {
  const githubOf = new Map<string, string | undefined>();
  for (const { data } of sources.publishers) {
    const p = data as { id?: unknown; github?: unknown };
    if (typeof p?.id === 'string') githubOf.set(p.id, typeof p.github === 'string' ? p.github : undefined);
  }
  const publisherOf = new Map<string, string>();
  for (const { file, data } of sources.apps) {
    const a = data as { publisher?: unknown };
    if (typeof a?.publisher === 'string') publisherOf.set(file, a.publisher);
  }
  const touched = new Map<string, string[]>();
  for (const file of changedFiles) {
    let id: string | undefined;
    const pub = /^publishers\/([^/]+)\.json$/.exec(file);
    if (pub) id = pub[1];
    else if (/^apps\/[^/]+\.json$/.test(file)) id = publisherOf.get(file);
    if (!id) continue;
    touched.set(id, [...(touched.get(id) ?? []), file]);
  }
  const notes: string[] = [];
  for (const [id, files] of [...touched].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const github = githubOf.get(id);
    if (!github) notes.push(`publisher ${id} names no github account, so nothing shows that ${login} speaks for it (${files.join(', ')})`);
    else if (github.toLowerCase() !== login.toLowerCase()) notes.push(`publisher ${id} names github ${github}, but this pull request is from ${login} (${files.join(', ')}): confirm with ${github} before merging`);
  }
  return notes;
}
