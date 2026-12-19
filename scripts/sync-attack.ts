/* Regenerate src/drill/attack.generated.json from MITRE's live Enterprise
 * ATT&CK STIX bundle.
 *
 * Garrison is a static app that promises to make no network requests, so the
 * technique list is pulled at BUILD time by a maintainer, never by the app:
 *
 *   npm run sync:attack            download, reduce, write the generated file
 *   npm run sync:attack -- --check download, and fail if the file would change
 *
 * The request goes to one fixed https URL on raw.githubusercontent.com, follows
 * no redirects, times out, and is capped in size. The output is deterministic
 * (sorted IDs, fixed key order, one technique per line) so diffs are easy to
 * review; `generated_at` only changes when the content does.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const SOURCE_URL =
  'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json';
const ALLOWED_HOST = 'raw.githubusercontent.com';
const TIMEOUT_MS = 120_000;
const MAX_BYTES = 120 * 1024 * 1024;

const OUT_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src/drill/attack.generated.json');

export interface GeneratedTechnique {
  /** Full display name; sub-techniques are "Parent: Sub-technique". */
  name: string;
  /** Kill-chain phase short names, e.g. "credential-access". */
  tactics: string[];
  revoked?: true;
  /** ID of the technique that replaced a revoked one, when MITRE recorded it. */
  revoked_by?: string;
}
export interface GeneratedAttack {
  attack_version: string;
  generated_at: string;
  source: string;
  techniques: Record<string, GeneratedTechnique>;
}

async function download(): Promise<any> {
  const url = new URL(SOURCE_URL);
  if (url.protocol !== 'https:' || url.hostname !== ALLOWED_HOST) throw new Error('refusing to fetch: not the pinned https source');
  // redirect: 'error' means the request can never leave the pinned host.
  const res = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS), headers: { accept: 'application/json' } });
  if (!res.ok) throw new Error(`download failed: HTTP ${res.status}`);
  const declared = Number(res.headers.get('content-length') ?? 0);
  if (declared > MAX_BYTES) throw new Error(`bundle is larger than the ${MAX_BYTES} byte cap`);
  if (!res.body) throw new Error('download failed: empty body');
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.byteLength;
    if (size > MAX_BYTES) throw new Error(`bundle is larger than the ${MAX_BYTES} byte cap`);
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

const ID_RE = /^T\d{4}(\.\d{3})?$/;

function attackId(obj: any): string | undefined {
  const ref = (obj.external_references ?? []).find((r: any) => r.source_name === 'mitre-attack' && typeof r.external_id === 'string');
  return ref && ID_RE.test(ref.external_id) ? ref.external_id : undefined;
}

export function reduce(bundle: any): Omit<GeneratedAttack, 'generated_at'> {
  const objects: any[] = Array.isArray(bundle?.objects) ? bundle.objects : [];
  if (bundle?.type !== 'bundle' || objects.length < 1000) throw new Error('that does not look like the Enterprise ATT&CK bundle');

  const collection = objects.find((o) => o.type === 'x-mitre-collection');
  const version = String(collection?.x_mitre_version ?? '');
  if (!/^\d+\.\d+$/.test(version)) throw new Error('could not read the ATT&CK version from the bundle');

  const patterns = objects.filter((o) => o.type === 'attack-pattern' && !o.x_mitre_deprecated && attackId(o));
  const idByStix = new Map<string, string>(patterns.map((o) => [o.id, attackId(o)!]));
  const rawName = new Map<string, string>(patterns.map((o) => [attackId(o)!, String(o.name)]));

  const revokedBy = new Map<string, string>();
  for (const r of objects) {
    if (r.type !== 'relationship' || r.relationship_type !== 'revoked-by') continue;
    const from = idByStix.get(r.source_ref), to = idByStix.get(r.target_ref);
    if (from && to) revokedBy.set(from, to);
  }

  const techniques: Record<string, GeneratedTechnique> = {};
  for (const o of patterns) {
    const id = attackId(o)!;
    const parent = id.includes('.') ? rawName.get(id.split('.')[0]) : undefined;
    const tactics = [...new Set<string>((o.kill_chain_phases ?? [])
      .filter((p: any) => p.kill_chain_name === 'mitre-attack').map((p: any) => String(p.phase_name)))].sort();
    const entry: GeneratedTechnique = { name: parent ? `${parent}: ${o.name}` : String(o.name), tactics };
    if (o.revoked) {
      entry.revoked = true;
      const to = revokedBy.get(id);
      if (to) entry.revoked_by = to;
    }
    // A revoked object and its live successor can never share an ID, but if a
    // bundle ever carried two objects for one ID, keep the live one.
    if (!techniques[id] || techniques[id].revoked) techniques[id] = entry;
  }
  if (Object.keys(techniques).length < 400) throw new Error('too few techniques in the bundle; refusing to write');
  return { attack_version: version, source: SOURCE_URL, techniques };
}

/** Deterministic text: fixed key order, IDs sorted, one technique per line. */
export function serialize(data: GeneratedAttack): string {
  const ids = Object.keys(data.techniques).sort();
  const lines = ids.map((id) => {
    const t = data.techniques[id];
    const entry: GeneratedTechnique = { name: t.name, tactics: [...t.tactics].sort() };
    if (t.revoked) entry.revoked = true;
    if (t.revoked_by) entry.revoked_by = t.revoked_by;
    return `    ${JSON.stringify(id)}: ${JSON.stringify(entry)}`;
  });
  return [
    '{',
    `  "attack_version": ${JSON.stringify(data.attack_version)},`,
    `  "generated_at": ${JSON.stringify(data.generated_at)},`,
    `  "source": ${JSON.stringify(data.source)},`,
    '  "techniques": {',
    lines.join(',\n'),
    '  }',
    '}',
    '',
  ].join('\n');
}

const rel = path.relative(process.cwd(), OUT_FILE).replace(/\\/g, '/');

async function main() {
  const checkOnly = process.argv.includes('--check');
  const reduced = reduce(await download());

  let previous: GeneratedAttack | undefined;
  try { previous = JSON.parse(fs.readFileSync(OUT_FILE, 'utf8')); } catch { /* first run */ }

  const now = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const unchanged = previous !== undefined &&
    serialize({ ...reduced, generated_at: previous.generated_at }) === serialize(previous);
  const next: GeneratedAttack = { ...reduced, generated_at: unchanged ? previous!.generated_at : now };

  const all = Object.values(next.techniques);
  const summary = `ATT&CK Enterprise v${next.attack_version}: ${all.filter((t) => !t.revoked).length} current techniques, ${all.filter((t) => t.revoked).length} revoked`;
  if (unchanged) { console.log(`${summary}. ${rel} is up to date.`); return; }
  if (checkOnly) {
    console.log(`${summary}. ${rel} is out of date (bundled: v${previous?.attack_version ?? 'none'}). Run: npm run sync:attack`);
    process.exit(1);
  }
  fs.writeFileSync(OUT_FILE, serialize(next), 'utf8');
  console.log(`${summary}. Wrote ${rel}.`);
  console.log('Now run: npm run validate:drill   (it fails if the drill uses a revoked or unknown technique ID)');
}

main().catch((e) => { console.error(`sync:attack failed: ${e instanceof Error ? e.message : e}`); process.exit(1); });
