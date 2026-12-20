/* Export the triage drill as a sample-event seed.
 *
 * Detection-rule tooling can bundle the drill's
 * alerts as test fixtures. This script
 * regenerates that file from the drill packs so the two never drift apart.
 *
 *   npm run export:seed                    write dist-export/drill-seed.json
 *   npm run export:seed -- <path>          write to <path>
 *   npm run export:seed -- --check <path>  compare <path> with what the drill
 *                                               generates; exit 1 and list the
 *                                               differences if they are not the same
 *
 * Shape:
 *   { source, attack_version, attack: {id: name}, fixtures: [{ id: "gar-NN",
 *     title, source, category, time, fields: {name: value}, context: [..],
 *     verdict, severity, technique, also_techniques: [..], summary }] }
 * Text is JSON with a one-space indent, UTF-8, LF newlines, trailing newline.
 * No timestamp is written, so the output only changes when the drill does.
 */
import fs from 'node:fs';
import path from 'node:path';
import { ATTACK, ATTACK_VERSION, DRILL_ALERTS, DRILL_TECHNIQUES, type DrillAlert } from '../src/drill/alerts';

const DEFAULT_OUT = 'dist-export/drill-seed.json';
/** Keys that are allowed to differ in --check mode. */
const IGNORED_KEYS = new Set(['generated_at']);
const MAX_LISTED = 60;

interface Fixture {
  id: string; title: string; source: string; category: string; time: string;
  fields: Record<string, string>; context: string[];
  verdict: string; severity: string; technique: string; also_techniques: string[]; summary: string;
}
interface Seed { source: string; attack_version: string; attack: Record<string, string>; fixtures: Fixture[] }

function fixture(a: DrillAlert): Fixture {
  return {
    id: a.id.replace(/^td-/, 'gar-'),
    title: a.title, source: a.source, category: a.category, time: a.time,
    fields: Object.fromEntries(a.fields),
    context: [...(a.context ?? [])],
    verdict: a.answer.verdict, severity: a.answer.severity, technique: a.answer.technique,
    also_techniques: [...(a.alsoAccept ?? [])],
    summary: a.explain,
  };
}

export function buildSeed(): Seed {
  return {
    source: 'Garrison triage drill',
    attack_version: ATTACK_VERSION,
    attack: Object.fromEntries([...DRILL_TECHNIQUES].sort().map((id) => [id, ATTACK[id]])),
    fixtures: DRILL_ALERTS.map(fixture),
  };
}

export function serialize(seed: Seed): string { return JSON.stringify(seed, null, 1) + '\n'; }

// ---------------- --check ----------------

const short = (v: unknown) => { const s = JSON.stringify(v); return s === undefined ? '(absent)' : s.length > 90 ? s.slice(0, 87) + '…' : s; };

/** Field-level differences between two JSON values, as readable lines. */
function diff(at: string, theirs: unknown, ours: unknown, out: string[]): void {
  if (JSON.stringify(theirs) === JSON.stringify(ours)) return;
  const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
  if (isObj(theirs) && isObj(ours)) {
    for (const k of new Set([...Object.keys(theirs), ...Object.keys(ours)])) {
      if (IGNORED_KEYS.has(k)) continue;
      const where = at ? `${at}.${k}` : k;
      if (!(k in theirs)) out.push(`${where}: missing from the file; the drill has ${short(ours[k])}`);
      else if (!(k in ours)) out.push(`${where}: only in the file (${short(theirs[k])}); the drill does not generate it`);
      else diff(where, theirs[k], ours[k], out);
    }
    const shared = (keys: string[], other: object) => keys.filter((k) => !IGNORED_KEYS.has(k) && k in other).join(',');
    if (shared(Object.keys(theirs), ours) !== shared(Object.keys(ours), theirs)) out.push(`${at || '(top level)'}: same keys in a different order`);
    return;
  }
  out.push(`${at}: file has ${short(theirs)}; the drill has ${short(ours)}`);
}

function compareSeeds(theirs: any, ours: Seed): string[] {
  const out: string[] = [];
  if (typeof theirs !== 'object' || theirs === null || Array.isArray(theirs)) return ['the file is not a JSON object'];
  const { fixtures: theirFixtures, ...theirRest } = theirs;
  const { fixtures: ourFixtures, ...ourRest } = ours;
  diff('', theirRest, ourRest, out);
  if (!Array.isArray(theirFixtures)) { out.push('fixtures: missing or not a list'); return out; }
  // Compare fixtures record by record, matched on id, so one inserted alert
  // does not show up as a hundred shifted ones.
  const theirById = new Map<string, any>(theirFixtures.map((f: any) => [String(f?.id), f]));
  const ourById = new Map<string, Fixture>(ourFixtures.map((f) => [f.id, f]));
  for (const f of ourFixtures) {
    if (!theirById.has(f.id)) out.push(`${f.id}: missing from the file ("${f.title}")`);
    else diff(f.id, theirById.get(f.id), f, out);
  }
  for (const f of theirFixtures) if (!ourById.has(String(f?.id))) out.push(`${f?.id}: only in the file; the drill has no such alert`);
  const order = (list: string[], keep: (id: string) => boolean) => list.filter(keep).join(',');
  if (order(theirFixtures.map((f: any) => String(f?.id)), (id) => ourById.has(id)) !== order(ourFixtures.map((f) => f.id), (id) => theirById.has(id))) {
    out.push('fixtures: same records in a different order');
  }
  return out;
}

function check(file: string): never {
  const ours = buildSeed();
  let text: string;
  try { text = fs.readFileSync(file, 'utf8'); } catch { console.error(`export:seed --check: cannot read ${file}`); process.exit(2); }
  let theirs: unknown;
  try { theirs = JSON.parse(text); } catch { console.error(`export:seed --check: ${file} is not valid JSON`); process.exit(2); }
  const problems = compareSeeds(theirs, ours);
  const what = `${ours.fixtures.length} fixtures, ${Object.keys(ours.attack).length} techniques, ATT&CK v${ours.attack_version}`;
  if (!problems.length) {
    const bytes = text === serialize(ours) ? 'byte-for-byte identical' : 'same content (formatting or whitespace differs)';
    console.log(`In step: ${file} matches the drill (${what}); ${bytes}.`);
    process.exit(0);
  }
  console.log(`Out of step: ${file} differs from the drill (${what}) in ${problems.length} place(s):`);
  for (const p of problems.slice(0, MAX_LISTED)) console.log('  ✗ ' + p);
  if (problems.length > MAX_LISTED) console.log(`  … and ${problems.length - MAX_LISTED} more`);
  const records = new Set(problems.map((p) => p.match(/^(gar-\d+)/)?.[1]).filter(Boolean));
  console.log(`Records affected: ${records.size ? [...records].join(', ') : 'none (top-level keys only)'}`);
  console.log('Regenerate with: npm run export:seed -- <path>');
  process.exit(1);
}

// ---------------- main ----------------

const args = process.argv.slice(2);
const checkAt = args.indexOf('--check');
if (checkAt !== -1) {
  const target = args[checkAt + 1];
  if (!target) { console.error('usage: export:seed --check <path>'); process.exit(2); }
  check(path.resolve(target));
}
if (args.some((a) => a.startsWith('--'))) { console.error(`unknown option ${args.find((a) => a.startsWith('--'))}`); process.exit(2); }
const out = path.resolve(args[0] ?? DEFAULT_OUT);
const seed = buildSeed();
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, serialize(seed), 'utf8');
console.log(`Wrote ${path.relative(process.cwd(), out) || out}: ${seed.fixtures.length} fixtures, ${Object.keys(seed.attack).length} techniques, ATT&CK v${seed.attack_version}.`);
