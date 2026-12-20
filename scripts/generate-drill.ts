/* Generate a batch of drill alerts for a person to review.
 *
 *   npm run generate:drill -- --seed N --count M [--technique Txxxx[.yyy]]
 *
 * Deterministic: the same seed, count and technique always write the same
 * file. No AI and no network; alerts are built from the templates in
 * src/drill/generator and checked with the same rules as hand-written alerts.
 *
 * Output goes to drill-review/, which is git-ignored, and nowhere else: this
 * script takes no output path and refuses to run if git would track that
 * folder. A batch is a work-in-progress for a human. To promote an alert, read
 * it, fix what needs fixing, then copy it into a pack file (src/drill/pack-*.ts)
 * with the next td-NN id and its coaching notes into src/drill/coach/, and run
 * npm run validate:drill.
 *
 * Exit code: 0 when every alert passed, 1 when any was rejected, 2 on bad
 * arguments.
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ATTACK, ATTACK_VERSION } from '../src/drill/alerts';
import { GENERATED_LABEL, GeneratorError, MAX_GENERATED, MAX_SEED, generateAlerts, parseSeed } from '../src/drill/pack-generated';

const OUT_DIR = 'drill-review';

function usage(problem: string): never {
  console.error(`generate:drill: ${problem}`);
  console.error(`usage: npm run generate:drill -- --seed N --count M [--technique Txxxx]\n  N: 0 to ${MAX_SEED}   M: 1 to ${MAX_GENERATED}`);
  process.exit(2);
}

const args = process.argv.slice(2);
const opts: Record<string, string> = {};
for (let i = 0; i < args.length; i++) {
  const name = args[i];
  if (!['--seed', '--count', '--technique'].includes(name)) usage(`unknown argument ${JSON.stringify(name).slice(0, 40)}`);
  const value = args[++i];
  if (value === undefined || value.startsWith('--')) usage(`${name} needs a value`);
  if (name.slice(2) in opts) usage(`${name} given twice`);
  opts[name.slice(2)] = value;
}
if (!('seed' in opts) || !('count' in opts)) usage('--seed and --count are both required');
const seed = parseSeed(opts.seed);
if (seed === null) usage(`--seed must be a whole number from 0 to ${MAX_SEED}`);
const count = /^\d{1,3}$/.test(opts.count) ? Number(opts.count) : NaN;
if (!(count >= 1 && count <= MAX_GENERATED)) usage(`--count must be a whole number from 1 to ${MAX_GENERATED}`);
const technique = opts.technique ?? null;
// checked here as well as in the generator, because it becomes part of a file name
if (technique !== null && !/^T\d{4}(\.\d{3})?$/.test(technique)) usage('--technique must look like T1053 or T1053.005');

// Only ever write inside the repository's git-ignored review folder.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outDir = path.join(root, OUT_DIR);
try {
  execFileSync('git', ['check-ignore', '-q', `${OUT_DIR}/probe.json`], { cwd: root, stdio: 'ignore' });
} catch (e) {
  const status = (e as { status?: number }).status;
  if (status === 1) { console.error(`generate:drill: ${OUT_DIR}/ is not git-ignored. Add "${OUT_DIR}/" to .gitignore first; nothing was written.`); process.exit(2); }
  console.error(`generate:drill: could not ask git whether ${OUT_DIR}/ is ignored (${status ?? 'git not found'}); nothing was written.`);
  process.exit(2);
}

let batch;
try { batch = generateAlerts({ seed, count, technique }); }
catch (e) { if (e instanceof GeneratorError) usage(e.message); throw e; }

const file = path.join(outDir, `batch-seed${seed}-count${count}${technique ? `-${technique}` : ''}.json`);
const doc = {
  status: `${GENERATED_LABEL.toUpperCase()}. Review every alert before promoting it.`,
  generated_by: 'npm run generate:drill',
  seed, count, technique,
  attack_version: ATTACK_VERSION,
  accepted: batch.alerts.map((alert) => ({
    alert,
    technique_name: ATTACK[alert.answer.technique],
    coach: batch.coach[alert.id],
  })),
  rejected: batch.rejected,
};
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(file, JSON.stringify(doc, null, 1) + '\n', 'utf8');

const rel = path.relative(process.cwd(), file) || file;
console.log(`${GENERATED_LABEL}.`);
console.log(`Wrote ${rel}: ${batch.alerts.length} alert(s) passed every check, ${batch.rejected.length} rejected (seed ${seed}${technique ? `, ${technique}` : ''}, ATT&CK v${ATTACK_VERSION}).`);
for (const a of batch.alerts) console.log(`  ✓ ${a.id}  ${a.answer.technique}  ${a.answer.verdict.padEnd(20)} ${a.answer.severity.padEnd(13)} ${a.title}`);
for (const r of batch.rejected) {
  console.log(`  ✗ ${r.id}  ${r.technique}  REJECTED  ${r.title}`);
  for (const p of r.problems) console.log(`      ${p}`);
}
process.exit(batch.rejected.length ? 1 : 0);
