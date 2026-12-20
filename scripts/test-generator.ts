/* Tests for the scenario generator (src/drill/pack-generated.ts) and the shared
 * per-alert validator (src/drill/validate.ts).
 *
 * Run: npm run test:generator
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ALERT_PACK, ATTACK_TECHNIQUES, DRILL_ALERTS, DRILL_TECHNIQUES, type DrillAlert } from '../src/drill/alerts';
import { coachFor, debrief, type Coach } from '../src/drill/coach';
import { scoreAnswer } from '../src/drill/scoring';
import { gradeNote, modelAnalystNote } from '../src/drill/noteGrade';
import { recordEvent, eventProblem } from '../src/drill/history';
import { alertProblems, generatedProblems } from '../src/drill/validate';
import {
  GENERATED_LABEL, GENERATOR_TECHNIQUES, GENERATOR_TEMPLATES, GeneratorError, MAX_GENERATED, MAX_SEED, generateAlerts, parseSeed,
} from '../src/drill/pack-generated';
import type { Template } from '../src/drill/generator/types';

let failures = 0;
let checks = 0;
function check(ok: unknown, msg: string) { checks++; if (!ok) { failures++; console.log('✗ ' + msg); } }
function throws(fn: () => unknown, pattern: RegExp, msg: string) {
  try { fn(); check(false, msg + ' (did not throw)'); }
  catch (e) { check(e instanceof GeneratorError && pattern.test(e.message), `${msg} (got: ${e instanceof Error ? e.message : e})`); }
}

// ---------------- templates ----------------
check(GENERATOR_TEMPLATES.length >= 8, 'at least eight templates');
check(new Set(GENERATOR_TECHNIQUES).size === GENERATOR_TECHNIQUES.length, 'one template per technique');
for (const t of GENERATOR_TEMPLATES) {
  const entry = ATTACK_TECHNIQUES[t.technique];
  check(entry && !entry.revoked, `${t.technique}: template technique must be current in attack.generated.json`);
  check(DRILL_TECHNIQUES.includes(t.technique), `${t.technique}: template technique must be one of the drill's answer options`);
  check(Object.keys(t.whyNot).length === 3 && Object.keys(t.whyNot).every((id) => ATTACK_TECHNIQUES[id] && !ATTACK_TECHNIQUES[id].revoked && DRILL_TECHNIQUES.includes(id)), `${t.technique}: three current distractor techniques`);
  check(t.variants.length >= 2, `${t.technique}: needs at least two variants`);
}
check(/not reviewed/i.test(GENERATED_LABEL) && /generated/i.test(GENERATED_LABEL), 'the label says generated and not reviewed');

// ---------------- determinism ----------------
const a = generateAlerts({ seed: 42, count: 16 });
const b = generateAlerts({ seed: 42, count: 16 });
check(JSON.stringify(a) === JSON.stringify(b), 'the same seed gives exactly the same batch');
check(JSON.stringify(generateAlerts({ seed: 43, count: 16 }).alerts) !== JSON.stringify(a.alerts), 'a different seed gives a different batch');
check(JSON.stringify(generateAlerts({ seed: 42, count: 5 }).alerts) === JSON.stringify(a.alerts.slice(0, 5)), 'asking for fewer alerts gives a prefix of the same batch');
check(a.alerts.length === 16 && a.rejected.length === 0, 'seed 42 yields sixteen alerts, none rejected');
check(new Set(a.alerts.map((x) => x.id)).size === 16 && a.alerts.every((x, i) => x.id === `gen-42-${i + 1}`), 'ids are gen-SEED-N and unique');
check(new Set(a.alerts.slice(0, 8).map((x) => x.answer.technique)).size === 8, 'the first eight alerts cover all eight techniques');

// ---------------- every generated alert passes the same checks as a written one ----------------
const verdictsBy = new Map<string, Set<string>>();
const variety = { hosts: new Set<string>(), users: new Set<string>(), times: new Set<string>(), ips: new Set<string>() };
let total = 0;
let sawV6 = false;
for (let seed = 0; seed < 150; seed++) {
  const batch = generateAlerts({ seed: seed * 7919, count: 16 });
  check(batch.rejected.length === 0, `seed ${batch.seed}: nothing should be rejected (${batch.rejected.map((r) => r.problems.join('; ')).join(' | ').slice(0, 300)})`);
  for (const alert of batch.alerts) {
    total++;
    const coach = coachFor(alert);
    const problems = [...alertProblems(alert, coach), ...generatedProblems(alert, coach)];
    if (problems.length) check(false, `${alert.id}: ${problems.join('; ').slice(0, 300)}`);
    if (!coach) continue;
    // scoring, debrief and note grading all work on it
    if (scoreAnswer(alert, alert.answer).total !== 100) check(false, `${alert.id}: perfect answer should score 100`);
    if (debrief(alert, alert.answer).length !== 3) check(false, `${alert.id}: debrief should have three lines`);
    const note = gradeNote(alert, modelAnalystNote(alert)).total;
    if (note < 90) check(false, `${alert.id}: model note should score 90+ (got ${note})`);
    // it is excluded from the reviewed set, and progress records it under its own pack
    if (ALERT_PACK[alert.id]) check(false, `${alert.id}: must not be in a reviewed pack`);
    const text = JSON.stringify([alert, coach]);
    if (/\b(?:10|127|172|192\.168)\.\d+\.\d+\.\d+\b/.test(text)) check(false, `${alert.id}: private or loopback address`);
    if (/2001:db8:/i.test(text)) sawV6 = true;
    for (const account of text.match(/\b(?:[a-z]+\.)?demo\.[a-z]+|\bsvc_[a-z_]+/g) ?? []) {
      if (!/^(demo\.|adm\.demo\.|svc_demo_)/.test(account)) check(false, `${alert.id}: account ${account} is not an obvious demo account`);
    }
    for (const host of text.match(/\b[A-Z]{2,4}(?:-[A-Z]+)?-\d{2,4}\.[a-z.]+/g) ?? []) if (!host.endsWith('.kestrel.test')) check(false, `${alert.id}: host ${host} is not under .test`);
    (verdictsBy.get(alert.answer.technique) ?? verdictsBy.set(alert.answer.technique, new Set()).get(alert.answer.technique)!).add(alert.answer.verdict);
    variety.times.add(alert.time);
    for (const m of text.match(/LT-\d{4}/g) ?? []) variety.hosts.add(m);
    for (const m of text.match(/demo\.[a-z]+/g) ?? []) variety.users.add(m);
    for (const m of text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? []) variety.ips.add(m);
  }
}
check(total === 150 * 16, `expected ${150 * 16} generated alerts, got ${total}`);
check(sawV6, 'some alerts use the RFC 3849 IPv6 documentation prefix');
for (const t of GENERATOR_TECHNIQUES) {
  const seen = verdictsBy.get(t) ?? new Set();
  check(seen.has('true_positive') && seen.size >= 2, `${t}: appears both as a true positive and as a benign look-alike (${[...seen].join(', ')})`);
}
check(variety.hosts.size > 200 && variety.users.size >= 14 && variety.times.size > 1000 && variety.ips.size > 300, `values vary across seeds (hosts ${variety.hosts.size}, users ${variety.users.size}, times ${variety.times.size}, addresses ${variety.ips.size})`);
// within one batch a technique alternates between its variants
for (const t of GENERATOR_TECHNIQUES) {
  const one = generateAlerts({ seed: 5, count: 6, technique: t });
  check(one.alerts.length === 6 && one.alerts.every((x) => x.answer.technique === t), `--technique ${t} yields only that technique`);
  check(new Set(one.alerts.map((x) => x.answer.verdict)).size >= 2, `--technique ${t}: six alerts include both outcomes`);
  check(new Set(one.alerts.map((x) => JSON.stringify(x.fields))).size === 6, `--technique ${t}: no two alerts have identical fields`);
}

// ---------------- progress tracking accepts generated results under their own pack ----------------
(globalThis as any).localStorage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
const recorded = recordEvent({ events: [] }, a.alerts[0], a.alerts[0].answer, 80, Date.now());
check(recorded.events.length === 1 && recorded.events[0].pack === 'generated' && eventProblem(recorded.events[0], Date.now()) === null, 'a generated result is recorded under the generated pack');

// ---------------- bad input ----------------
throws(() => generateAlerts({ seed: -1, count: 1 }), /seed/, 'a negative seed is refused');
throws(() => generateAlerts({ seed: 1.5, count: 1 }), /seed/, 'a fractional seed is refused');
throws(() => generateAlerts({ seed: MAX_SEED + 1, count: 1 }), /seed/, 'a seed over the limit is refused');
throws(() => generateAlerts({ seed: 1, count: 0 }), /count/, 'a count of zero is refused');
throws(() => generateAlerts({ seed: 1, count: MAX_GENERATED + 1 }), /count/, 'a count over the limit is refused');
throws(() => generateAlerts({ seed: 1, count: 1, technique: 'T9999' }), /not in src\/drill\/attack\.generated\.json/, 'an unknown technique is refused');
throws(() => generateAlerts({ seed: 1, count: 1, technique: 'constructor' }), /not in/, 'a prototype key is not a technique');
throws(() => generateAlerts({ seed: 1, count: 1, technique: 'T1060' }), /revoked/, 'a revoked technique is refused');
throws(() => generateAlerts({ seed: 1, count: 1, technique: 'T1003.001' }), /no template/, 'a real technique without a template says so');
check(parseSeed('42') === 42 && parseSeed(' 7 ') === 7 && parseSeed(0) === 0, 'parseSeed accepts whole numbers');
for (const bad of ['', 'abc', '-1', '1.5', '1e3', '99999999999', null, undefined, NaN, Infinity, {}, '0x10']) check(parseSeed(bad) === null, `parseSeed rejects ${JSON.stringify(bad) ?? String(bad)}`);

// ---------------- a template that produces a bad alert is rejected and reported ----------------
const good = GENERATOR_TEMPLATES[0];
const sabotage = (name: string, change: (d: ReturnType<Template['variants'][number]>) => void, expect: RegExp, extra: Partial<Template> = {}) => {
  const broken: Template = { ...good, ...extra, variants: [(v) => { const d = good.variants[0](v); change(d); return d; }] };
  const batch = generateAlerts({ seed: 3, count: 2, templates: [broken] });
  check(batch.alerts.length === 0 && batch.rejected.length === 2, `${name}: both alerts rejected`);
  check(batch.rejected.every((r) => r.problems.some((p) => expect.test(p))), `${name}: the report says why (${batch.rejected[0]?.problems.join('; ').slice(0, 160)})`);
};
sabotage('private address', (d) => { d.context.push('Source 10.10.20.41.'); }, /not in an RFC 5737/);
sabotage('routable address', (d) => { d.fields.push(['dns', '8.8.8.8']); }, /RFC 1918 \/ RFC 5737|RFC 5737/);
sabotage('real-looking domain', (d) => { d.evidence.push('It called out to update.contoso-cdn.com every minute.'); }, /is not fictional|not a reserved documentation name/);
sabotage('company domain outside the reserved names', (d) => { d.context.push('Mail from someone@kestreldynamics.com.'); }, /not a reserved documentation name/);
sabotage('undocumented IPv6', (d) => { d.context.push('Also seen from 2a00:1450:4001:81b::200e.'); }, /RFC 3849/);
sabotage('too few fields', (d) => { d.fields.length = 2; d.read = d.read.filter(([k]) => d.fields.some(([f]) => f === k)); }, /at least 3 raw fields/);
sabotage('duplicate field', (d) => { d.fields.push([d.fields[0][0], 'again']); }, /duplicate field name/);
sabotage('benign verdict with high severity', (d) => { d.verdict = 'false_positive'; d.severity = 'high'; }, /non-TP should be informational\/low/);
sabotage('coach note for a field that does not exist', (d) => { d.read[0] = ['NoSuchField', d.read[0][1]]; }, /is not a field of this alert/);
sabotage('thin teaching content', (d) => { d.evidence = ['x']; }, /thin teaching content/);
sabotage('thin coaching', (d) => { d.verdictWhy = 'Because.'; }, /verdictWhy\/severityWhy too thin/);
sabotage('no recognisable action', (d) => { d.nextStep = 'Think about it for a good long while and then go home.'; }, /note rubric cannot be met/);
sabotage('pre-answer text gives the verdict away', () => {}, /pre-answer coach text names a verdict/, { frame: good.frame + ' This one is a true positive.' });
sabotage('pre-answer text names the technique', () => {}, /names a technique id/, { ask: [...good.ask.slice(0, 3), 'Is this T1053 or something else, and how would you know?'] });
sabotage('distractor not in the drill', () => {}, /missing from ATTACK catalog/, { whyNot: { ...Object.fromEntries(Object.entries(good.whyNot).slice(0, 2)), 'T1001': 'x'.repeat(60) } });
sabotage('unknown technique id', () => {}, /is not in src\/drill\/attack\.generated\.json|missing from ATTACK catalog/, { whyNot: { ...Object.fromEntries(Object.entries(good.whyNot).slice(0, 2)), 'T9998': 'x'.repeat(60) } });
// a batch with one good and one bad template keeps the good alerts and reports the bad ones
const mixed = generateAlerts({ seed: 3, count: 4, templates: [good, { ...GENERATOR_TEMPLATES[1], variants: [(v) => { const d = GENERATOR_TEMPLATES[1].variants[0](v); d.fields.push(['src', '172.16.0.9']); return d; }] }] });
check(mixed.alerts.length === 2 && mixed.rejected.length === 2 && mixed.alerts.every((x) => x.answer.technique === good.technique), 'bad alerts are dropped one by one; good ones are kept');

// ---------------- the shared validator still catches problems in written alerts ----------------
const base = DRILL_ALERTS[0];
const baseCoach = coachFor(base)!;
check(alertProblems(base, baseCoach).length === 0, 'td-01 is sound');
const mutations: [string, DrillAlert, Coach | undefined, RegExp][] = [
  ['no coach', base, undefined, /no coach notes/],
  ['real IP', { ...base, context: ['Seen from 8.8.4.4'] }, baseCoach, /not RFC 1918 \/ RFC 5737/],
  ['real domain', { ...base, nextStep: base.nextStep + ' Block evil.example.co and bad-site.ru.' }, baseCoach, /is not fictional/],
  ['three options', { ...base, options: base.options.slice(0, 3) }, baseCoach, /needs 4 distinct options/],
  ['answer not offered', { ...base, answer: { ...base.answer, technique: 'T1003.001' } }, baseCoach, /answer technique not among options/],
  ['giveaway in frame', base, { ...baseCoach, frame: baseCoach.frame + ' It is malicious.' }, /names a verdict/],
  ['severity in a question', base, { ...baseCoach, ask: [...baseCoach.ask.slice(0, 2), 'Would you call this a high severity alert, and why would you?'] }, /names a severity/],
  ['whyNot incomplete', base, { ...baseCoach, whyNot: {} }, /whyNot must cover exactly/],
];
for (const [name, alert, coach, expect] of mutations) check(alertProblems(alert, coach).some((p) => expect.test(p)), `validator should catch: ${name}`);
check(generatedProblems(base, baseCoach).some((p) => /gen-SEED-N/.test(p)), 'a written alert is not a valid generated alert (id)');

// ---------------- generated alerts never reach the seed export ----------------
check(DRILL_ALERTS.length === 105 && DRILL_ALERTS.every((x) => /^td-\d+$/.test(x.id)), 'the reviewed set is still exactly the 105 td- alerts');
const tmp = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'garrison-seed-')), 'seed.json');
execFileSync(process.execPath, ['--import', 'tsx', 'scripts/export-drill-seed.ts', tmp], { stdio: 'pipe' });
const exported = fs.readFileSync(tmp, 'utf8');
fs.rmSync(path.dirname(tmp), { recursive: true, force: true });
const seedDoc = JSON.parse(exported);
check(seedDoc.fixtures.length === 105 && seedDoc.fixtures.every((f: { id: string }) => /^gar-\d+$/.test(f.id)), 'export:seed still writes 105 gar- fixtures');
check(!/"gen-\d|kestrel\.test|demo\.[a-z]+@|svc_demo_/.test(exported), 'nothing from the generator appears in the seed export');

console.log(`\n${'='.repeat(60)}`);
console.log(`${checks} generator checks · ${total} generated alerts validated · ${GENERATOR_TEMPLATES.length} templates (${GENERATOR_TECHNIQUES.join(', ')}).`);
console.log(failures ? `${failures} problem(s).` : 'All generator checks passed.');
process.exit(failures ? 1 : 0);
