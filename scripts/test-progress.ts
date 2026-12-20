/* Unit tests for drill progress tracking (src/drill/history.ts): recording,
 * storage validation, size caps, export / import, summaries and the practice
 * queue.
 *
 * Run: npm run test:progress
 */
import { ALERT_PACK, DRILL_ALERTS, PACKS, VERDICTS, type DrillAlert } from '../src/drill/alerts';
import {
  HISTORY_KEY, HISTORY_VERSION, MAX_EVENTS, MAX_IMPORT_BYTES, RECENT_N, WEAK_BELOW,
  eventProblem, exportHistory, importHistory, loadHistory, mergeHistory, practiceQueue, recordEvent, resetHistory, saveHistory,
  summarizeHistory, tacticsOf, type DrillEvent, type DrillHistory,
} from '../src/drill/history';

let failures = 0;
let checks = 0;
function check(ok: unknown, msg: string) { checks++; if (!ok) { failures++; console.log('✗ ' + msg); } }

const mem = new Map<string, string>();
(globalThis as any).localStorage = {
  getItem: (k: string) => mem.get(k) ?? null, setItem: (k: string, v: string) => { mem.set(k, v); },
  removeItem: (k: string) => { mem.delete(k); }, clear: () => mem.clear(), key: () => null, length: 0,
};

const NOW = Date.UTC(2026, 11, 20, 12);
const DAY = 86_400_000;
const alertById = (id: string): DrillAlert => DRILL_ALERTS.find((a) => a.id === id)!;
const wrong = (a: DrillAlert) => ({
  verdict: VERDICTS.find((v) => v.id !== a.answer.verdict)!.id,
  severity: a.answer.severity,
  technique: a.options.find((t) => t !== a.answer.technique && !(a.alsoAccept ?? []).includes(t))!,
});
const good: DrillEvent = { alert: 'td-22', technique: 'T1110.003', pack: 'core', difficulty: 1, score: 100, verdictOk: true, techniqueOk: true, note: 80, at: NOW };

// ---------------- key and shape ----------------
check(/^garrison-[a-z-]+-v\d+$/.test(HISTORY_KEY) && HISTORY_KEY.endsWith(`-v${HISTORY_VERSION}`), 'storage key is garrison-…-vN and carries the version');

// ---------------- event validation ----------------
check(eventProblem(good, NOW) === null, 'a well-formed event is accepted');
const bad: [string, unknown][] = [
  ['null', null], ['array', []], ['string', 'x'], ['number', 3],
  ['extra field', { ...good, name: 'Sam' }],
  ['missing field', (({ note, ...rest }) => rest)(good)],
  ['free text smuggled into alert', { ...good, alert: 'td-22<script>' }],
  ['unknown alert', { ...good, alert: 'td-999' }],
  ['alert id too long', { ...good, alert: 'gen-12345678901-1', pack: 'generated' }],
  ['unknown technique', { ...good, technique: 'T9999' }],
  ['prototype key as technique', { ...good, technique: 'constructor' }],
  ['unknown pack', { ...good, pack: 'secret' }],
  ['generated id with a reviewed pack', { ...good, alert: 'gen-1-1' }],
  ['reviewed id with the generated pack', { ...good, pack: 'generated' }],
  ['difficulty 4', { ...good, difficulty: 4 }],
  ['difficulty as string', { ...good, difficulty: '1' }],
  ['score 101', { ...good, score: 101 }],
  ['score -1', { ...good, score: -1 }],
  ['fractional score', { ...good, score: 50.5 }],
  ['NaN score', { ...good, score: NaN }],
  ['score as string', { ...good, score: '100' }],
  ['flag as number', { ...good, verdictOk: 1 }],
  ['note 500', { ...good, note: 500 }],
  ['note as text', { ...good, note: 'my note text' }],
  ['timestamp far in the future', { ...good, at: NOW + 3 * DAY }],
  ['timestamp before 2020', { ...good, at: 1000 }],
  ['timestamp as ISO text', { ...good, at: '2026-12-20T00:00:00Z' }],
  ['infinite timestamp', { ...good, at: Infinity }],
];
for (const [name, value] of bad) check(eventProblem(value, NOW) !== null, `invalid event should be rejected: ${name}`);
check(eventProblem(Object.assign(Object.create({ evil: 1 }), good), NOW) !== null, 'an object with a foreign prototype is rejected');
check(eventProblem({ ...good, alert: 'gen-42-3', pack: 'generated' }, NOW) === null, 'a generated-practice event is accepted');

// ---------------- load: bad or old data is discarded, never trusted ----------------
check(loadHistory(NOW).events.length === 0, 'empty storage loads empty history');
for (const [name, text] of [
  ['not JSON', '{not json'], ['null', 'null'], ['a list', '[]'], ['a string', '"x"'],
  ['no version', JSON.stringify({ events: [good] })],
  ['old version', JSON.stringify({ v: 0, events: [good] })],
  ['future version', JSON.stringify({ v: HISTORY_VERSION + 1, events: [good] })],
  ['events not a list', JSON.stringify({ v: HISTORY_VERSION, events: { 0: good } })],
  ['oversized blob', JSON.stringify({ v: HISTORY_VERSION, events: [good], pad: 'x'.repeat(MAX_IMPORT_BYTES * 2) })],
] as [string, string][]) {
  mem.set(HISTORY_KEY, text);
  check(loadHistory(NOW).events.length === 0, `stored data that is ${name} loads as empty`);
}
mem.set(HISTORY_KEY, JSON.stringify({ v: HISTORY_VERSION, events: [good, { ...good, score: 999 }, 'junk', null, { ...good, at: NOW - DAY, name: 'x' }, { ...good, at: NOW - 2 * DAY }] }));
const mixed = loadHistory(NOW);
check(mixed.events.length === 2 && mixed.events.every((e) => e.score === 100), 'invalid events are dropped one by one, valid ones kept');
check(mixed.events[0].at < mixed.events[1].at, 'loaded events are in time order');
// values that can be derived from the alert are taken from the alert, not from storage
mem.set(HISTORY_KEY, JSON.stringify({ v: HISTORY_VERSION, events: [{ ...good, technique: 'T1003.001', pack: 'endpoint', difficulty: 3 }] }));
const derived = loadHistory(NOW).events[0];
check(derived.technique === 'T1110.003' && derived.pack === 'core' && derived.difficulty === alertById('td-22').difficulty, 'a reviewed alert\'s technique, pack and difficulty come from the alert itself');
// over the cap: only the newest are kept
mem.set(HISTORY_KEY, JSON.stringify({ v: HISTORY_VERSION, events: Array.from({ length: MAX_EVENTS + 50 }, (_, i) => ({ ...good, at: NOW - (MAX_EVENTS + 50 - i) * 1000 })) }));
const over = loadHistory(NOW);
check(over.events.length === MAX_EVENTS && over.events[over.events.length - 1].at === NOW - 1000, 'loading more than the cap keeps the newest MAX_EVENTS');

// ---------------- record ----------------
mem.clear();
let h: DrillHistory = resetHistory();
const [a1, a2, a3] = ['td-22', 'td-02', 'td-40'].map(alertById);
h = recordEvent(h, a1, a1.answer, 82.4, NOW - 3 * DAY);
h = recordEvent(h, a1, wrong(a1), null, NOW - 2 * DAY);
h = recordEvent(h, a2, a2.answer, null, NOW - DAY);
h = recordEvent(h, a3, wrong(a3), 40, NOW);
check(h.events.length === 4 && loadHistory(NOW).events.length === 4, 'recorded events persist');
check(h.events[0].note === 82 && h.events[1].note === null, 'note grade is rounded, and null when no note was written');
check(h.events[0].score === 100 && h.events[0].verdictOk && h.events[1].score < 100 && !h.events[1].verdictOk && !h.events[1].techniqueOk, 'scores and flags come from scoreAnswer');
check(h.events.every((e) => e.pack === ALERT_PACK[e.alert]), 'pack is recorded from the alert');
const stored = JSON.parse(mem.get(HISTORY_KEY)!);
check(stored.v === HISTORY_VERSION && Object.keys(stored).sort().join() === 'events,v', 'stored document is { v, events } and nothing else');
check(stored.events.every((e: object) => Object.keys(e).sort().join() === 'alert,at,difficulty,note,pack,score,technique,techniqueOk,verdictOk'), 'a stored event holds only ids, scores, flags and a time: no free text');
check(!/notes?"\s*:\s*"/.test(mem.get(HISTORY_KEY)!), 'no note text is stored');
check(recordEvent(h, a1, a1.answer, 150, NOW).events.length === h.events.length, 'an out-of-range note score is refused, not stored');
check(recordEvent(h, { ...a1, id: 'not an id' }, a1.answer, null, NOW).events.length === h.events.length, 'an alert with a malformed id is refused');
// cap on write
let big: DrillHistory = { events: Array.from({ length: MAX_EVENTS }, (_, i) => ({ ...good, at: NOW - DAY - (MAX_EVENTS - i) * 1000 })) };
big = recordEvent(big, a2, a2.answer, null, NOW);
check(big.events.length === MAX_EVENTS && big.events[big.events.length - 1].alert === 'td-02', 'recording past the cap drops the oldest event');
check(mem.get(HISTORY_KEY)!.length < MAX_IMPORT_BYTES, `a full history fits the size budget (${mem.get(HISTORY_KEY)!.length} chars)`);
saveHistory(h);

// ---------------- export / import ----------------
const file = exportHistory(h, NOW);
check(file.length < MAX_IMPORT_BYTES && exportHistory(big, NOW).length < MAX_IMPORT_BYTES, 'a full export fits under the import size cap');
const parsed = JSON.parse(file);
check(parsed.app === 'garrison' && parsed.kind === 'drill-history' && parsed.v === HISTORY_VERSION && parsed.events.length === 4, 'export has the expected envelope');
const round = importHistory(file, NOW);
check(round.ok && JSON.stringify(round.history) === JSON.stringify(h), 'export then import gives back the same history');
const rejects: [string, unknown][] = [
  ['not a string', 42],
  ['not JSON', 'hello'],
  ['a list', '[]'],
  ['wrong app', JSON.stringify({ ...parsed, app: 'other' })],
  ['wrong kind', JSON.stringify({ ...parsed, kind: 'progress' })],
  ['wrong version', JSON.stringify({ ...parsed, v: 2 })],
  ['extra top-level key', JSON.stringify({ ...parsed, settings: { unlockAll: true } })],
  ['missing key', JSON.stringify({ app: parsed.app, kind: parsed.kind, v: parsed.v, events: parsed.events })],
  ['events not a list', JSON.stringify({ ...parsed, events: 'all' })],
  ['one bad event among good ones', JSON.stringify({ ...parsed, events: [...parsed.events, { ...good, score: 1000 }] })],
  ['event with an extra field', JSON.stringify({ ...parsed, events: [{ ...good, html: '<img src=x onerror=alert(1)>' }] })],
  ['too many events', JSON.stringify({ ...parsed, events: Array.from({ length: MAX_EVENTS + 1 }, () => good) })],
  ['too large', ' '.repeat(MAX_IMPORT_BYTES + 1)],
  ['__proto__ payload', '{"app":"garrison","kind":"drill-history","v":1,"exported_at":"x","events":[],"__proto__":{"polluted":true}}'],
];
for (const [name, text] of rejects) {
  const r = importHistory(text, NOW);
  check(!r.ok && r.error.length > 10, `import should reject a file that is ${name}`);
}
check(({} as any).polluted === undefined, 'import never touches Object.prototype');
const partial = importHistory(JSON.stringify({ ...parsed, events: [good, { ...good, score: 1000 }] }), NOW);
check(!partial.ok && /Nothing was imported/.test(partial.error), 'one bad event rejects the whole file and says so');
check(loadHistory(NOW).events.length === 4, 'a rejected import leaves stored history untouched');
const merged = mergeHistory(h, h);
check(merged.events.length === 4, 'merging a history with itself adds nothing');
check(mergeHistory(h, { events: [{ ...good, at: NOW - 5 * DAY }] }).events.length === 5, 'merging adds results that are new');
check(mergeHistory(big, big).events.length === MAX_EVENTS, 'a merge is capped too');

// ---------------- summary ----------------
const s = summarizeHistory(h, NOW);
check(s.attempts === 4 && s.alerts === 3, 'summary counts attempts and distinct alerts');
check(s.noteCount === 2 && s.noteAvg === 61, `note average covers only attempts with a note (got ${s.noteAvg} over ${s.noteCount})`);
const spray = s.byTechnique.find((t) => t.key === 'T1110.003')!;
check(spray.attempts === 2 && spray.avg === Math.round((100 + h.events[1].score) / 2) && spray.daysSince === 2, 'per-technique stat: attempts, average, recency');
check(spray.noteAvg === 82 && spray.noteCount === 1, 'per-technique note average');
for (const tactic of tacticsOf(a2.answer.technique)) check(s.byTactic.some((t) => t.key === tactic), `per-tactic stats include ${tactic}`);
check(s.byPack.map((p) => p.key).join() === PACKS.filter((p) => ['core', 'endpoint'].includes(p.id)).map((p) => p.id).join(), `per-pack stats cover the packs practised (${s.byPack.map((p) => p.key).join()})`);
check(s.byPack.reduce((t, p) => t + p.attempts, 0) === 4 && s.byDifficulty.reduce((t, d) => t + d.attempts, 0) === 4, 'pack and tier buckets each account for every attempt');
check(s.weak.every((w) => w.attempts >= 2 && w.recent < WEAK_BELOW), 'weak spots need two attempts and a recent average under the bar');
check(s.weak.some((w) => w.kind === 'technique' && w.key === 'T1110.003'), 'a technique answered right then wrong is a weak spot');
// recency: an old run of failures followed by RECENT_N clean attempts is no longer weak
let recovering: DrillHistory = { events: [] };
for (let i = 0; i < 6; i++) recovering = { events: [...recovering.events, { ...good, score: 0, verdictOk: false, techniqueOk: false, at: NOW - (40 - i) * DAY }] };
for (let i = 0; i < RECENT_N; i++) recovering = { events: [...recovering.events, { ...good, at: NOW - (5 - i) * DAY }] };
const rec = summarizeHistory(recovering, NOW).byTechnique[0];
check(rec.recent === 100 && rec.avg < 60 && !summarizeHistory(recovering, NOW).weak.some((w) => w.kind === 'technique'), 'weak spots follow recent attempts, not the all-time average');
check(summarizeHistory({ events: [] }, NOW).attempts === 0 && summarizeHistory({ events: [] }, NOW).noteAvg === null, 'an empty history summarises cleanly');

// ---------------- practice queue ----------------
const q = practiceQueue(h, 10, NOW);
check(q.length === 10 && new Set(q.map((x) => x.id)).size === 10, 'the queue holds ten distinct alerts');
check(q.every((x) => DRILL_ALERTS.some((a) => a.id === x.id) && x.reason.length > 3), 'every queue entry is a reviewed alert with a reason');
check(JSON.stringify(practiceQueue(h, 10, NOW)) === JSON.stringify(q), 'the queue is stable for the same history');
check(practiceQueue({ events: [] }, 10, NOW).length === 10, 'an empty history still gives a queue');
check(practiceQueue(h, 500, NOW).length === DRILL_ALERTS.length, 'the queue never exceeds the pool');
// weighting: fail every credential-access alert, ace the rest, and the queue should lean toward them
let skew: DrillHistory = { events: [] };
let t = NOW - 30 * DAY;
for (const a of DRILL_ALERTS) {
  const weakOne = tacticsOf(a.answer.technique).includes('credential-access');
  for (let i = 0; i < 2; i++) {
    skew = { events: [...skew.events, { alert: a.id, technique: a.answer.technique, pack: ALERT_PACK[a.id], difficulty: a.difficulty, score: weakOne ? 0 : 100, verdictOk: !weakOne, techniqueOk: !weakOne, note: null, at: (t += 60_000) }] };
  }
}
const weakIds = new Set(DRILL_ALERTS.filter((a) => tacticsOf(a.answer.technique).includes('credential-access')).map((a) => a.id));
const baseRate = weakIds.size / DRILL_ALERTS.length;
let hits = 0; let draws = 0;
for (let i = 0; i < 40; i++) { // forty different seeds, via forty different history lengths
  const variant = { events: skew.events.slice(i) };
  for (const item of practiceQueue(variant, 10, NOW)) { draws++; if (weakIds.has(item.id)) hits++; }
}
check(hits / draws > baseRate * 2, `the queue should favour weak areas (weak share ${(hits / draws).toFixed(2)} vs base rate ${baseRate.toFixed(2)})`);
check(practiceQueue(skew, 10, NOW).some((x) => /%/.test(x.reason)), 'queue reasons cite the weak area and its score');

// ---------------- reset, and storage that throws ----------------
h = resetHistory();
check(!mem.has(HISTORY_KEY) && loadHistory(NOW).events.length === 0, 'reset removes the stored history');
(globalThis as any).localStorage = { getItem: () => { throw new Error('blocked'); }, setItem: () => { throw new Error('blocked'); }, removeItem: () => { throw new Error('blocked'); } };
let ok = true;
try { loadHistory(NOW); const r = recordEvent({ events: [] }, a1, a1.answer, null, NOW); ok = r.events.length === 1; resetHistory(); } catch { ok = false; }
check(ok, 'blocked storage does not throw, and the session carries on in memory');

console.log(`\n${'='.repeat(60)}`);
console.log(`${checks} progress checks.`);
console.log(failures ? `${failures} problem(s).` : 'All progress checks passed.');
process.exit(failures ? 1 : 0);
