// Drill progress over time: every submitted triage is recorded as one small
// event, in this browser only, and summarised per ATT&CK technique, per tactic,
// per alert pack and per difficulty tier (accuracy, note-grade average,
// recency). The summary drives the weak-spot list and the "practise these
// next" queue.
//
// Storage rules (the same ones the rest of the app follows, stated once here):
//   - localStorage, one key, versioned: garrison-drill-history-v1.
//   - Nothing personal is stored: an event holds an alert id, the answer key's
//     technique, pack, difficulty, scores and a timestamp. No name, no note
//     text, no free text of any kind.
//   - Whatever is read back is untrusted (it may be corrupt, hand-edited or
//     from an older version). It is validated field by field; anything that
//     does not pass is dropped and never used. A wrong version or shape
//     discards the lot.
//   - Size is capped: at most MAX_EVENTS events, oldest dropped first.
//   - An imported file is validated more strictly still: one bad event rejects
//     the whole file, and the file size is capped before it is parsed.
//
// Pure functions, no React, so scripts/test-progress.ts can test them.

import {
  ATTACK, ATTACK_TECHNIQUES, ALERT_PACK, DIFFICULTY_LABEL, DRILL_ALERTS, PACKS,
  type DrillAlert, type DrillDifficulty, type DrillPack,
} from './alerts';
import { scoreAnswer, type DrillAnswer } from './scoring';
import { hashSeed, mulberry32 } from './rng';

export const HISTORY_KEY = 'garrison-drill-history-v1';
export const HISTORY_VERSION = 1;
export const MAX_EVENTS = 2000;
/** Largest export file accepted by import, in bytes (and in characters). */
export const MAX_IMPORT_BYTES = 1024 * 1024;

export interface DrillEvent {
  /** Alert id: td-NN for a reviewed alert, gen-SEED-N for a generated one. */
  alert: string;
  /** ATT&CK technique of the alert's answer key. */
  technique: string;
  pack: DrillPack;
  difficulty: DrillDifficulty;
  /** Triage score, 0-100. */
  score: number;
  verdictOk: boolean;
  techniqueOk: boolean;
  /** Analyst-note rubric score, 0-100, or null when no note was written. */
  note: number | null;
  /** When it was submitted, epoch milliseconds. */
  at: number;
}

export interface DrillHistory { events: DrillEvent[] }

const EVENT_KEYS = ['alert', 'technique', 'pack', 'difficulty', 'score', 'verdictOk', 'techniqueOk', 'note', 'at'] as const;
const ALERT_ID = /^(td-\d{2,3}|gen-\d{1,10}-\d{1,4})$/;
const TECHNIQUE_ID = /^T\d{4}(\.\d{3})?$/;
const EARLIEST = Date.UTC(2020, 0, 1);
const DAY = 24 * 60 * 60 * 1000;
const ALERT_BY_ID = new Map(DRILL_ALERTS.map((a) => [a.id, a]));
const PACK_IDS = new Set<string>(PACKS.map((p) => p.id));

const isPlainObject = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x) && Object.getPrototypeOf(x) === Object.prototype;
const isScore = (x: unknown): x is number => typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= 100;

/** Why `x` is not a valid event, or null when it is. */
export function eventProblem(x: unknown, now: number): string | null {
  if (!isPlainObject(x)) return 'not an object';
  const keys = Object.keys(x);
  if (keys.length !== EVENT_KEYS.length || !EVENT_KEYS.every((k) => Object.prototype.hasOwnProperty.call(x, k))) return 'unexpected or missing fields';
  if (typeof x.alert !== 'string' || !ALERT_ID.test(x.alert)) return 'bad alert id';
  if (typeof x.technique !== 'string' || !TECHNIQUE_ID.test(x.technique) || !Object.prototype.hasOwnProperty.call(ATTACK_TECHNIQUES, x.technique)) return 'unknown technique';
  if (typeof x.pack !== 'string' || !PACK_IDS.has(x.pack)) return 'unknown pack';
  if (x.difficulty !== 1 && x.difficulty !== 2 && x.difficulty !== 3) return 'bad difficulty';
  if (!isScore(x.score)) return 'bad score';
  if (typeof x.verdictOk !== 'boolean' || typeof x.techniqueOk !== 'boolean') return 'bad flags';
  if (x.note !== null && !isScore(x.note)) return 'bad note score';
  if (typeof x.at !== 'number' || !Number.isInteger(x.at) || x.at < EARLIEST || x.at > now + DAY) return 'bad timestamp';
  const generated = x.alert.startsWith('gen-');
  if (generated !== (x.pack === 'generated')) return 'pack does not match the alert id';
  if (!generated && !ALERT_BY_ID.has(x.alert)) return 'no such alert';
  return null;
}

/** A clean copy of a validated event. For a reviewed alert the technique, pack
 *  and difficulty are taken from the alert itself, not from the stored value. */
function cleanEvent(x: Record<string, unknown>): DrillEvent {
  const known = ALERT_BY_ID.get(x.alert as string);
  return {
    alert: x.alert as string,
    technique: known ? known.answer.technique : (x.technique as string),
    pack: known ? ALERT_PACK[known.id] : 'generated',
    difficulty: known ? known.difficulty : (x.difficulty as DrillDifficulty),
    score: x.score as number,
    verdictOk: x.verdictOk as boolean,
    techniqueOk: x.techniqueOk as boolean,
    note: x.note as number | null,
    at: x.at as number,
  };
}

function capped(events: DrillEvent[]): DrillEvent[] {
  const sorted = [...events].sort((a, b) => a.at - b.at);
  return sorted.length > MAX_EVENTS ? sorted.slice(sorted.length - MAX_EVENTS) : sorted;
}

// ---------------- storage ----------------

function storage(): Storage | null {
  try { return typeof localStorage !== 'undefined' ? localStorage : null; } catch { return null; }
}

/** Read stored history. Never throws; anything invalid is left out. */
export function loadHistory(now: number = Date.now()): DrillHistory {
  try {
    const text = storage()?.getItem(HISTORY_KEY);
    if (typeof text !== 'string' || text.length > MAX_IMPORT_BYTES * 2) return { events: [] };
    const raw: unknown = JSON.parse(text);
    if (!isPlainObject(raw) || raw.v !== HISTORY_VERSION || !Array.isArray(raw.events)) return { events: [] };
    const events: DrillEvent[] = [];
    for (const e of raw.events.slice(-MAX_EVENTS * 2)) if (eventProblem(e, now) === null) events.push(cleanEvent(e as Record<string, unknown>));
    return { events: capped(events) };
  } catch { return { events: [] }; }
}

export function saveHistory(h: DrillHistory): void {
  try { storage()?.setItem(HISTORY_KEY, JSON.stringify({ v: HISTORY_VERSION, events: capped(h.events) })); } catch { /* storage full or blocked: keep going in memory */ }
}

export function resetHistory(): DrillHistory {
  try { storage()?.removeItem(HISTORY_KEY); } catch { /* ignore */ }
  return { events: [] };
}

/** Append one result and save. `pack` is needed only for alerts outside the
 *  reviewed set (generated practice). */
export function recordEvent(
  h: DrillHistory, alert: DrillAlert, answer: DrillAnswer, noteScore: number | null,
  now: number = Date.now(), pack: DrillPack = ALERT_PACK[alert.id] ?? 'generated',
): DrillHistory {
  const s = scoreAnswer(alert, answer);
  const candidate = {
    alert: alert.id, technique: alert.answer.technique, pack, difficulty: alert.difficulty,
    score: s.total, verdictOk: s.verdictOk, techniqueOk: s.techniqueOk,
    note: noteScore === null ? null : Math.round(noteScore), at: Math.round(now),
  };
  // the same check that guards reads also guards writes, so a bad value never reaches storage
  if (eventProblem(candidate, now) !== null) return h;
  const next = { events: capped([...h.events, cleanEvent(candidate)]) };
  saveHistory(next);
  return next;
}

// ---------------- export / import ----------------

export interface HistoryFile { app: 'garrison'; kind: 'drill-history'; v: number; exported_at: string; events: DrillEvent[] }
const FILE_KEYS = ['app', 'kind', 'v', 'exported_at', 'events'];

/** The learner's history as a JSON document (one event per line). */
export function exportHistory(h: DrillHistory, now: number = Date.now()): string {
  const events = capped(h.events);
  const head = JSON.stringify({ app: 'garrison', kind: 'drill-history', v: HISTORY_VERSION, exported_at: new Date(now).toISOString() });
  return `${head.slice(0, -1)},"events":[${events.length ? '\n' + events.map((e) => JSON.stringify(e)).join(',\n') + '\n' : ''}]}\n`;
}

export type ImportResult = { ok: true; history: DrillHistory } | { ok: false; error: string };

/** Validate an export file's text. The file is untrusted: any departure from
 *  the format rejects all of it, and nothing from a rejected file is kept. */
export function importHistory(text: unknown, now: number = Date.now()): ImportResult {
  if (typeof text !== 'string') return { ok: false, error: 'That is not a text file.' };
  if (text.length > MAX_IMPORT_BYTES) return { ok: false, error: `That file is too large (limit ${Math.round(MAX_IMPORT_BYTES / 1024)} KB).` };
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { return { ok: false, error: 'That file is not valid JSON.' }; }
  if (!isPlainObject(raw)) return { ok: false, error: 'That file is not a Garrison drill history export.' };
  const keys = Object.keys(raw);
  if (keys.length !== FILE_KEYS.length || !FILE_KEYS.every((k) => Object.prototype.hasOwnProperty.call(raw, k)) || raw.app !== 'garrison' || raw.kind !== 'drill-history') {
    return { ok: false, error: 'That file is not a Garrison drill history export.' };
  }
  if (raw.v !== HISTORY_VERSION) return { ok: false, error: `That export is version ${typeof raw.v === 'number' ? raw.v : '?'}; this build reads version ${HISTORY_VERSION}.` };
  if (typeof raw.exported_at !== 'string' || raw.exported_at.length > 40) return { ok: false, error: 'That file is not a Garrison drill history export.' };
  if (!Array.isArray(raw.events)) return { ok: false, error: 'That file has no list of results.' };
  if (raw.events.length > MAX_EVENTS) return { ok: false, error: `That file holds ${raw.events.length} results; the limit is ${MAX_EVENTS}.` };
  const events: DrillEvent[] = [];
  for (let i = 0; i < raw.events.length; i++) {
    const problem = eventProblem(raw.events[i], now);
    if (problem) return { ok: false, error: `Result ${i + 1} of ${raw.events.length} is not valid (${problem}). Nothing was imported.` };
    events.push(cleanEvent(raw.events[i] as Record<string, unknown>));
  }
  return { ok: true, history: { events: capped(events) } };
}

/** Combine two histories, dropping exact repeats (same alert at the same instant). */
export function mergeHistory(a: DrillHistory, b: DrillHistory): DrillHistory {
  const seen = new Set<string>();
  const events: DrillEvent[] = [];
  for (const e of [...a.events, ...b.events]) {
    const k = `${e.alert}|${e.at}`;
    if (!seen.has(k)) { seen.add(k); events.push(e); }
  }
  return { events: capped(events) };
}

// ---------------- summary ----------------

export const RECENT_N = 5;
export const WEAK_BELOW = 75;
export const STALE_DAYS = 14;

/** ATT&CK Enterprise tactics in kill-chain order, for display. */
const TACTIC_ORDER = [
  'reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence', 'privilege-escalation', 'stealth',
  'defense-evasion', 'defense-impairment', 'credential-access', 'discovery', 'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact',
];
export function tacticLabel(id: string): string {
  return id.split('-').map((w) => (w === 'and' ? 'and' : w[0].toUpperCase() + w.slice(1))).join(' ');
}
export function tacticsOf(technique: string): string[] {
  return Object.prototype.hasOwnProperty.call(ATTACK_TECHNIQUES, technique) ? ATTACK_TECHNIQUES[technique].tactics ?? [] : [];
}

export type StatKind = 'technique' | 'tactic' | 'pack' | 'difficulty';

export interface Stat {
  kind: StatKind;
  key: string;
  label: string;
  attempts: number;
  /** Mean triage score over every attempt, 0-100. */
  avg: number;
  /** Mean triage score over the last RECENT_N attempts: what the weak-spot list uses. */
  recent: number;
  verdictAcc: number;
  techniqueAcc: number;
  /** Mean note grade over attempts that had a note, or null when none did. */
  noteAvg: number | null;
  noteCount: number;
  /** Most recent attempt, epoch ms. */
  last: number;
  daysSince: number;
}

export interface HistorySummary {
  attempts: number;
  alerts: number;
  avg: number;
  verdictAcc: number;
  techniqueAcc: number;
  noteAvg: number | null;
  noteCount: number;
  last: number | null;
  byTechnique: Stat[];
  byTactic: Stat[];
  byPack: Stat[];
  byDifficulty: Stat[];
  /** Buckets with at least two attempts whose recent average is under WEAK_BELOW, weakest first. */
  weak: Stat[];
}

const mean = (xs: number[]): number => (xs.length ? Math.round(xs.reduce((a, b) => a + b, 0) / xs.length) : 0);
const share = (n: number, d: number): number => (d ? Math.round((n * 100) / d) : 0);

function stat(kind: StatKind, key: string, label: string, events: DrillEvent[], now: number): Stat {
  const notes = events.filter((e) => e.note !== null).map((e) => e.note as number);
  const last = events.length ? events[events.length - 1].at : 0;
  return {
    kind, key, label, attempts: events.length,
    avg: mean(events.map((e) => e.score)),
    recent: mean(events.slice(-RECENT_N).map((e) => e.score)),
    verdictAcc: share(events.filter((e) => e.verdictOk).length, events.length),
    techniqueAcc: share(events.filter((e) => e.techniqueOk).length, events.length),
    noteAvg: notes.length ? mean(notes) : null, noteCount: notes.length,
    last, daysSince: last ? Math.max(0, Math.floor((now - last) / DAY)) : 0,
  };
}

export function summarizeHistory(h: DrillHistory, now: number = Date.now()): HistorySummary {
  const events = [...h.events].sort((a, b) => a.at - b.at);
  const group = (keysOf: (e: DrillEvent) => string[]) => {
    const m = new Map<string, DrillEvent[]>();
    for (const e of events) for (const k of keysOf(e)) { const l = m.get(k) ?? []; l.push(e); m.set(k, l); }
    return m;
  };
  const byTechnique = [...group((e) => [e.technique])]
    .map(([k, es]) => stat('technique', k, `${k} ${ATTACK[k] ?? ATTACK_TECHNIQUES[k]?.name ?? ''}`.trim(), es, now))
    .sort((a, b) => a.recent - b.recent || b.attempts - a.attempts || a.key.localeCompare(b.key));
  // a technique that belongs to several tactics counts toward each of them
  const tactics = group((e) => tacticsOf(e.technique));
  const byTactic = [...tactics.keys()]
    .sort((a, b) => (TACTIC_ORDER.indexOf(a) + 100) % 100 - (TACTIC_ORDER.indexOf(b) + 100) % 100 || a.localeCompare(b))
    .map((k) => stat('tactic', k, tacticLabel(k), tactics.get(k)!, now));
  const packs = group((e) => [e.pack]);
  const byPack = PACKS.filter((p) => packs.has(p.id)).map((p) => stat('pack', p.id, p.label, packs.get(p.id)!, now));
  const diffs = group((e) => [String(e.difficulty)]);
  const byDifficulty = ([1, 2, 3] as DrillDifficulty[]).filter((d) => diffs.has(String(d)))
    .map((d) => stat('difficulty', String(d), `${DIFFICULTY_LABEL[d]} tier`, diffs.get(String(d))!, now));

  const weak = [...byTechnique, ...byTactic, ...byPack, ...byDifficulty]
    .filter((s) => s.attempts >= 2 && s.recent < WEAK_BELOW)
    .sort((a, b) => a.recent - b.recent || b.attempts - a.attempts)
    .slice(0, 8);

  const notes = events.filter((e) => e.note !== null).map((e) => e.note as number);
  return {
    attempts: events.length,
    alerts: new Set(events.map((e) => e.alert)).size,
    avg: mean(events.map((e) => e.score)),
    verdictAcc: share(events.filter((e) => e.verdictOk).length, events.length),
    techniqueAcc: share(events.filter((e) => e.techniqueOk).length, events.length),
    noteAvg: notes.length ? mean(notes) : null, noteCount: notes.length,
    last: events.length ? events[events.length - 1].at : null,
    byTechnique, byTactic, byPack, byDifficulty, weak,
  };
}

// ---------------- practise these next ----------------

export interface QueueItem { id: string; weight: number; reason: string }

/** Up to `count` reviewed alerts to practise next, drawn at random with odds
 *  weighted toward weak techniques, tactics, packs and tiers, toward anything
 *  not practised for a while, and toward alerts not yet seen. The draw is
 *  seeded from the history, so the queue stays put until a new result lands. */
export function practiceQueue(h: DrillHistory, count = 10, now: number = Date.now(), pool: DrillAlert[] = DRILL_ALERTS): QueueItem[] {
  const s = summarizeHistory(h, now);
  const lookup = (stats: Stat[]) => new Map(stats.map((x) => [x.key, x]));
  const tech = lookup(s.byTechnique), tactic = lookup(s.byTactic), pack = lookup(s.byPack), diff = lookup(s.byDifficulty);
  const gap = (x: Stat | undefined) => (x && x.attempts ? (100 - x.recent) / 100 : 0);
  const seenAlerts = new Set(h.events.map((e) => e.alert));

  const weighted = pool.map((a) => {
    const t = tech.get(a.answer.technique);
    const tacticStats = tacticsOf(a.answer.technique).map((k) => tactic.get(k)).filter((x): x is Stat => !!x);
    const worstTactic = tacticStats.sort((x, y) => x.recent - y.recent)[0];
    const p = pack.get(ALERT_PACK[a.id] ?? '');
    const d = diff.get(String(a.difficulty));
    const parts: [number, string][] = [
      [4 * gap(t), t ? `${a.answer.technique}: ${t.recent}% over your last ${Math.min(t.attempts, RECENT_N)}` : ''],
      [1.5 * gap(worstTactic), worstTactic ? `${worstTactic.label}: ${worstTactic.recent}%` : ''],
      [2 * gap(p), p ? `${p.label}: ${p.recent}%` : ''],
      [1 * gap(d), d ? `${d.label}: ${d.recent}%` : ''],
      [t && t.daysSince >= STALE_DAYS ? 0.6 : 0, t ? `${a.answer.technique} not practised for ${t.daysSince} days` : ''],
      [seenAlerts.has(a.id) ? 0 : 0.5, 'not attempted yet'],
    ];
    const top = [...parts].sort((x, y) => y[0] - x[0])[0];
    return { id: a.id, weight: 0.25 + parts.reduce((sum, [w]) => sum + w, 0), reason: top[0] > 0 ? top[1] : 'mixed practice' };
  });

  const rng = mulberry32(hashSeed(`${h.events.length}:${s.last ?? 0}`));
  const out: QueueItem[] = [];
  const left = [...weighted];
  while (out.length < count && left.length) {
    const total = left.reduce((sum, x) => sum + x.weight, 0);
    let r = rng() * total;
    let i = 0;
    while (i < left.length - 1 && r >= left[i].weight) { r -= left[i].weight; i++; }
    out.push(left.splice(i, 1)[0]);
  }
  return out;
}
