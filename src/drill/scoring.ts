// Triage drill scoring and progress. Pure functions (no React) so
// scripts/validate-drill.ts can test them directly.

import {
  DRILL_ALERTS, SEVERITIES, CATEGORIES, VERDICTS,
  type DrillAlert, type DrillCategory, type DrillSeverity, type DrillVerdict,
} from './alerts';

export const POINTS = { verdict: 50, severity: 20, severityNear: 10, technique: 30 } as const;
export const MAX_POINTS = POINTS.verdict + POINTS.severity + POINTS.technique; // 100

export interface DrillAnswer {
  verdict: DrillVerdict;
  severity: DrillSeverity;
  technique: string;
  notes?: string;
}

export interface DrillScore {
  total: number;
  verdict: number;
  severity: number;
  technique: number;
  verdictOk: boolean;
  severityOk: boolean;   // exact
  severityNear: boolean; // one step off
  techniqueOk: boolean;
}

export function scoreAnswer(alert: DrillAlert, a: DrillAnswer): DrillScore {
  const verdictOk = a.verdict === alert.answer.verdict;
  const dist = Math.abs(SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(alert.answer.severity));
  const severityOk = SEVERITIES.includes(a.severity) && dist === 0;
  const severityNear = SEVERITIES.includes(a.severity) && dist === 1;
  const techniqueOk = a.technique === alert.answer.technique || (alert.alsoAccept ?? []).includes(a.technique);
  const verdict = verdictOk ? POINTS.verdict : 0;
  const severity = severityOk ? POINTS.severity : severityNear ? POINTS.severityNear : 0;
  const technique = techniqueOk ? POINTS.technique : 0;
  return { total: verdict + severity + technique, verdict, severity, technique, verdictOk, severityOk, severityNear, techniqueOk };
}

// ---------------- progress (localStorage) ----------------

export const DRILL_KEY = 'garrison.drill.v1';

export interface DrillRecord extends DrillAnswer { score: number; at: string }
export interface DrillProgress { answers: Record<string, DrillRecord> }

function storage(): Storage | null {
  try { return typeof localStorage !== 'undefined' ? localStorage : null; } catch { return null; }
}

export function loadDrill(): DrillProgress {
  const s = storage();
  if (!s) return { answers: {} };
  try {
    const raw = JSON.parse(s.getItem(DRILL_KEY) ?? 'null');
    if (!raw || typeof raw !== 'object' || typeof raw.answers !== 'object' || raw.answers === null) return { answers: {} };
    // drop answers for alerts that no longer exist
    const known = new Set(DRILL_ALERTS.map((a) => a.id));
    const answers: Record<string, DrillRecord> = {};
    for (const [id, r] of Object.entries(raw.answers as Record<string, DrillRecord>)) if (known.has(id) && r && typeof r.score === 'number') answers[id] = r;
    return { answers };
  } catch { return { answers: {} }; }
}

export function saveDrill(p: DrillProgress): void {
  try { storage()?.setItem(DRILL_KEY, JSON.stringify(p)); } catch { /* storage full or blocked: keep going in memory */ }
}

export function recordDrill(p: DrillProgress, alert: DrillAlert, a: DrillAnswer): DrillProgress {
  const s = scoreAnswer(alert, a);
  const next: DrillProgress = { answers: { ...p.answers, [alert.id]: { ...a, score: s.total, at: new Date().toISOString() } } };
  saveDrill(next);
  return next;
}

export function resetDrill(): DrillProgress {
  try { storage()?.removeItem(DRILL_KEY); } catch { /* ignore */ }
  return { answers: {} };
}

// ---------------- summary / weak areas ----------------

export interface Bucket { key: string; label: string; answered: number; points: number; max: number; pct: number }

export interface DrillSummary {
  answered: number;
  total: number;
  points: number;
  max: number;
  pct: number;
  verdictAcc: number;   // % of answered with right verdict
  severityAcc: number;  // % exact
  techniqueAcc: number; // %
  byCategory: Bucket[];
  byVerdict: Bucket[];  // grouped by the CORRECT verdict
  /** Verdict confusions, e.g. "called a benign true positive a true positive" ×2. */
  confusions: { actual: DrillVerdict; chosen: DrillVerdict; count: number }[];
  missedTechniques: { id: string; alertId: string; chose: string }[];
  weakest: Bucket[];    // lowest-scoring buckets with at least 2 answers and under 80%
}

function pct(n: number, d: number): number { return d ? Math.round((n * 100) / d) : 0; }

export function summarize(p: DrillProgress, alerts: DrillAlert[] = DRILL_ALERTS): DrillSummary {
  const done = alerts.filter((a) => p.answers[a.id]);
  const scored = done.map((a) => ({ a, r: p.answers[a.id], s: scoreAnswer(a, p.answers[a.id]) }));
  const points = scored.reduce((t, x) => t + x.s.total, 0);
  const max = scored.length * MAX_POINTS;

  const bucket = (key: string, label: string, items: typeof scored): Bucket => {
    const pts = items.reduce((t, x) => t + x.s.total, 0);
    return { key, label, answered: items.length, points: pts, max: items.length * MAX_POINTS, pct: pct(pts, items.length * MAX_POINTS) };
  };
  const byCategory = CATEGORIES.map((c) => bucket(c.id, c.label, scored.filter((x) => x.a.category === c.id)));
  const byVerdict = VERDICTS.map((v) => bucket(v.id, v.label + 's', scored.filter((x) => x.a.answer.verdict === v.id)));

  const conf = new Map<string, { actual: DrillVerdict; chosen: DrillVerdict; count: number }>();
  for (const x of scored) {
    if (x.s.verdictOk) continue;
    const k = `${x.a.answer.verdict}>${x.r.verdict}`;
    const c = conf.get(k) ?? { actual: x.a.answer.verdict, chosen: x.r.verdict, count: 0 };
    c.count++; conf.set(k, c);
  }

  const weakest = [...byCategory, ...byVerdict]
    .filter((b) => b.answered >= 2 && b.pct < 80)
    .sort((a, b) => a.pct - b.pct)
    .slice(0, 3);

  return {
    answered: scored.length,
    total: alerts.length,
    points, max, pct: pct(points, max),
    verdictAcc: pct(scored.filter((x) => x.s.verdictOk).length, scored.length),
    severityAcc: pct(scored.filter((x) => x.s.severityOk).length, scored.length),
    techniqueAcc: pct(scored.filter((x) => x.s.techniqueOk).length, scored.length),
    byCategory, byVerdict,
    confusions: [...conf.values()].sort((a, b) => b.count - a.count),
    missedTechniques: scored.filter((x) => !x.s.techniqueOk).map((x) => ({ id: x.a.answer.technique, alertId: x.a.id, chose: x.r.technique })),
    weakest,
  };
}

// ---------------- helpers ----------------

/** Deterministic shuffle of an alert's technique options, so the right answer isn't always first. */
export function orderedOptions(alert: DrillAlert): string[] {
  let h = 2166136261;
  for (const ch of alert.id) h = Math.imul(h ^ ch.charCodeAt(0), 16777619);
  const a = [...alert.options];
  for (let i = a.length - 1; i > 0; i--) {
    h = Math.imul(h ^ (h >>> 13), 0x5bd1e995) >>> 0;
    const j = h % (i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

/** Decode a Base64 string; if it is UTF-16LE (PowerShell -enc), decode it as such. */
export function decodeBase64(input: string): string {
  const clean = input.trim().replace(/\s+/g, '');
  if (!clean) return '';
  const bin = atob(clean); // throws on invalid input
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  const looksUtf16 = bytes.length >= 4 && bytes.length % 2 === 0 &&
    bytes.filter((b, i) => i % 2 === 1 && b === 0).length >= bytes.length / 2 * 0.8;
  return new TextDecoder(looksUtf16 ? 'utf-16le' : 'utf-8').decode(bytes);
}
