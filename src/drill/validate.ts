// Per-alert checks for the triage drill, shared by scripts/validate-drill.ts
// (which runs them over the hand-written alerts) and the scenario generator
// (which runs them over every alert it builds, in the browser and on the
// command line, and rejects any that fail). One set of rules, two callers, so
// a generated alert can never be held to a lower standard than a written one.
//
// Pure functions, no React, no Node APIs.

import { ATTACK, ATTACK_TECHNIQUES, CATEGORIES, SEVERITIES, VERDICTS, type DrillAlert } from './alerts';
import type { Coach } from './coach';

/** Every problem with one alert and its coaching notes; empty when it is sound.
 *  Messages are prefixed with the alert id. */
export function alertProblems(a: DrillAlert, c: Coach | undefined): string[] {
  const out: string[] = [];
  const at = `${a.id}: `;
  const check = (ok: unknown, msg: string) => { if (!ok) out.push(at + msg); };

  check(a.title && a.source && a.time, 'missing title/source/time');
  check(a.fields.length >= 3, 'needs at least 3 raw fields');
  check(new Set(a.fields.map(([k]) => k)).size === a.fields.length, 'duplicate field name');
  check(CATEGORIES.some((x) => x.id === a.category), 'bad category');
  check([1, 2, 3].includes(a.difficulty), 'bad difficulty');
  check(VERDICTS.some((v) => v.id === a.answer.verdict), 'bad verdict');
  check(SEVERITIES.includes(a.answer.severity), 'bad severity');
  check(a.options.length === 4 && new Set(a.options).size === 4, 'needs 4 distinct options');
  check(a.options.includes(a.answer.technique), 'answer technique not among options');
  for (const t of [...a.options, ...(a.alsoAccept ?? [])]) check(ATTACK[t], `technique ${t} missing from ATTACK catalog`);
  for (const t of a.alsoAccept ?? []) check(a.options.includes(t), `alsoAccept ${t} not in options`);
  check(a.evidence.length >= 2 && a.nextStep.length > 20 && a.explain.length > 40, 'thin teaching content');
  // benign and false positives get informational/low severity; true positives at least low
  if (a.answer.verdict !== 'true_positive') check(['informational', 'low'].includes(a.answer.severity), 'non-TP should be informational/low');

  // mentor mode: every alert carries the senior analyst's coaching notes
  check(c, 'no coach notes (src/drill/coach/*.ts)');
  const coachText: string[] = [];
  if (c) {
    const giveaway = /\b(true positive|false positive|benign|malicious)\b/i;
    const sevWord = new RegExp(`\\b(${SEVERITIES.join('|')})[ -]severity\\b`, 'i');
    check(c.frame.length >= 80 && c.frame.length <= 600, `coach.frame should be 80-600 chars (${c.frame.length})`);
    check(c.ask.length >= 3 && c.ask.length <= 4, 'coach.ask needs 3-4 questions');
    for (const q of c.ask) check(q.trim().endsWith('?') && q.length >= 30, `coach.ask should be real questions: "${q.slice(0, 50)}"`);
    // shown before the answer: must not hand over the verdict, severity or technique
    for (const pre of [c.frame, ...c.ask]) {
      check(!giveaway.test(pre), `pre-answer coach text names a verdict: "${pre.slice(0, 60)}"`);
      check(!sevWord.test(pre), `pre-answer coach text names a severity: "${pre.slice(0, 60)}"`);
      check(!/\bT\d{4}\b/.test(pre), `pre-answer coach text names a technique id: "${pre.slice(0, 60)}"`);
    }
    const fieldNames = new Set(a.fields.map(([k]) => k));
    check(c.read.length >= 3 && c.read.length <= 6, 'coach.read needs 3-6 fields');
    for (const [k, v] of c.read) {
      check(fieldNames.has(k), `coach.read field "${k}" is not a field of this alert`);
      check(v.length >= 40, `coach.read note for "${k}" is thin`);
    }
    check(new Set(c.read.map(([k]) => k)).size === c.read.length, 'coach.read repeats a field');
    check(c.verdictWhy.length >= 100 && c.severityWhy.length >= 80, 'coach verdictWhy/severityWhy too thin');
    const noCredit = a.options.filter((t) => t !== a.answer.technique && !(a.alsoAccept ?? []).includes(t));
    check(Object.keys(c.whyNot).sort().join() === noCredit.sort().join(), `coach.whyNot must cover exactly ${noCredit.join(', ')}`);
    for (const [t, why] of Object.entries(c.whyNot)) check(why.length >= 50, `coach.whyNot ${t} is thin`);
    check(c.trap.length >= 80, 'coach.trap too thin');
    check(c.pivots.length >= 2 && c.pivots.length <= 4 && c.pivots.every((x) => x.length >= 50), 'coach.pivots needs 2-4 substantial pivots');
    check(c.habit.length >= 30 && c.habit.length <= 220, 'coach.habit should be one sentence (30-220 chars)');
    coachText.push(c.frame, ...c.ask, ...c.read.map(([, v]) => v), c.verdictWhy, c.severityWhy, ...Object.values(c.whyNot), c.trap, ...c.pivots, c.habit);
  }

  // fictional indicators only
  const text = alertText(a, coachText);
  for (const ip of text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? []) {
    const ok = /^10\./.test(ip) || /^192\.168\./.test(ip) || /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
      /^192\.0\.2\./.test(ip) || /^198\.51\.100\./.test(ip) || /^203\.0\.113\./.test(ip) || /^(127\.0\.0\.1|0\.0\.0\.0)$/.test(ip);
    check(ok, `IP ${ip} is not RFC 1918 / RFC 5737`);
  }
  for (const host of text.match(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|co|app|live|ru|cn|xyz|info)\b/gi) ?? []) {
    const ok = /(^|\.)example\.(com|net|org)$/i.test(host) || /(^|\.)kestreldynamics\.com$/i.test(host) || /(^|\.)worksuite-mail\.net$/i.test(host);
    check(ok, `domain ${host} is not fictional`);
  }
  return out;
}

function alertText(a: DrillAlert, coachText: string[]): string {
  return [a.title, a.source, ...a.fields.flat(), ...(a.context ?? []), ...a.evidence, a.nextStep, a.explain, ...coachText].join(' ');
}

/** Technique ids an alert and its coaching notes refer to, with where. */
export function techniqueUsesOf(a: DrillAlert, c: Coach | undefined): [string, string][] {
  return [
    [a.answer.technique, `${a.id} answer`],
    ...a.options.map((t): [string, string] => [t, `${a.id} options`]),
    ...(a.alsoAccept ?? []).map((t): [string, string] => [t, `${a.id} alsoAccept`]),
    ...Object.keys(c?.whyNot ?? {}).map((t): [string, string] => [t, `${a.id} coach.whyNot`]),
  ];
}

/** Stricter rules for alerts built by the generator, on top of alertProblems:
 *  only reserved documentation values, and technique ids that are current in
 *  the generated ATT&CK table. */
export function generatedProblems(a: DrillAlert, c: Coach | undefined): string[] {
  const out = alertProblems(a, c);
  const at = `${a.id}: `;
  if (!/^gen-\d{1,10}-\d{1,4}$/.test(a.id)) out.push(at + 'generated alert ids must look like gen-SEED-N');
  if (!/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(a.time)) out.push(at + 'time must be YYYY-MM-DD HH:MM:SS');
  for (const [t, where] of techniqueUsesOf(a, c)) {
    const entry = Object.prototype.hasOwnProperty.call(ATTACK_TECHNIQUES, t) ? ATTACK_TECHNIQUES[t] : undefined;
    if (!entry) out.push(at + `technique ${t} (${where}) is not in src/drill/attack.generated.json`);
    else if (entry.revoked) out.push(at + `technique ${t} (${where}) is revoked`);
  }
  const coachText = c ? [c.frame, ...c.ask, ...c.read.map(([, v]) => v), c.verdictWhy, c.severityWhy, ...Object.values(c.whyNot), c.trap, ...c.pivots, c.habit] : [];
  const text = alertText(a, coachText);
  // RFC 5737 documentation ranges only: not even private addresses
  for (const ip of text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? []) {
    if (!/^(192\.0\.2|198\.51\.100|203\.0\.113)\.(25[0-5]|2[0-4]\d|1?\d?\d)$/.test(ip)) out.push(at + `IP ${ip} is not in an RFC 5737 documentation range`);
  }
  // RFC 3849: any IPv6-looking token must sit in 2001:db8::/32
  for (const v6 of text.match(/\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b/gi) ?? []) {
    const colons = v6.split(':').length - 1;
    if ((v6.includes('::') || colons >= 3) && !/^2001:0?db8:/i.test(v6)) out.push(at + `IPv6 ${v6} is not in 2001:db8::/32 (RFC 3849)`);
  }
  // names under a real top-level domain must be example.* (RFC 2606); .test is reserved and always fine
  const tld = 'com|net|org|io|co|app|live|ru|cn|xyz|info|dev|cloud|online|site|top|biz|us|uk|de|fr|eu|me|tv|cc|gov|edu|mil|int|ai|tech|shop';
  for (const host of text.match(new RegExp(`\\b[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.(?:${tld})\\b`, 'gi')) ?? []) {
    if (!/(^|\.)example\.(com|net|org)$/i.test(host)) out.push(at + `name ${host} is not a reserved documentation name (example.com / .net / .org or .test)`);
  }
  return [...new Set(out)];
}
