// Report grading for the triage drill: score the analyst note a learner writes
// against a rubric derived from the alert itself.
//
// There is no hand-written answer key per alert. The rubric is built from data
// every alert already carries: its raw fields and enrichment (the evidence a
// note should cite), its title and ATT&CK technique (what happened), its
// verdict and severity, its next step (the action and whether it is escalated)
// and, when present, the coaching notes (which fields decide the call).
//
// This is rubric matching, not a judgement of prose. It looks for this alert's
// own field values and for standard triage wording; it cannot tell a clear
// note from an unclear one that happens to contain the right terms, and the UI
// says so. It is deterministic, runs entirely in the browser, uses no network
// and no AI, and treats the note as plain text: nothing in a note is executed
// or interpreted, and no input can raise an error or change another score.
//
// Pure functions, no React, so scripts/test-grading.ts can test them.

import { ATTACK, VERDICTS, SEVERITIES, type DrillAlert, type DrillSeverity, type DrillVerdict } from './alerts';
import { coachFor, type Coach } from './coach';

/** Notes longer than this are cut before grading (and the textarea stops here). */
export const MAX_NOTE_CHARS = 2000;

export type RubricId = 'what' | 'evidence' | 'verdict' | 'action' | 'escalation' | 'clarity';

export const RUBRIC_POINTS: Record<RubricId, number> = {
  what: 20, evidence: 30, verdict: 15, action: 15, escalation: 10, clarity: 10,
};
export const NOTE_MAX_POINTS = 100;

export const RUBRIC_LABEL: Record<RubricId, string> = {
  what: 'What happened',
  evidence: 'Evidence cited',
  verdict: 'Verdict and severity',
  action: 'Action taken',
  escalation: 'Escalation',
  clarity: 'Clarity and brevity',
};

export interface RubricLine {
  id: RubricId;
  label: string;
  points: number;
  max: number;
  /** What the note did, in plain words ("You cited client_ip (198.51.100.23)."). */
  hits: string[];
  /** What it did not do. */
  misses: string[];
}

export interface NoteGrade {
  total: number;
  max: number;
  words: number;
  /** True when there was nothing to grade. */
  empty: boolean;
  lines: RubricLine[];
}

export interface RubricField { name: string; value: string; atoms: string[]; key: boolean }
export type EscalationMode = 'required' | 'none' | 'either';

export interface NoteRubric {
  subjectTerms: string[];
  technique: string;
  fields: RubricField[];
  contextAtoms: string[];
  verdict: DrillVerdict;
  severity: DrillSeverity;
  actions: { id: string; label: string }[];
  escalation: { mode: EscalationMode; targets: string[] };
}

// ---------------- text helpers ----------------

/** Lower-case, cap the length, and flatten typographic quotes and dashes. */
export function normalizeNote(note: unknown): string {
  if (typeof note !== 'string') return '';
  return note.slice(0, MAX_NOTE_CHARS)
    .replace(/[\u2018\u2019]/g, "'").replace(/[\u201C\u201D]/g, '"').replace(/[\u2013\u2014]/g, '-')
    .toLowerCase();
}

const isWordChar = (c: string | undefined) => c !== undefined && /[a-z0-9]/.test(c);

/** True when `needle` occurs in `hay` as a whole token (both already lower-case). */
function hasToken(hay: string, needle: string): boolean {
  if (!needle) return false;
  let from = 0;
  for (;;) {
    const i = hay.indexOf(needle, from);
    if (i === -1) return false;
    if (!isWordChar(hay[i - 1]) && !isWordChar(hay[i + needle.length])) return true;
    from = i + 1;
  }
}

const STOP = new Set([
  'about', 'above', 'after', 'again', 'against', 'also', 'another', 'around', 'based', 'because', 'been', 'before', 'being',
  'between', 'both', 'could', 'does', 'during', 'each', 'event', 'first', 'from', 'have', 'into', 'like', 'many', 'more',
  'most', 'much', 'over', 'possible', 'same', 'seen', 'should', 'some', 'such', 'than', 'that', 'their', 'them', 'then',
  'there', 'these', 'this', 'through', 'under', 'used', 'using', 'very', 'were', 'what', 'when', 'where', 'which', 'while',
  'will', 'with', 'would', 'your', 'observed', 'detected', 'detection', 'alert', 'rule',
]);

/** Crude stem so "forwards" / "forwarding" / "forwarded" match "forward". */
function stem(w: string): string {
  if (w.length > 6 && w.endsWith('ing')) return w.slice(0, -3);
  if (w.length > 5 && w.endsWith('ed')) return w.slice(0, -2);
  if (w.length > 4 && /(ch|sh|x|ss|z)es$/.test(w)) return w.slice(0, -2);
  if (w.length > 4 && w.endsWith('s') && !w.endsWith('ss')) return w.slice(0, -1);
  return w;
}

function contentStems(text: string): string[] {
  const out: string[] = [];
  for (const w of text.toLowerCase().split(/[^a-z0-9]+/)) {
    if (w.length < 4 || STOP.has(w) || /^\d+$/.test(w)) continue;
    const s = stem(w);
    if (!out.includes(s)) out.push(s);
  }
  return out;
}

// ---------------- evidence atoms ----------------

/** Tokens too common in log values to count as citing a specific field. */
const GENERIC = new Set([
  'windows', 'system32', 'syswow64', 'program', 'files', 'users', 'appdata', 'local', 'roaming', 'temp', 'microsoft',
  'office', 'root', 'http', 'https', 'true', 'false', 'none', 'null', 'medium', 'high', 'low', 'critical', 'informational',
  'user', 'users', 'mode', 'service', 'start', 'type', 'logon', 'event', 'kestrel', 'local', 'default', 'system', 'unknown',
  'success', 'failure', 'allow', 'deny', 'http/1.1', 'from', 'with', 'after', 'then', 'over', 'this', 'that', 'the', 'and',
  'downloads', 'public', 'programdata', 'c:', 'd:', 'www', 'com', 'net', 'org',
]);

const RUNNABLE = /\.(exe|dll|ps1|bat|cmd|js|vbs|hta|msi|lnk|docm|xlsm|sh|py)$/;
const WHO_FIELD = /user|account|subject|owner|recipient|reported|sender|^from$|^to$/i;
const MAX_ATOMS = 14;

/** The distinctive pieces of a log value: addresses, host names, file names,
 *  account names, ids and numbers. Citing any one of them cites the field. */
export function atomsOf(value: string, fieldName = '', prose = false): string[] {
  const out: string[] = [];
  const add = (a: string) => { if (a.length >= 2 && !GENERIC.has(a) && !out.includes(a) && out.length < MAX_ATOMS) out.push(a); };
  const tokens = value.slice(0, 4000).split(/[\s,;()"'<>|=\[\]{}\\/]+/)
    .map((t) => t.replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, ''))
    .filter(Boolean);
  const short = !prose && tokens.length <= 3;
  const who = !prose && WHO_FIELD.test(fieldName);
  // DOMAIN\account: the account name is evidence wherever it appears
  for (const m of value.slice(0, 4000).matchAll(/[A-Z][A-Z0-9_-]{2,}\\([a-z][a-z0-9._-]{3,40})/g)) add(m[1].toLowerCase());
  for (const raw of tokens) {
    const t = raw.toLowerCase();
    if (GENERIC.has(t)) continue;
    const hasDigit = /\d/.test(t);
    const hasJoin = /[.\-_@:]/.test(t);
    const distinctive =
      (hasDigit && t.length >= 2) ||
      (hasJoin && t.length >= 4) ||
      (!prose && t.length >= 5 && /[A-Z]/.test(raw)) ||
      ((short || who) && t.length >= 4);
    if (!distinctive) continue;
    add(t);
    if (RUNNABLE.test(t)) { const base = t.replace(RUNNABLE, ''); if (base.length >= 5) add(base); }
    const at = t.indexOf('@');
    if (at > 3) add(t.slice(0, at));
    const dot = t.indexOf('.');
    if (dot > 3 && /[\d-]/.test(t.slice(0, dot)) && !/^\d+$/.test(t.slice(0, dot))) add(t.slice(0, dot));
  }
  return out;
}

// ---------------- rubric ----------------

/** Action families a next step can contain. `re` is tested against lower-case text. */
const ACTIONS: { id: string; label: string; re: RegExp }[] = [
  { id: 'contain', label: 'contain or isolate the host', re: /\bcontain|\bisolat|\bquarantin/ },
  { id: 'block', label: 'block the indicator', re: /\bblock|\bsinkhole|\brate-limit|\bdeny ?list/ },
  { id: 'reset', label: 'reset or revoke the account access', re: /\breset|\brotat|\brevok|\bdisabl|\bdeactivat|\bfreez|\brecall|\bclear(ed|ing)? (the )?sessions?|\block(ed)? the account/ },
  { id: 'collect', label: 'collect or preserve evidence', re: /\bcollect|\bpreserv|\bexport|\bpull(ed|ing)?\b|\bacquir/ },
  { id: 'purge', label: 'remove the message, rule or file', re: /\bpurg|\bremov|\bdelet|\bpull(ed|ing)? (the )?(message|email)/ },
  { id: 'close', label: 'close the alert', re: /\bclos(e|ed|ing)\b|\bno further action/ },
  { id: 'tune', label: 'ask for the detection to be tuned', re: /\btun(e|ed|ing)\b|\bsuppress|\bexclu|\ballow-?list|\bexception|detection engineer/ },
  { id: 'verify', label: 'confirm with the owner or a second source', re: /\bconfirm|\bverif|\bvalidat/ },
  { id: 'scope', label: 'scope: look for the same thing elsewhere', re: /\bhunt|\bsearch|\bscope|\bfind (every|all|what|the)|\bcheck (the other|every|all|other|shares|what|none|those)/ },
  { id: 'notify', label: 'tell the people who need to know', re: /\bnotif|\bwarn|\bcall(ed|ing)?\b|\bcontact|\bthank|\breport(ed|ing)? (it|this|the)/ },
];

const TARGETS: { label: string; re: RegExp }[] = [
  { label: 'Tier 2', re: /\btier ?(2|ii|two)\b|\bt2\b|\bl2\b|\blevel ?2\b/ },
  { label: 'incident response', re: /\bir\b|\bcirt\b|\bcsirt\b|incident response|major incident|incident commander/ },
  { label: 'HR', re: /\bhr\b|human resources/ },
  { label: 'Legal', re: /\blegal\b/ },
  { label: 'the insider-risk process', re: /insider[- ]risk/ },
  { label: 'the SOC lead', re: /\bsoc lead|\bshift lead|\bduty manager|\bsoc manager|\bciso\b/ },
];

const ESCALATES = /\bescalat|major incident|\btier 2\b|insider[- ]risk/;
const NEGATED_ESCALATION = /\b(no|not|without|never|didn't|did not|no need to|nothing to)\b[^.;\n]{0,24}\bescalat/;
const POSITIVE_ESCALATION = /\bescalat|\bhand(ed|ing)? (it |this |the case )?(off|over)|\bhand-?off|\braised (it |this )?(to|with)|\bpaged\b|\breferred (it |this )?to/;
const CLOSED = /\bclos(e|ed|ing)\b|\bno further action|\bno action (needed|required)/;

export function rubricFor(alert: DrillAlert, coach: Coach | undefined = coachFor(alert)): NoteRubric {
  const keyNames = new Set((coach?.read ?? []).map(([k]) => k));
  const fields: RubricField[] = alert.fields.map(([name, value]) => ({
    name, value, atoms: atomsOf(value, name), key: keyNames.size ? keyNames.has(name) : true,
  }));
  const contextAtoms: string[] = [];
  // enrichment counts as one more piece of evidence, but only for values the raw fields do not already carry
  const fieldAtoms = new Set(fields.flatMap((f) => f.atoms));
  for (const line of alert.context ?? []) for (const a of atomsOf(line, '', true)) if (!fieldAtoms.has(a) && !contextAtoms.includes(a)) contextAtoms.push(a);

  const next = alert.nextStep.toLowerCase();
  const tp = alert.answer.verdict === 'true_positive';
  const serious = alert.answer.severity === 'high' || alert.answer.severity === 'critical';
  const says = ESCALATES.test(next);
  const mode: EscalationMode = says || (tp && serious) ? 'required' : tp ? 'either' : 'none';

  return {
    subjectTerms: contentStems(`${alert.title} ${ATTACK[alert.answer.technique] ?? ''}`),
    technique: alert.answer.technique,
    fields, contextAtoms,
    verdict: alert.answer.verdict,
    severity: alert.answer.severity,
    actions: ACTIONS.filter((a) => a.re.test(next)).map(({ id, label }) => ({ id, label })),
    escalation: { mode, targets: TARGETS.filter((t) => t.re.test(next)).map((t) => t.label) },
  };
}

// ---------------- verdict and severity wording ----------------

const VERDICT_WORDS: [DrillVerdict, RegExp][] = [
  // order matters: the benign phrase contains "true positive"
  // Bare "benign" and "malicious" are deliberately not verdicts: alerts quote
  // them ("sandbox verdict: malicious") and a note may repeat that.
  ['benign_true_positive', /benign true positive|benign positive|benign tp\b|\bbtp\b/g],
  ['false_positive', /false positive|false alarm|\bfp\b/g],
  ['true_positive', /true positive|\btp\b/g],
];
const NEGATORS = /(\bnot|\bisn't|\bis not|\bwasn't|\bwas not|\bnever|\brather than|\binstead of|\bruled out|\brule out|\bno longer)\s+(a |an |the |as |being |really )*$/;

/** Verdicts the note asserts. A verdict that is explicitly denied ("not a
 *  false positive") is not counted. */
export function statedVerdicts(note: string): DrillVerdict[] {
  let text = normalizeNote(note);
  const found: DrillVerdict[] = [];
  for (const [verdict, re] of VERDICT_WORDS) {
    re.lastIndex = 0;
    let asserted = false;
    text = text.replace(re, (m: string, ...rest: unknown[]) => {
      const offset = rest[rest.length - 2] as number;
      const whole = rest[rest.length - 1] as string;
      if (!NEGATORS.test(whole.slice(Math.max(0, offset - 40), offset))) asserted = true;
      return ' '.repeat(m.length); // blank it so "true positive" is not found inside it again
    });
    if (asserted) found.push(verdict);
  }
  return found;
}

const SEV_WORDS: Record<DrillSeverity, RegExp> = {
  informational: /\binformational\b|\binfo\b/, low: /\blow\b/, medium: /\bmedium\b|\bmoderate\b/, high: /\bhigh\b/, critical: /\bcritical\b|\bcrit\b/,
};

const verdictLabel = (v: DrillVerdict) => VERDICTS.find((x) => x.id === v)!.label.toLowerCase();
const list = (xs: string[], max = 4) => (xs.length > max ? `${xs.slice(0, max).join(', ')} and ${xs.length - max} more` : xs.join(', '));
const shortValue = (v: string) => (v.length > 48 ? v.slice(0, 45) + '...' : v);

// ---------------- grading ----------------

export function gradeNote(alert: DrillAlert, note: unknown, coach: Coach | undefined = coachFor(alert)): NoteGrade {
  const text = normalizeNote(note);
  const rubric = rubricFor(alert, coach);
  const words = text.split(/\s+/).filter(Boolean).length;
  const line = (id: RubricId, points: number, hits: string[], misses: string[]): RubricLine => ({
    id, label: RUBRIC_LABEL[id], points: Math.max(0, Math.min(RUBRIC_POINTS[id], Math.round(points))), max: RUBRIC_POINTS[id], hits, misses,
  });

  if (!text.trim()) {
    const lines = (Object.keys(RUBRIC_POINTS) as RubricId[]).map((id) => line(id, 0, [], ['Nothing was written.']));
    return { total: 0, max: NOTE_MAX_POINTS, words: 0, empty: true, lines };
  }

  // 1. what happened
  const noteStems = new Set(contentStems(text));
  const subjectHits = rubric.subjectTerms.filter((t) => noteStems.has(t));
  const namesTechnique = hasToken(text, rubric.technique.toLowerCase());
  const subjectNeed = Math.max(1, Math.min(3, rubric.subjectTerms.length));
  const subjectCount = subjectHits.length + (namesTechnique ? 1 : 0);
  const what = line('what', (RUBRIC_POINTS.what * Math.min(subjectCount, subjectNeed)) / subjectNeed,
    [
      ...(subjectHits.length ? [`You described the activity (matched: ${list(subjectHits)}).`] : []),
      ...(namesTechnique ? [`You named the technique, ${rubric.technique}.`] : []),
    ],
    subjectCount >= subjectNeed ? [] : [
      subjectCount === 0
        ? 'You did not say what the detection saw. Open with one sentence that names the activity.'
        : `The description is thin. A reader should learn what the detection saw without opening the alert (terms the alert uses: ${list(rubric.subjectTerms.filter((t) => !subjectHits.includes(t)))}).`,
    ]);

  // 2. evidence: specific field values
  const cited = rubric.fields.filter((f) => f.atoms.some((a) => hasToken(text, a)));
  const citedKey = cited.filter((f) => f.key);
  const citedContext = rubric.contextAtoms.filter((a) => hasToken(text, a));
  const items = cited.length + (citedContext.length ? 1 : 0);
  const keyNames = rubric.fields.filter((f) => f.key).map((f) => f.name);
  let evidencePoints = (RUBRIC_POINTS.evidence * Math.min(items, 3)) / 3;
  const evidenceMisses: string[] = [];
  if (items === 0) evidenceMisses.push(`You cited no specific value from the alert. Quote the values that decide the call, for example ${list(keyNames, 3)}.`);
  else if (items < 3) evidenceMisses.push(`You cited ${items} piece${items === 1 ? '' : 's'} of evidence; a note needs about three. Not cited: ${list(rubric.fields.filter((f) => f.key && !cited.includes(f)).map((f) => f.name))}.`);
  if (items > 0 && citedKey.length === 0) {
    evidencePoints = Math.min(evidencePoints, (RUBRIC_POINTS.evidence * 2) / 3);
    evidenceMisses.push(`None of the values you cited is from the fields that decide this call: ${list(keyNames)}.`);
  }
  const evidence = line('evidence', evidencePoints,
    [
      ...cited.map((f) => `You cited ${f.name} (${shortValue(f.value)}).`),
      ...(citedContext.length ? [`You cited the enrichment (${list(citedContext, 3)}).`] : []),
    ], evidenceMisses);

  // 3. verdict and severity
  const stated = statedVerdicts(text);
  const verdictMax = 11;
  const sevMax = RUBRIC_POINTS.verdict - verdictMax;
  const verdictHits: string[] = [];
  const verdictMisses: string[] = [];
  let verdictPoints = 0;
  if (stated.length === 1 && stated[0] === rubric.verdict) { verdictPoints = verdictMax; verdictHits.push(`You stated the verdict: ${verdictLabel(rubric.verdict)}.`); }
  else if (stated.includes(rubric.verdict)) { verdictPoints = 6; verdictMisses.push(`You named more than one verdict (${list(stated.map(verdictLabel))}). State one, the one you are closing the alert with.`); }
  else if (stated.length) { verdictPoints = 3; verdictMisses.push(`You stated a verdict (${list(stated.map(verdictLabel))}), but this alert is a ${verdictLabel(rubric.verdict)}.`); }
  else verdictMisses.push('You did not state the verdict. Write it in words: true positive, benign true positive or false positive.');
  let sevPoints = 0;
  if (SEV_WORDS[rubric.severity].test(text)) { sevPoints = sevMax; verdictHits.push(`You stated the severity: ${rubric.severity}.`); }
  else {
    const other = SEVERITIES.filter((s) => s !== rubric.severity && SEV_WORDS[s].test(text) && /\bsev(erity)?\b/.test(text));
    if (other.length) { sevPoints = 1; verdictMisses.push(`You rated it ${list(other)}; the severity after triage is ${rubric.severity}.`); }
    else verdictMisses.push('You did not state the severity after triage.');
  }
  const verdict = line('verdict', verdictPoints + sevPoints, verdictHits, verdictMisses);

  // 4. action taken
  const noteActions = ACTIONS.filter((a) => a.re.test(text));
  const expected = rubric.actions;
  const actionHits = expected.filter((e) => noteActions.some((a) => a.id === e.id));
  const actionNeed = Math.max(1, Math.min(2, expected.length));
  let actionPoints = (RUBRIC_POINTS.action * Math.min(actionHits.length, actionNeed)) / actionNeed;
  const actionMisses: string[] = [];
  const actionSaid: string[] = actionHits.length ? [`You recorded the action: ${list(actionHits.map((a) => a.label))}.`] : [];
  if (!expected.length && noteActions.length) { actionPoints = RUBRIC_POINTS.action; actionSaid.push(`You recorded an action: ${list(noteActions.map((a) => a.label))}.`); }
  if (actionHits.length < actionNeed) {
    const missing = expected.filter((e) => !actionHits.includes(e)).map((a) => a.label);
    if (!actionHits.length && noteActions.length) {
      actionPoints = Math.max(actionPoints, RUBRIC_POINTS.action / 3);
      actionMisses.push(`You recorded an action (${list(noteActions.map((a) => a.label))}), but not the ones this alert calls for: ${list(missing)}.`);
    } else if (!noteActions.length) actionMisses.push(`You did not record what was done. This alert calls for: ${list(missing)}.`);
    else actionMisses.push(`Also expected: ${list(missing)}.`);
  }
  const action = line('action', actionPoints, actionSaid, actionMisses);

  // 5. escalation: whether, and to whom
  const negated = NEGATED_ESCALATION.test(text);
  const escalated = !negated && POSITIVE_ESCALATION.test(text);
  const namedTargets = TARGETS.filter((t) => t.re.test(text)).map((t) => t.label);
  const closed = negated || CLOSED.test(text);
  const wanted = rubric.escalation.targets.length ? list(rubric.escalation.targets) : 'Tier 2 or incident response';
  const escHits: string[] = [];
  const escMisses: string[] = [];
  let escPoints = 0;
  if (rubric.escalation.mode === 'required') {
    if (escalated && namedTargets.length) { escPoints = 10; escHits.push(`You said it was escalated and to whom (${list(namedTargets)}).`); }
    else if (escalated) { escPoints = 6; escHits.push('You said it was escalated.'); escMisses.push(`You did not say to whom. This one goes to ${wanted}.`); }
    else if (negated) escMisses.push(`You wrote that it was not escalated. This one is escalated, to ${wanted}.`);
    else escMisses.push(`You did not say whether it was escalated. This one goes to ${wanted}; name the team.`);
  } else if (rubric.escalation.mode === 'none') {
    if (escalated) { escPoints = 3; escMisses.push('You escalated it. This alert is closed at Tier 1: escalating authorised or non-events costs the next team time.'); }
    else if (closed) { escPoints = 10; escHits.push('You recorded that it was closed without escalation.'); }
    else escMisses.push('You did not say how it was disposed of. Write that it was closed without escalation.');
  } else {
    if (escalated) { escPoints = namedTargets.length ? 10 : 7; escHits.push(namedTargets.length ? `You said it was escalated and to whom (${list(namedTargets)}).` : 'You said it was escalated.'); if (!namedTargets.length) escMisses.push('You did not say to whom.'); }
    else if (closed) { escPoints = 10; escHits.push('You recorded that it was handled without escalation.'); }
    else escMisses.push('You did not say whether it was escalated. Either is defensible here, but the note has to say which.');
  }
  const escalation = line('escalation', escPoints, escHits, escMisses);

  // 6. clarity and brevity (mechanical: length and structure only)
  const sentences = text.split(/[.!?\n]+/).map((s) => s.trim()).filter((s) => s.split(/\s+/).length >= 3);
  const longest = Math.max(0, ...sentences.map((s) => s.split(/\s+/).length));
  const clarHits: string[] = [];
  const clarMisses: string[] = [];
  let clarPoints = 0;
  if (words >= 25 && words <= 200) { clarPoints += 6; clarHits.push(`${words} words: long enough to stand alone, short enough to read at a glance.`); }
  else if (words >= 12 && words <= 280) { clarPoints += 3; clarMisses.push(words < 25 ? `${words} words is short for a note someone else has to act on; aim for 25 to 200.` : `${words} words is long for a triage note; aim for 25 to 200.`); }
  else clarMisses.push(words < 12 ? `${words} words is too short to hand over; aim for 25 to 200.` : `${words} words is far too long for a triage note; aim for 25 to 200.`);
  if (sentences.length >= 2) { clarPoints += 2; clarHits.push('It is broken into separate statements.'); }
  else clarMisses.push('It is one run of text. Use separate sentences or lines for the call, the evidence and the action.');
  if (longest <= 45) clarPoints += 2;
  else clarMisses.push(`One sentence runs to ${longest} words. Split it.`);
  const clarity = line('clarity', clarPoints, clarHits, clarMisses);

  const lines = [what, evidence, verdict, action, escalation, clarity];
  return { total: lines.reduce((t, l) => t + l.points, 0), max: NOTE_MAX_POINTS, words, empty: false, lines };
}

// ---------------- model note ----------------

/** A note built from the alert's own data that covers every rubric element,
 *  shown after grading for comparison. */
export function modelAnalystNote(alert: DrillAlert, coach: Coach | undefined = coachFor(alert)): string {
  const rubric = rubricFor(alert, coach);
  const verdict = VERDICTS.find((v) => v.id === alert.answer.verdict)!.label;
  const keyFields = rubric.fields.filter((f) => f.key && f.atoms.length);
  const shown = (keyFields.length >= 3 ? keyFields : rubric.fields.filter((f) => f.atoms.length)).slice(0, 4);
  const escalation = rubric.escalation.mode === 'required'
    ? `Escalated to ${rubric.escalation.targets.length ? rubric.escalation.targets.join(' and ') : 'Tier 2'}.`
    : rubric.escalation.mode === 'none'
      ? 'Closed at Tier 1 without escalation.'
      : 'No escalation needed unless the follow-up checks turn up more.';
  return [
    `What happened: ${alert.title} (${alert.source}, ${alert.time}). ATT&CK ${alert.answer.technique} ${ATTACK[alert.answer.technique] ?? ''}`.trim() + '.',
    'Evidence:',
    ...shown.map((f) => `- ${f.name}: ${f.value.length > 110 ? f.value.slice(0, 107) + '...' : f.value}`),
    ...(alert.context?.length ? [`- Enrichment: ${alert.context[0]}`] : []),
    `Verdict: ${verdict}. Severity: ${alert.answer.severity}. ${alert.evidence[0]}`,
    `Action: ${alert.nextStep}`,
    `Escalation: ${escalation}`,
  ].join('\n');
}
