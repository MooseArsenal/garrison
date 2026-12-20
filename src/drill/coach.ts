// Mentor mode for the triage drill: a senior analyst sitting next to you.
//
// Two layers, both fully offline:
//   1. Coach notes, written per alert (src/drill/coach/*.ts): how a senior
//      frames the alert, the questions they would ask you before you answer,
//      how they read the key fields, why the call is what it is, why each
//      other technique is wrong, the usual junior mistake, and where to pivot.
//   2. A debrief built from YOUR answer (this file): what your verdict,
//      severity and technique choices say about how you read the alert.
//
// Pure functions, no React, so scripts/validate-drill.ts can test them.

import { ATTACK, SEVERITIES, VERDICTS, type DrillAlert, type DrillSeverity, type DrillVerdict } from './alerts';
import { scoreAnswer, type DrillAnswer } from './scoring';
import { COACH_CORE } from './coach/core';
import { COACH_ENDPOINT } from './coach/endpoint';
import { COACH_NETWORK } from './coach/network';
import { COACH_EMAIL } from './coach/email';
import { COACH_IDENTITY } from './coach/identity';
import { COACH_CLOUD } from './coach/cloud';

export interface Coach {
  /** How the senior frames the alert: what kind of detection this is and the
   *  one question triage has to answer. Shown BEFORE the answer, so it must
   *  not give the verdict, severity or technique away. */
  frame: string;
  /** Three or four guiding questions, revealed one at a time BEFORE the
   *  answer. They point at where to look, never at what the answer is. */
  ask: string[];
  /** Field-by-field read of the fields that matter: [field name exactly as it
   *  appears in the alert, how a senior reads that value]. */
  read: [string, string][];
  /** Why this verdict, and why not the nearest other verdict. */
  verdictWhy: string;
  /** Why this severity: what pushes it up, what holds it down. */
  severityWhy: string;
  /** For every technique option that earns no credit: why it is not the answer. */
  whyNot: Record<string, string>;
  /** The mistake a new analyst usually makes on this alert. */
  trap: string;
  /** Two to four pivots: the query or check, and what result would change the call. */
  pivots: string[];
  /** The habit to take away, one sentence. */
  habit: string;
}

export const COACH: Record<string, Coach> = {
  ...COACH_CORE, ...COACH_ENDPOINT, ...COACH_NETWORK, ...COACH_EMAIL, ...COACH_IDENTITY, ...COACH_CLOUD,
};

/** Coaching notes for alerts that are not in the written set: the scenario
 *  generator builds an alert and its notes together and attaches them here.
 *  Keyed by the alert object, so nothing accumulates once an alert is dropped. */
const ATTACHED = new WeakMap<DrillAlert, Coach>();
export function attachCoach(alert: DrillAlert, coach: Coach): void { ATTACHED.set(alert, coach); }

export function coachFor(alert: DrillAlert): Coach | undefined {
  return Object.prototype.hasOwnProperty.call(COACH, alert.id) ? COACH[alert.id] : ATTACHED.get(alert);
}

// ---------------- debrief on the analyst's own answer ----------------

const VERDICT_LABEL = Object.fromEntries(VERDICTS.map((v) => [v.id, v.label.toLowerCase()])) as Record<DrillVerdict, string>;

/** What it says about your read when you call verdict X and it was Y. Keyed `${actual}>${chosen}`. */
export const VERDICT_CONFUSION: Record<string, string> = {
  'true_positive>benign_true_positive':
    'You found a reason to relax and stopped looking. A benign true positive needs positive proof that the activity was authorised: a change ticket, a named owner, a baseline that matches. "Nothing bad happened yet" is not authorisation, and neither is "an admin account did it": admin accounts are exactly what attackers go after.',
  'true_positive>false_positive':
    'Calling this a false positive says the rule was wrong about what happened. It was not: the behaviour it hunts for is right there in the log. When you feel the urge to close something as a false positive, say out loud which part of the rule logic misfired. If you cannot name it, it is not a false positive.',
  'benign_true_positive>true_positive':
    'You saw the frightening behaviour and stopped reading. The behaviour is real, which is why the rule fired, but the context tells you who did it and why. Before you escalate, always ask: is there someone whose job is to do exactly this, and does the evidence show it was them? Escalating authorised work burns the trust of the team you wake up.',
  'benign_true_positive>false_positive':
    'Close, and the ticket would be closed either way, but the label matters. The detection did its job: the behaviour it describes really happened. It is benign because it was authorised. A benign true positive gets an exception for that actor; a false positive gets the rule logic fixed. Mislabel it and the detection engineer fixes the wrong thing.',
  'false_positive>true_positive':
    'The rule matched a pattern, not the behaviour. Put what the rule claims next to what the log actually shows and they do not line up. Before you call anything malicious, restate in one sentence what happened using only the fields in front of you; if that sentence does not describe an attack, the alert title is doing your thinking for you.',
  'false_positive>benign_true_positive':
    'A benign true positive means the behaviour happened and was allowed. Here the behaviour the rule is named for never happened at all: the rule tripped on something that only looks like it. That difference decides the follow-up. This one goes back to detection engineering as a logic fix, not to the asset owner as an exception request.',
};

export interface DebriefLine { part: 'verdict' | 'severity' | 'technique'; ok: boolean; near?: boolean; text: string }

function severityCoaching(chosen: DrillSeverity, actual: DrillSeverity): string {
  const d = SEVERITIES.indexOf(chosen) - SEVERITIES.indexOf(actual);
  if (d === 0) return 'Severity is right. You rated what actually happened, not how alarming the title sounds.';
  const steps = Math.abs(d) === 1 ? 'one step' : `${Math.abs(d)} steps`;
  if (d > 0) {
    return `You rated this ${steps} higher than I would. Severity after triage is about what actually happened and what is at risk right now, not how dangerous the technique sounds. Activity that was blocked, contained, or authorised comes down; save high and critical for cases where the attacker really holds something (working credentials, code running, data leaving).`;
  }
  return `You rated this ${steps} lower than I would. Ask what the attacker has in hand right now: working credentials, code running on a host, a privileged account, data already out of the door. Each of those raises severity even when nothing looks broken yet, and so does the value of the asset or account involved.`;
}

/** Personal feedback on the three calls, in the senior's voice. */
export function debrief(alert: DrillAlert, a: DrillAnswer): DebriefLine[] {
  const s = scoreAnswer(alert, a);
  const c = coachFor(alert);
  const out: DebriefLine[] = [];

  out.push(s.verdictOk
    ? { part: 'verdict', ok: true, text: `Verdict is right: ${VERDICT_LABEL[alert.answer.verdict]}.` }
    : {
        part: 'verdict', ok: false,
        text: `You called it a ${VERDICT_LABEL[a.verdict]}; it is a ${VERDICT_LABEL[alert.answer.verdict]}. ` +
          (VERDICT_CONFUSION[`${alert.answer.verdict}>${a.verdict}`] ?? ''),
      });

  out.push({ part: 'severity', ok: s.severityOk, near: s.severityNear, text: severityCoaching(a.severity, alert.answer.severity) });

  if (s.techniqueOk) {
    const alt = a.technique !== alert.answer.technique;
    out.push({
      part: 'technique', ok: true,
      text: alt
        ? `${a.technique} earns full credit here. The detection is most directly about ${alert.answer.technique} (${ATTACK[alert.answer.technique]}), but your choice describes the same activity.`
        : `Technique is right: ${a.technique}, ${ATTACK[a.technique]}.`,
    });
  } else {
    const why = c?.whyNot[a.technique];
    out.push({
      part: 'technique', ok: false,
      text: `You picked ${a.technique} (${ATTACK[a.technique] ?? 'unknown'}); the detection is about ${alert.answer.technique} (${ATTACK[alert.answer.technique]}). ` +
        (why ?? 'Map the technique to what the detection actually observed, not to what probably happened before or after it.'),
    });
  }
  return out;
}

/** The ticket note a senior would leave, for comparing with your own notes. */
export function modelNote(alert: DrillAlert): string {
  const sev = alert.answer.severity[0].toUpperCase() + alert.answer.severity.slice(1);
  const verdict = VERDICTS.find((v) => v.id === alert.answer.verdict)!.label;
  return [
    `Verdict: ${verdict} · Severity: ${sev} · ATT&CK: ${alert.answer.technique} ${ATTACK[alert.answer.technique]}`,
    'What decided it:',
    ...alert.evidence.map((e) => `- ${e}`),
    `Next: ${alert.nextStep}`,
  ].join('\n');
}

// ---------------- mentor-mode preference ----------------

const MENTOR_KEY = 'garrison.drill.mentor';

export function loadMentorMode(): boolean {
  try { return localStorage.getItem(MENTOR_KEY) !== 'off'; } catch { return true; }
}
export function saveMentorMode(on: boolean): void {
  try { localStorage.setItem(MENTOR_KEY, on ? 'on' : 'off'); } catch { /* storage blocked: keep going in memory */ }
}
