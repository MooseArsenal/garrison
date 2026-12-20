// Triage drill: the generated pack.
//
// Unlike the other packs this one is not a list of alerts. It builds alerts on
// demand from templates (src/drill/generator) and a seed: the same seed always
// gives the same alerts, in the browser and on the command line, with no AI
// and no network. Hosts, users, times, counts, addresses and process names
// vary, and each technique comes as a real attack and as a benign look-alike.
//
// Generated alerts are practice material that NO INSTRUCTOR HAS REVIEWED. They
// are kept apart from the reviewed set on purpose:
//   - they are never part of DRILL_ALERTS, so `npm run export:seed` and the
//     111-alert validator never see them;
//   - their ids are gen-SEED-N, never td-NN;
//   - every one must pass the same per-alert checks as a hand-written alert
//     (src/drill/validate.ts) plus stricter ones for documentation-only
//     values; one that fails is rejected and reported, not shown.
// To promote one, a person reviews a batch from `npm run generate:drill` and
// copies it into a real pack by hand.

import { ATTACK, ATTACK_TECHNIQUES, type DrillAlert } from './alerts';
import { attachCoach, type Coach } from './coach';
import { scoreAnswer } from './scoring';
import { gradeNote, modelAnalystNote } from './noteGrade';
import { generatedProblems } from './validate';
import { hashSeed, intBetween, mulberry32 } from './rng';
import { sampleValues } from './generator/values';
import { HOST_TEMPLATES } from './generator/templates-host';
import { NET_TEMPLATES } from './generator/templates-net';
import type { Template } from './generator/types';

export const GENERATED_LABEL = 'Generated, not reviewed by an instructor';
export const GENERATOR_TEMPLATES: Template[] = [...HOST_TEMPLATES, ...NET_TEMPLATES];
/** Techniques the generator has a template for. */
export const GENERATOR_TECHNIQUES: string[] = GENERATOR_TEMPLATES.map((t) => t.technique);
export const MAX_SEED = 0xFFFFFFFF;
export const MAX_GENERATED = 200;

export class GeneratorError extends Error {}

export interface Rejected { id: string; technique: string; title: string; problems: string[] }
export interface GeneratedBatch {
  seed: number;
  technique: string | null;
  /** Alerts that passed every check, coaching notes attached (coachFor works on them). */
  alerts: DrillAlert[];
  /** The same coaching notes by alert id, for writing a batch to disk. */
  coach: Record<string, Coach>;
  /** Alerts that failed a check: never shown, always reported. */
  rejected: Rejected[];
}

/** A whole number from 0 to MAX_SEED, or null when `x` is not one. */
export function parseSeed(x: unknown): number | null {
  const n = typeof x === 'number' ? x : typeof x === 'string' && /^\d{1,10}$/.test(x.trim()) ? Number(x.trim()) : NaN;
  return Number.isInteger(n) && n >= 0 && n <= MAX_SEED ? n : null;
}

function templatesFor(technique: string | null, templates: Template[]): Template[] {
  if (technique === null) return templates;
  if (!/^T\d{4}(\.\d{3})?$/.test(technique) || !Object.prototype.hasOwnProperty.call(ATTACK_TECHNIQUES, technique)) {
    throw new GeneratorError(`Technique ${technique.slice(0, 20)} is not in src/drill/attack.generated.json.`);
  }
  if (ATTACK_TECHNIQUES[technique].revoked) throw new GeneratorError(`Technique ${technique} is revoked in the current ATT&CK table.`);
  const found = templates.filter((t) => t.technique === technique);
  if (!found.length) {
    throw new GeneratorError(`There is no template for ${technique} (${ATTACK_TECHNIQUES[technique].name}). Templates exist for: ${templates.map((t) => t.technique).join(', ')}.`);
  }
  return found;
}

export function generateAlerts(opts: { seed: number; count: number; technique?: string | null; templates?: Template[] }): GeneratedBatch {
  const seed = parseSeed(opts.seed);
  if (seed === null) throw new GeneratorError(`The seed must be a whole number from 0 to ${MAX_SEED}.`);
  if (!Number.isInteger(opts.count) || opts.count < 1 || opts.count > MAX_GENERATED) throw new GeneratorError(`The count must be a whole number from 1 to ${MAX_GENERATED}.`);
  const technique = opts.technique ?? null;
  const pool = templatesFor(technique, opts.templates ?? GENERATOR_TEMPLATES);

  // the order of templates and each one's first variant depend on the seed only
  const rng = mulberry32(seed);
  const order = [...pool];
  for (let i = order.length - 1; i > 0; i--) { const j = intBetween(rng, 0, i); [order[i], order[j]] = [order[j], order[i]]; }
  const firstVariant = new Map(order.map((t) => [t, intBetween(rng, 0, t.variants.length - 1)]));

  const batch: GeneratedBatch = { seed, technique, alerts: [], coach: {}, rejected: [] };
  for (let i = 0; i < opts.count; i++) {
    const template = order[i % order.length];
    // successive rounds walk through the variants, so a technique alternates
    // between the real attack and the benign look-alike
    const round = Math.floor(i / order.length);
    const variant = template.variants[(firstVariant.get(template)! + round) % template.variants.length];
    // alert i depends only on the seed and i, not on how many were asked for
    const local = mulberry32(hashSeed(`${seed}:${technique ?? 'all'}:${i}`));
    const v = sampleValues(local);
    const d = variant(v);
    const options = [template.technique, ...Object.keys(template.whyNot)];
    for (let k = options.length - 1; k > 0; k--) { const j = intBetween(local, 0, k); [options[k], options[j]] = [options[j], options[k]]; }

    const alert: DrillAlert = {
      id: `gen-${seed}-${i + 1}`,
      title: d.title, source: d.source, category: template.category, difficulty: d.difficulty,
      time: d.when ?? `${v.date} ${v.time}`,
      fields: d.fields, context: d.context,
      answer: { verdict: d.verdict, severity: d.severity, technique: template.technique },
      options, evidence: d.evidence, nextStep: d.nextStep, explain: d.explain,
    };
    const coach: Coach = {
      frame: template.frame, ask: template.ask, read: d.read, verdictWhy: d.verdictWhy, severityWhy: d.severityWhy,
      whyNot: template.whyNot, trap: d.trap, pivots: d.pivots, habit: template.habit,
    };

    const problems = generatedProblems(alert, coach);
    // it must also be scorable and gradable like any other alert
    if (!ATTACK[template.technique]) problems.push(`${alert.id}: technique ${template.technique} is not one of the drill's answer options (DRILL_TECHNIQUES)`);
    if (scoreAnswer(alert, alert.answer).total !== 100) problems.push(`${alert.id}: the answer key does not score 100 against itself`);
    const noteScore = gradeNote(alert, modelAnalystNote(alert, coach), coach).total;
    if (noteScore < 90) problems.push(`${alert.id}: the note rubric cannot be met from the alert's own data (model note scores ${noteScore})`);

    if (problems.length) batch.rejected.push({ id: alert.id, technique: template.technique, title: alert.title, problems });
    else { attachCoach(alert, coach); batch.alerts.push(alert); batch.coach[alert.id] = coach; }
  }
  return batch;
}
