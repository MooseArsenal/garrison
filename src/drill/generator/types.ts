import type { DrillCategory, DrillDifficulty, DrillSeverity, DrillVerdict } from '../alerts';
import type { Values } from './values';

/** One filled-in alert, before it is given an id and its technique options. */
export interface Draft {
  title: string;
  source: string;
  difficulty: DrillDifficulty;
  /** "YYYY-MM-DD HH:MM:SS"; defaults to the sampled date and time. */
  when?: string;
  fields: [string, string][];
  context: string[];
  verdict: DrillVerdict;
  severity: DrillSeverity;
  evidence: string[];
  nextStep: string;
  explain: string;
  // coaching notes that depend on the outcome
  read: [string, string][];
  verdictWhy: string;
  severityWhy: string;
  trap: string;
  pivots: string[];
}

export interface Template {
  /** ATT&CK technique the detection is about. Must be in DRILL_TECHNIQUES. */
  technique: string;
  category: DrillCategory;
  // coaching notes shown BEFORE the answer: identical for every variant, so
  // they cannot hint at which variant this is
  frame: string;
  ask: string[];
  /** The three other answer options, each with why it is not the answer. */
  whyNot: Record<string, string>;
  habit: string;
  /** At least one true positive and at least one benign look-alike. */
  variants: ((v: Values) => Draft)[];
}
