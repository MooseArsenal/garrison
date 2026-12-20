// Report grading panel: the rubric result for the analyst note a learner wrote
// on a drill alert, with the reason for every point given or withheld, and a
// model note built from the same alert for comparison.
//
// The score comes only from the deterministic grader in src/drill/noteGrade.ts.
// The note is learner-typed text and is rendered as text. The optional live
// review (VITE_GARRISON_AI=on builds only) is shown underneath as an opinion;
// nothing it returns is read back into the score.
import React, { Suspense, useMemo } from 'react';
import type { DrillAlert } from '../drill/alerts';
import type { DrillAnswer } from '../drill/scoring';
import { gradeNote, modelAnalystNote, type NoteGrade } from '../drill/noteGrade';
import { scoreColor } from './common';

// Same compile-time gate as the mentor chat: `null` in the default build, so
// the review component, the key handling and the SDK are not in the bundle.
const NoteReviewLazy = __GARRISON_AI__ ? React.lazy(() => import('./NoteReview')) : null;

export function NoteGradePanel({ alert, answer, score }: { alert: DrillAlert; answer: DrillAnswer; score: number }) {
  const note = answer.notes ?? '';
  const grade: NoteGrade = useMemo(() => gradeNote(alert, note), [alert, note]);
  const model = useMemo(() => modelAnalystNote(alert), [alert]);

  return (
    <section className="note-grade" aria-label="Analyst note grade">
      <div className="between">
        <div>
          <div className="drill-label" style={{ marginTop: 0 }}>Analyst note</div>
          <div className="small dim">Scored against a rubric built from this alert's own fields, verdict and next step.</div>
        </div>
        {!grade.empty && (
          <div className="note-score" id="note-grade-total" style={{ color: scoreColor(grade.total) }}>{grade.total}<span className="dim">/{grade.max}</span></div>
        )}
      </div>

      {grade.empty
        ? <p className="small note-empty">You did not write a note, so there is nothing to grade. Use "Try again" and write one before you submit: what happened, the evidence (quote the values), the verdict and severity, what you did, and whether it was escalated and to whom.</p>
        : (
          <>
            <ul className="note-lines">
              {grade.lines.map((l) => {
                const state = l.points === l.max ? 'ok' : l.points === 0 ? 'miss' : 'near';
                return (
                  <li key={l.id} className={state}>
                    <span className="note-mark" aria-hidden="true">{state === 'ok' ? '✓' : state === 'near' ? '≈' : '✗'}</span>
                    <span className="grow">
                      <b>{l.label}</b>
                      {l.hits.map((h) => <span key={h} className="note-why">{h}</span>)}
                      {l.misses.map((m) => <span key={m} className="note-why note-miss">{m}</span>)}
                    </span>
                    <span className="mono note-pts">{l.points}/{l.max}</span>
                  </li>
                );
              })}
            </ul>
            <p className="small dim note-honest">
              This is rubric matching, not a judgement of your writing. It checks whether the note contains the elements a triage note needs, by looking for this alert's own values and for standard triage wording. It cannot tell whether the note reads well, and a list of the right words would score the same as a clear sentence.
            </p>
            <div className="drill-label">Your note</div>
            <pre className="mentor-note" id="note-grade-yours">{note}</pre>
          </>
        )}

      <details className="mentor-more" open={!grade.empty}>
        <summary>Model note for comparison</summary>
        <pre className="mentor-note" id="note-grade-model">{model}</pre>
        <p className="small dim">Assembled from the alert's fields, answer key and next step, so it covers every rubric element. A real note would be tighter; use it to see what yours left out.</p>
      </details>

      {NoteReviewLazy && !grade.empty && (
        <Suspense fallback={null}>
          <NoteReviewLazy key={`${alert.id}:${note}`} alert={alert} submitted={{ ...answer, score }} note={note} grade={grade} />
        </Suspense>
      )}
    </section>
  );
}
