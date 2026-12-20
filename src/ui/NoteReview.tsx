// "Ask the senior to review my note": an optional second opinion from the live
// mentor on the analyst note. Only part of the build when it is made with
// VITE_GARRISON_AI=on; NoteGrade.tsx loads this module lazily behind that flag.
//
// The reply is an opinion, shown as plain text under the rubric score. It is
// never parsed and never changes the score: this component receives the grade
// to display context to the model and has no way to hand one back.
import React, { useEffect, useRef, useState } from 'react';
import type { DrillAlert } from '../drill/alerts';
import type { DrillAnswer } from '../drill/scoring';
import type { NoteGrade } from '../drill/noteGrade';
import { MentorError, MentorSession, forgetKey, getKey } from '../ai/mentor';
import { KeySetup } from './AskSenior';

export default function NoteReview({ alert, submitted, note, grade }: {
  alert: DrillAlert; submitted: DrillAnswer & { score?: number }; note: string; grade: NoteGrade;
}) {
  const [open, setOpen] = useState(false);
  const [hasKey, setHasKey] = useState(() => !!getKey());
  const [reply, setReply] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const abort = useRef<AbortController | null>(null);
  useEffect(() => () => abort.current?.abort(), []);

  async function review() {
    if (busy) return;
    setErr(''); setReply(''); setBusy(true);
    abort.current = new AbortController();
    try {
      const session = new MentorSession(alert, submitted);
      const rubric = { total: grade.total, max: grade.max, lines: grade.lines.map((l) => ({ element: l.label, points: l.points, max: l.max })) };
      setReply(await session.reviewNote(note, rubric, setReply, abort.current.signal));
    } catch (e) {
      const me = e instanceof MentorError ? e : new MentorError('Something went wrong talking to the mentor.');
      if (me.badKey) { forgetKey(); setHasKey(false); }
      setErr(me.message);
    } finally { setBusy(false); abort.current = null; }
  }

  return (
    <details className="mentor-chat" open={open} onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary><b>Ask the senior to review my note</b> <span className="small dim">· live mentor, optional</span></summary>
      {!hasKey
        ? <KeySetup onReady={() => setHasKey(true)} />
        : (
          <>
            <p className="small dim">A second opinion on how the note reads. It does not change the rubric score above, which is fixed.</p>
            {reply && <div className="mentor-log" aria-live="polite"><div className="mentor-msg assistant" id="note-review-reply">{reply}</div></div>}
            {err && <div className="small mentor-err" role="alert">{err}</div>}
            <div className="between small dim">
              <span>Sent to the Claude API with your key: this alert, the answer key, your answer, your note and its rubric score.</span>
              <span className="flex" style={{ gap: 10 }}>
                <button className="linkish" onClick={() => { forgetKey(); setHasKey(false); setReply(''); }}>Forget key</button>
                {busy
                  ? <button className="btn ghost sm" onClick={() => abort.current?.abort()}>Stop</button>
                  : <button className="btn primary sm" id="note-review-ask" onClick={() => void review()}>{reply ? 'Review again' : 'Review my note'}</button>}
              </span>
            </div>
          </>
        )}
    </details>
  );
}
