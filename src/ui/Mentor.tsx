import React, { Suspense, useMemo, useState } from 'react';
import { ATTACK, type DrillAlert } from '../drill/alerts';
import { coachFor, debrief, modelNote } from '../drill/coach';
import type { DrillAnswer } from '../drill/scoring';

// The live "Ask the senior" chat is opt-in at build time (VITE_GARRISON_AI=on).
// __GARRISON_AI__ is a compile-time constant, so in the default build this is
// `null`: the chat component, the key handling and the Anthropic SDK are not
// in the bundle at all, and the CSP stays at connect-src 'none'.
const AskSeniorLazy = __GARRISON_AI__ ? React.lazy(() => import('./AskSenior')) : null;

function AskSenior(props: { alert: DrillAlert; submitted?: DrillAnswer & { score?: number } }) {
  if (!AskSeniorLazy) return null;
  return <Suspense fallback={null}><AskSeniorLazy {...props} /></Suspense>;
}

/** Before the call: the senior frames the alert and asks guiding questions, one at a time. */
export function MentorBefore({ alert }: { alert: DrillAlert }) {
  const c = coachFor(alert);
  const [shown, setShown] = useState(0);
  if (!c) return null;
  return (
    <section className="card mentor" aria-label="Senior analyst">
      <div className="mentor-head"><span className="mentor-badge">Senior analyst</span><span className="small dim">sitting with you on this one</span></div>
      <p className="mentor-say">{c.frame}</p>
      {shown > 0 && (
        <ol className="mentor-asks">
          {c.ask.slice(0, shown).map((q) => <li key={q}>{q}</li>)}
        </ol>
      )}
      <div className="between">
        <span className="small dim">{shown === 0 ? 'Try it cold first. Stuck? Ask for a nudge.' : shown < c.ask.length ? `Question ${shown} of ${c.ask.length}` : 'That is every question I would ask. Make the call.'}</span>
        {shown < c.ask.length && (
          <button className="btn ghost sm" id="mentor-nudge" onClick={() => setShown(shown + 1)}>{shown === 0 ? 'What would you look at?' : 'Next question'}</button>
        )}
      </div>
      <AskSenior key={`pre:${alert.id}`} alert={alert} />
    </section>
  );
}

/** After the call: a debrief on the analyst's own answer, then the senior's full read. */
export function MentorDebrief({ alert, answer, score }: { alert: DrillAlert; answer: DrillAnswer; score: number }) {
  const c = coachFor(alert);
  const lines = useMemo(() => debrief(alert, answer), [alert, answer]);
  const note = useMemo(() => modelNote(alert), [alert]);
  const fieldValue = (k: string) => alert.fields.find(([f]) => f === k)?.[1] ?? '';
  return (
    <div className="mentor-debrief">
      <div className="mentor-head"><span className="mentor-badge">Senior analyst</span><span className="small dim">debrief</span></div>

      <div className="drill-label">Your call</div>
      <ul className="mentor-calls">
        {lines.map((l) => (
          <li key={l.part} className={l.ok ? 'ok' : l.near ? 'near' : 'miss'}>
            <span className="mentor-mark" aria-hidden="true">{l.ok ? '✓' : l.near ? '≈' : '✗'}</span>
            <span>{l.text}</span>
          </li>
        ))}
      </ul>

      {c && (
        <>
          <div className="drill-label">How I read the log</div>
          <dl className="mentor-read">
            {c.read.map(([k, v]) => (
              <React.Fragment key={k}>
                <dt><span className="mono">{k}</span><span className="mentor-val mono" title={fieldValue(k)}>{fieldValue(k)}</span></dt>
                <dd>{v}</dd>
              </React.Fragment>
            ))}
          </dl>

          <div className="drill-label">Why that verdict</div>
          <p>{c.verdictWhy}</p>
          <div className="drill-label">Why that severity</div>
          <p>{c.severityWhy}</p>
        </>
      )}

      <div className="drill-label">Key evidence</div>
      <ul>{alert.evidence.map((e) => <li key={e}>{e}</li>)}</ul>

      <div className="drill-label">Why {alert.answer.technique}</div>
      <p>{alert.explain}</p>
      {c && (
        <details className="mentor-more">
          <summary>Why not the other techniques</summary>
          <dl className="mentor-whynot">
            {Object.entries(c.whyNot).map(([t, why]) => (
              <React.Fragment key={t}>
                <dt><b className="mono">{t}</b> <span className="dim">{ATTACK[t]}</span></dt>
                <dd>{why}</dd>
              </React.Fragment>
            ))}
          </dl>
        </details>
      )}

      {c && (
        <>
          <div className="drill-label">Where new analysts go wrong here</div>
          <p className="mentor-trap">{c.trap}</p>
        </>
      )}

      <div className="drill-label">What to do next</div>
      <p>{alert.nextStep}</p>
      {c && (
        <>
          <div className="drill-label">Where I would look next</div>
          <ul>{c.pivots.map((p) => <li key={p}>{p}</li>)}</ul>
        </>
      )}

      <details className="mentor-more">
        <summary>The ticket note I would leave{answer.notes ? ' (compare it with yours)' : ''}</summary>
        {answer.notes && (<><div className="drill-label">Your notes</div><pre className="mentor-note">{answer.notes}</pre></>)}
        <div className="drill-label">Mine</div>
        <pre className="mentor-note" id="mentor-model-note">{note}</pre>
        <p className="small dim">A good note lets the next analyst pick the case up cold: the call, the evidence that decided it, and the next action with an owner.</p>
      </details>

      {c && <p className="mentor-habit"><b>Take this with you:</b> {c.habit}</p>}

      <AskSenior key={`post:${alert.id}`} alert={alert} submitted={{ ...answer, score }} />
    </div>
  );
}
