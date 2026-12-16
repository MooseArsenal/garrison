import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ATTACK, type DrillAlert } from '../drill/alerts';
import { coachFor, debrief, modelNote } from '../drill/coach';
import type { DrillAnswer } from '../drill/scoring';
import {
  AI_AVAILABLE, MAX_QUESTION_CHARS, MENTOR_MODELS, MentorError, MentorSession,
  forgetKey, getKey, getModel, looksLikeKey, setKey, setModel, type MentorModel, type MentorTurn,
} from '../ai/mentor';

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

/** Optional free-form chat with a live mentor (needs the learner's own Claude API key). */
function AskSenior({ alert, submitted }: { alert: DrillAlert; submitted?: DrillAnswer & { score?: number } }) {
  const [open, setOpen] = useState(false);
  const [hasKey, setHasKey] = useState(() => !!getKey());
  const [turns, setTurns] = useState<MentorTurn[]>([]);
  const [pending, setPending] = useState<{ q: string; a: string } | null>(null);
  const [q, setQ] = useState('');
  const [err, setErr] = useState('');
  const session = useRef<MentorSession | null>(null);
  const abort = useRef<AbortController | null>(null);
  useEffect(() => () => abort.current?.abort(), []);

  if (!AI_AVAILABLE) return null;

  async function send() {
    const question = q.trim();
    if (!question || pending) return;
    session.current ??= new MentorSession(alert, submitted);
    setErr(''); setQ(''); setPending({ q: question, a: '' });
    abort.current = new AbortController();
    try {
      await session.current.ask(question, (soFar) => setPending({ q: question, a: soFar }), abort.current.signal);
      setTurns(session.current.turns);
    } catch (e) {
      const me = e instanceof MentorError ? e : new MentorError('Something went wrong talking to the mentor.');
      if (me.badKey) { forgetKey(); setHasKey(false); }
      setErr(me.message); setQ(question);
    } finally { setPending(null); abort.current = null; }
  }

  return (
    <details className="mentor-chat" open={open} onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary><b>Ask the senior a question</b> <span className="small dim">· live mentor, optional</span></summary>
      {!hasKey
        ? <KeySetup onReady={() => setHasKey(true)} />
        : (
          <>
            <div className="mentor-log" aria-live="polite">
              {turns.length === 0 && !pending && (
                <p className="small dim">{submitted
                  ? 'Ask why your call was off, what a field means, or have your notes reviewed.'
                  : 'Ask what a field means or where to look. I will not make the call for you before you submit.'}</p>
              )}
              {turns.map((t, i) => <div key={i} className={`mentor-msg ${t.role}`}>{t.text}</div>)}
              {pending && (<>
                <div className="mentor-msg user">{pending.q}</div>
                <div className="mentor-msg assistant">{pending.a || 'Thinking…'}</div>
              </>)}
            </div>
            {err && <div className="small mentor-err" role="alert">{err}</div>}
            <div className="mentor-input">
              <textarea rows={2} value={q} maxLength={MAX_QUESTION_CHARS} disabled={!!pending} aria-label="Question for the senior analyst"
                placeholder={submitted ? 'e.g. Why is this not a false positive?' : 'e.g. What does LogonType 3 mean?'}
                onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); void send(); } }} />
              {pending
                ? <button className="btn ghost sm" onClick={() => abort.current?.abort()}>Stop</button>
                : <button className="btn primary sm" disabled={!q.trim()} onClick={() => void send()}>Ask</button>}
            </div>
            <div className="between small dim">
              <span>Sent to the Claude API with your key: this alert{submitted ? ', the answer key, your answer and notes' : ' (not the answer)'} and your questions.</span>
              <button className="linkish" onClick={() => { forgetKey(); setHasKey(false); session.current = null; setTurns([]); }}>Forget key</button>
            </div>
          </>
        )}
    </details>
  );
}

function KeySetup({ onReady }: { onReady: () => void }) {
  const [k, setK] = useState('');
  const [keep, setKeep] = useState(false);
  const [model, setM] = useState<MentorModel>(getModel);
  const ok = looksLikeKey(k);
  return (
    <div className="mentor-key">
      <p className="small">
        The written coaching above works without this. To also ask free-form questions, paste a Claude API key.
        It goes from this browser straight to <span className="mono">api.anthropic.com</span> and nowhere else; Garrison has no server.
        The key is held in memory and is never saved to disk, share links or exported progress. Use a key with a spend limit, and do not do this on a shared computer.
      </p>
      <label className="drill-label" htmlFor="mentor-key-input">Claude API key</label>
      <input id="mentor-key-input" type="password" autoComplete="off" spellCheck={false} value={k} placeholder="sk-ant-…" onChange={(e) => setK(e.target.value)} />
      <label className="drill-label" htmlFor="mentor-model">Model</label>
      <select id="mentor-model" value={model} onChange={(e) => { const m = e.target.value as MentorModel; setM(m); setModel(m); }}>
        {MENTOR_MODELS.map((m) => <option key={m.id} value={m.id}>{m.label}</option>)}
      </select>
      <label className="drill-check small" style={{ display: 'flex', gap: 8, alignItems: 'center', justifyContent: 'flex-start', marginTop: 10 }}>
        <input type="checkbox" checked={keep} onChange={(e) => setKeep(e.target.checked)} />
        Keep the key until I close this tab
      </label>
      <div className="between" style={{ marginTop: 10 }}>
        <span className="small dim">{k && !ok ? 'That does not look like a Claude API key.' : ''}</span>
        <button className="btn primary sm" disabled={!ok} onClick={() => { setKey(k, keep); setK(''); onReady(); }}>Use this key</button>
      </div>
    </div>
  );
}
