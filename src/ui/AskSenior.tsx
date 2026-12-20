// "Ask the senior": optional free-form chat with a live mentor, using the
// learner's own Claude API key. Only part of the build when it is made with
// VITE_GARRISON_AI=on; Mentor.tsx loads this module lazily behind that flag.
import React, { useEffect, useRef, useState } from 'react';
import type { DrillAlert } from '../drill/alerts';
import type { DrillAnswer } from '../drill/scoring';
import {
  MAX_QUESTION_CHARS, MENTOR_MODELS, MentorError, MentorSession,
  forgetKey, getKey, getModel, looksLikeKey, setKey, setModel, type MentorModel, type MentorTurn,
} from '../ai/mentor';

/** Optional free-form chat with a live mentor (needs the learner's own Claude API key). */
export default function AskSenior({ alert, submitted }: { alert: DrillAlert; submitted?: DrillAnswer & { score?: number } }) {
  const [open, setOpen] = useState(false);
  const [hasKey, setHasKey] = useState(() => !!getKey());
  const [turns, setTurns] = useState<MentorTurn[]>([]);
  const [pending, setPending] = useState<{ q: string; a: string } | null>(null);
  const [q, setQ] = useState('');
  const [err, setErr] = useState('');
  const session = useRef<MentorSession | null>(null);
  const abort = useRef<AbortController | null>(null);
  useEffect(() => () => abort.current?.abort(), []);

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

/** The key panel, shared with the note review (NoteReview.tsx). */
export function KeySetup({ onReady }: { onReady: () => void }) {
  const [k, setK] = useState('');
  const [keep, setKeep] = useState(false);
  const [model, setM] = useState<MentorModel>(getModel);
  const ok = looksLikeKey(k);
  return (
    <div className="mentor-key">
      <p className="small">
        The written coaching above works without this. To also ask free-form questions, paste a Claude API key.
        It goes from this browser straight to <span className="mono">api.anthropic.com</span> and nowhere else; Garrison has no server.
        The key is held in memory only and is never saved to disk, share links or exported progress. Use a key with a spend limit, and do not do this on a shared computer.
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
