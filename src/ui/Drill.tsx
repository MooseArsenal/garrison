import React, { useMemo, useState } from 'react';
import {
  ALERT_PACK, ATTACK, CATEGORIES, DIFFICULTY_LABEL, DRILL_ALERTS, SEVERITIES, VERDICTS,
  type DrillAlert, type DrillCategory, type DrillDifficulty, type DrillSeverity, type DrillVerdict,
} from '../drill/alerts';
import {
  MAX_POINTS, decodeBase64, loadDrill, orderedOptions, recordDrill, resetDrill, scoreAnswer, summarize,
  type DrillAnswer, type DrillProgress, type DrillRecord,
} from '../drill/scoring';
import { loadHistory, recordEvent, type DrillHistory } from '../drill/history';
import { VERDICT_CONFUSION, coachFor, loadMentorMode, saveMentorMode } from '../drill/coach';
import { Diff, Modal, ThemeToggle, scoreColor, useToast } from './common';
import { MentorBefore, MentorDebrief } from './Mentor';
import { NoteGradePanel } from './NoteGrade';
import { MAX_NOTE_CHARS, gradeNote } from '../drill/noteGrade';
import { ProgressView } from './DrillProgress';

const VERDICT_LABEL = Object.fromEntries(VERDICTS.map((v) => [v.id, v.label])) as Record<DrillVerdict, string>;
const CATEGORY_LABEL = Object.fromEntries(CATEGORIES.map((c) => [c.id, c.label])) as Record<DrillCategory, string>;
const sevLabel = (s: DrillSeverity) => s[0].toUpperCase() + s.slice(1);

type Diffs = 'all' | `${DrillDifficulty}`;
type Cats = 'all' | DrillCategory;

/** A temporary run of alerts that replaces the filtered list: a practice
 *  session weighted toward weak spots. Answers given in a deck are tracked for
 *  the session, so an alert answered before is presented fresh. */
type Deck = { kind: 'practice'; alerts: DrillAlert[] };
const ALERT_BY_ID = new Map(DRILL_ALERTS.map((a) => [a.id, a]));

export function Drill({ onExit }: { onExit: () => void }) {
  const [progress, setProgress] = useState<DrillProgress>(loadDrill);
  const [diff, setDiff] = useState<Diffs>('all');
  const [cat, setCat] = useState<Cats>('all');
  const [onlyOpen, setOnlyOpen] = useState(false);
  const [view, setView] = useState<'drill' | 'summary' | 'progress'>('drill');
  const [history, setHistory] = useState<DrillHistory>(loadHistory);
  const [deck, setDeck] = useState<Deck | null>(null);
  const [deckAnswers, setDeckAnswers] = useState<Record<string, DrillRecord>>({});
  const [confirmReset, setConfirmReset] = useState(false);
  const [mentor, setMentor] = useState<boolean>(loadMentorMode);
  const toast = useToast();
  const [currentId, setCurrentId] = useState<string>(() => (DRILL_ALERTS.find((a) => !loadDrill().answers[a.id]) ?? DRILL_ALERTS[0]).id);

  const list = useMemo(() => deck ? deck.alerts : DRILL_ALERTS.filter((a) =>
    (diff === 'all' || a.difficulty === Number(diff)) &&
    (cat === 'all' || a.category === cat) &&
    (!onlyOpen || !progress.answers[a.id] || a.id === currentId),
  ), [deck, diff, cat, onlyOpen, progress, currentId]);
  // inside a deck only this session's answers count, so every alert starts unanswered
  const answers: Record<string, DrillRecord> = deck ? deckAnswers : progress.answers;
  const numberOf = (a: DrillAlert) => DRILL_ALERTS.indexOf(a) + 1;

  // keep the current alert inside the filtered list
  const current = list.find((a) => a.id === currentId) ?? list[0];
  const idx = current ? list.indexOf(current) : -1;

  const summary = useMemo(() => summarize(progress), [progress]);

  function go(delta: number) {
    if (!list.length) return;
    const n = (idx + delta + list.length) % list.length;
    setCurrentId(list[n].id);
  }
  function nextOpen() {
    const after = [...list.slice(idx + 1), ...list.slice(0, idx + 1)];
    const open = after.find((a) => !answers[a.id]);
    if (open) setCurrentId(open.id);
    else if (deck) { endDeck(); setView('progress'); toast('Practice session complete', 'good'); }
    else if (Object.keys(progress.answers).length >= DRILL_ALERTS.length) setView('summary');
    else go(1);
  }
  function startPractice(ids: string[]) {
    const alerts = ids.map((id) => ALERT_BY_ID.get(id)).filter((a): a is DrillAlert => !!a);
    if (!alerts.length) return;
    setDeck({ kind: 'practice', alerts }); setDeckAnswers({}); setCurrentId(alerts[0].id); setView('drill');
  }
  function endDeck() { setDeck(null); setDeckAnswers({}); }
  function openAlert(id: string) { endDeck(); setDiff('all'); setCat('all'); setOnlyOpen(false); setCurrentId(id); setView('drill'); }
  function submit(alert: DrillAlert, a: DrillAnswer) {
    const s = scoreAnswer(alert, a).total;
    // the latest answer to a reviewed alert is kept as before
    if (ALERT_PACK[alert.id]) setProgress(recordDrill(progress, alert, a));
    if (deck) setDeckAnswers({ ...deckAnswers, [alert.id]: { ...a, score: s, at: new Date().toISOString() } });
    // and every attempt is added to the history behind the Progress view
    setHistory(recordEvent(history, alert, a, a.notes ? gradeNote(alert, a.notes).total : null));
    toast(`${s}/${MAX_POINTS}`, s >= 70 ? 'good' : s >= 50 ? 'info' : 'bad');
  }

  return (
    <div className="drill">
      <div className="brandbar">
        <div className="flex" style={{ gap: 12 }}>
          <button className="btn ghost sm" onClick={onExit}>← Menu</button>
          <div>
            <h1 className="drill-h">Triage drill</h1>
            <div className="sub dim small">{mentor ? 'Call the verdict, severity and ATT&CK technique. A senior analyst talks you through each one.' : 'Call the verdict, severity and ATT&CK technique for each alert. Tier 1 pace.'}</div>
          </div>
        </div>
        <div className="flex" style={{ gap: 8 }}>
          <button className={`btn sm ${view === 'drill' ? 'primary' : 'ghost'}`} onClick={() => setView('drill')}>Alerts</button>
          <button className={`btn sm ${view === 'summary' ? 'primary' : 'ghost'}`} onClick={() => setView('summary')}>Weak areas</button>
          <button className={`btn sm ${view === 'progress' ? 'primary' : 'ghost'}`} id="drill-progress-tab" onClick={() => setView('progress')}>Progress</button>
          <ThemeToggle />
        </div>
      </div>

      <div className="stat-row">
        <div className="stat"><div className="n">{summary.answered}/{summary.total}</div><div className="l">Alerts triaged</div></div>
        <div className="stat"><div className="n" style={{ color: summary.answered ? scoreColor(summary.pct) : undefined }}>{summary.answered ? `${summary.pct}%` : '—'}</div><div className="l">Running score</div></div>
        <div className="stat"><div className="n">{summary.answered ? `${summary.verdictAcc}%` : '—'}</div><div className="l">Verdicts right</div></div>
        <div className="stat"><div className="n">{summary.answered ? `${summary.techniqueAcc}%` : '—'}</div><div className="l">ATT&amp;CK right</div></div>
      </div>

      {view === 'progress'
        ? <ProgressView history={history} onChange={setHistory} onPractice={startPractice} onOpen={openAlert} />
        : view === 'summary'
        ? <Summary progress={progress} onReset={() => setConfirmReset(true)} onOpen={openAlert} />
        : (
          <>
            {deck && (
              <div className="card deck-banner" id="drill-deck-banner">
                <div className="between wrap">
                  <span><b>Practice session</b> <span className="small dim">· {deck.alerts.length} alerts weighted toward your weak spots · {Object.keys(deckAnswers).length} done</span></span>
                  <button className="btn ghost sm" id="drill-deck-end" onClick={endDeck}>End session</button>
                </div>
              </div>
            )}
            {!deck && <div className="drill-filters">
              <label>Difficulty
                <select id="drill-diff" value={diff} onChange={(e) => setDiff(e.target.value as Diffs)}>
                  <option value="all">All</option>
                  {([1, 2, 3] as DrillDifficulty[]).map((d) => <option key={d} value={String(d)}>{DIFFICULTY_LABEL[d]}</option>)}
                </select>
              </label>
              <label>Category
                <select id="drill-cat" value={cat} onChange={(e) => setCat(e.target.value as Cats)}>
                  <option value="all">All</option>
                  {CATEGORIES.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
                </select>
              </label>
              <label className="drill-check">
                <input id="drill-open" type="checkbox" checked={onlyOpen} onChange={(e) => setOnlyOpen(e.target.checked)} />
                Unanswered only
              </label>
              <label className="drill-check" title="A senior analyst frames each alert, asks guiding questions, and debriefs your answer in depth. Turn it off for a quick-fire run.">
                <input id="drill-mentor" type="checkbox" checked={mentor} onChange={(e) => { setMentor(e.target.checked); saveMentorMode(e.target.checked); }} />
                Mentor mode
              </label>
              <span className="grow" />
              <span className="small dim">{list.length} alert{list.length === 1 ? '' : 's'} match</span>
            </div>}

            <div className="drill-strip" aria-label="Alerts">
              {list.map((a, i) => {
                const r = answers[a.id];
                return (
                  <button key={a.id} className={`drill-dot ${a.id === current?.id ? 'on' : ''} ${r ? 'done' : ''}`}
                    style={r ? { borderColor: scoreColor(r.score), color: scoreColor(r.score) } : undefined}
                    title={`${a.title}${r ? ` · ${r.score}/100` : ''}`}
                    onClick={() => setCurrentId(a.id)}>{numberOf(a)}</button>
                );
              })}
            </div>

            {!current
              ? <div className="card empty">{onlyOpen ? 'Every alert in this filter is answered. Clear "Unanswered only" to review them, or open Weak areas.' : 'No alerts match these filters.'}</div>
              : <AlertWork key={`${current.id}:${answers[current.id]?.at ?? 'open'}`} alert={current} number={numberOf(current)}
                  saved={answers[current.id]} mentor={mentor}
                  onSubmit={(a) => submit(current, a)}
                  onPrev={() => go(-1)} onNext={nextOpen} />}

            <Toolbox />
          </>
        )}

      {confirmReset && (
        <Modal title="Clear drill progress?" onClose={() => setConfirmReset(false)}
          footer={<>
            <button className="btn ghost" onClick={() => setConfirmReset(false)}>Keep it</button>
            <button className="btn danger" id="drill-reset-confirm" onClick={() => { endDeck(); setProgress(resetDrill()); setConfirmReset(false); setView('drill'); setCurrentId(DRILL_ALERTS[0].id); toast('Drill progress cleared', 'info'); }}>Clear answers</button>
          </>}>
          <p>This removes your latest answers, notes and scores for the triage drill in this browser. Your case progress elsewhere in Garrison is not touched, and neither is the history behind the Progress view, which has its own reset.</p>
        </Modal>
      )}
    </div>
  );
}

function AlertWork({ alert, number, saved, mentor, onSubmit, onPrev, onNext }: {
  alert: DrillAlert; number: number; saved?: DrillAnswer & { score: number }; mentor: boolean;
  onSubmit: (a: DrillAnswer) => void; onPrev: () => void; onNext: () => void;
}) {
  const [verdict, setVerdict] = useState<DrillVerdict | ''>(saved?.verdict ?? '');
  const [severity, setSeverity] = useState<DrillSeverity | ''>(saved?.severity ?? '');
  const [technique, setTechnique] = useState<string>(saved?.technique ?? '');
  const [notes, setNotes] = useState<string>(saved?.notes ?? '');
  const [revealed, setRevealed] = useState<boolean>(!!saved);
  const options = useMemo(() => orderedOptions(alert), [alert]);
  const ready = verdict && severity && technique;
  const result = revealed && ready ? scoreAnswer(alert, { verdict, severity, technique }) : null;

  function submit() {
    if (!ready) return;
    onSubmit({ verdict, severity, technique, notes: notes.trim() || undefined });
    setRevealed(true);
  }
  function retry() { setRevealed(false); }

  return (
    <div className="drill-grid">
      <section className="card drill-alert">
        <div className="between drill-meta">
          <span className="small dim">#{number} · {CATEGORY_LABEL[alert.category]}</span>
          <span className="flex small dim" style={{ gap: 6 }}>{DIFFICULTY_LABEL[alert.difficulty]} <Diff n={alert.difficulty * 2 - 1} /></span>
        </div>
        <h2 className="drill-title">{alert.title}</h2>
        <div className="small dim">{alert.source} · {alert.time}</div>
        <table className="drill-raw mono">
          <tbody>
            {alert.fields.map(([k, v]) => <tr key={k}><th>{k}</th><td>{v}</td></tr>)}
          </tbody>
        </table>
        {alert.context && alert.context.length > 0 && (
          <div className="drill-context">
            <div className="small drill-label">Enrichment</div>
            <ul>{alert.context.map((c) => <li key={c}>{c}</li>)}</ul>
          </div>
        )}
        {mentor && !revealed && <MentorBefore key={alert.id} alert={alert} />}
      </section>

      <section className="card drill-answer">
        <fieldset disabled={revealed}>
          <legend className="drill-label">Verdict</legend>
          {VERDICTS.map((v) => (
            <label key={v.id} className={`drill-opt ${verdict === v.id ? 'on' : ''} ${result ? (v.id === alert.answer.verdict ? 'right' : verdict === v.id ? 'wrong' : '') : ''}`}>
              <input type="radio" name="verdict" value={v.id} checked={verdict === v.id} onChange={() => setVerdict(v.id)} />
              <span><b>{v.label}</b><span className="small dim"> · {v.hint}</span></span>
            </label>
          ))}
        </fieldset>

        <fieldset disabled={revealed}>
          <legend className="drill-label">Severity after triage</legend>
          <div className="drill-sev">
            {SEVERITIES.map((s) => (
              <label key={s} className={`drill-pill ${severity === s ? 'on' : ''} ${result ? (s === alert.answer.severity ? 'right' : severity === s ? 'wrong' : '') : ''}`}>
                <input type="radio" name="severity" value={s} checked={severity === s} onChange={() => setSeverity(s)} />
                {sevLabel(s)}
              </label>
            ))}
          </div>
        </fieldset>

        <fieldset disabled={revealed}>
          <legend className="drill-label">ATT&amp;CK technique this detection is about</legend>
          {options.map((t) => (
            <label key={t} className={`drill-opt ${technique === t ? 'on' : ''} ${result ? (t === alert.answer.technique || alert.alsoAccept?.includes(t) ? 'right' : technique === t ? 'wrong' : '') : ''}`}>
              <input type="radio" name="technique" value={t} checked={technique === t} onChange={() => setTechnique(t)} />
              <span><b className="mono">{t}</b> <span className="dim">{ATTACK[t]}</span></span>
            </label>
          ))}
        </fieldset>

        <label className="drill-label" htmlFor="drill-notes">Analyst note (optional, graded when you submit)</label>
        <textarea id="drill-notes" rows={5} value={notes} disabled={revealed} maxLength={MAX_NOTE_CHARS}
          placeholder="Write the note you would leave on the ticket: what happened, the evidence (quote the values), your verdict and severity, what you did, and whether you escalated it and to whom."
          onChange={(e) => setNotes(e.target.value.slice(0, MAX_NOTE_CHARS))} />
        {!revealed && <div className="tiny dim">{notes.trim() ? `${notes.trim().split(/\s+/).length} words · aim for 25 to 200` : 'Leave it empty for a quick-fire run. A note is scored against a rubric, with the reason for every point.'}</div>}

        {!revealed && (
          <div className="between" style={{ marginTop: 12 }}>
            <button className="btn ghost sm" onClick={onPrev}>← Previous</button>
            <button className="btn primary" id="drill-submit" disabled={!ready} onClick={submit}>{ready ? 'Submit triage' : 'Pick all three to submit'}</button>
          </div>
        )}

        {result && (
          <div className="drill-result">
            <div className="between">
              <div className="drill-score" style={{ color: scoreColor(result.total) }}>{result.total}<span className="dim">/{MAX_POINTS}</span></div>
              <div className="small drill-breakdown">
                <div>{result.verdictOk ? '✓' : '✗'} Verdict {result.verdict}/50{!result.verdictOk && <> · answer: <b>{VERDICT_LABEL[alert.answer.verdict]}</b></>}</div>
                <div>{result.severityOk ? '✓' : result.severityNear ? '≈' : '✗'} Severity {result.severity}/20{!result.severityOk && <> · answer: <b>{sevLabel(alert.answer.severity)}</b></>}</div>
                <div>{result.techniqueOk ? '✓' : '✗'} Technique {result.technique}/30{!result.techniqueOk && <> · answer: <b className="mono">{alert.answer.technique}</b></>}</div>
              </div>
            </div>
            <NoteGradePanel alert={alert} answer={{ verdict: verdict as DrillVerdict, severity: severity as DrillSeverity, technique, notes: notes.trim() || undefined }} score={result.total} />
            {mentor
              ? <MentorDebrief alert={alert} answer={{ verdict: verdict as DrillVerdict, severity: severity as DrillSeverity, technique, notes: notes.trim() || undefined }} score={result.total} />
              : (<>
                <div className="drill-label">Key evidence</div>
                <ul>{alert.evidence.map((e) => <li key={e}>{e}</li>)}</ul>
                <div className="drill-label">Next step</div>
                <p>{alert.nextStep}</p>
                <div className="drill-label">Why</div>
                <p>{alert.explain}</p>
              </>)}
            <div className="between" style={{ marginTop: 12 }}>
              <button className="btn ghost sm" onClick={retry}>↺ Try again</button>
              <button className="btn primary" id="drill-next" onClick={onNext}>Next alert →</button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}

function Summary({ progress, onReset, onOpen }: { progress: DrillProgress; onReset: () => void; onOpen: (id: string) => void }) {
  const s = useMemo(() => summarize(progress), [progress]);
  // the take-away habit from each alert that lost points, worst first
  const habits = useMemo(() => DRILL_ALERTS
    .filter((a) => progress.answers[a.id] && progress.answers[a.id].score < MAX_POINTS && coachFor(a))
    .sort((a, b) => progress.answers[a.id].score - progress.answers[b.id].score)
    .slice(0, 6)
    .map((a) => ({ id: a.id, habit: coachFor(a)!.habit })), [progress]);
  if (!s.answered) {
    return <div className="card empty">Triage a few alerts and your weak areas will show up here.</div>;
  }
  const bar = (b: { key: string; label: string; answered: number; pct: number }) => (
    <div key={b.key} className="drill-bar">
      <span className="drill-bar-l">{b.label}</span>
      <span className="drill-bar-t"><i style={{ width: `${b.answered ? b.pct : 0}%`, background: scoreColor(b.pct) }} /></span>
      <span className="drill-bar-n mono">{b.answered ? `${b.pct}%` : '—'}<span className="dim"> · {b.answered}</span></span>
    </div>
  );
  return (
    <div className="drill-summary">
      <div className="card">
        <h3 className="report-h">{s.weakest.length ? `Work on: ${s.weakest.map((b) => b.label.toLowerCase()).join(', ')}` : s.answered < s.total ? 'No weak spots yet. Keep going.' : 'Solid across the board.'}</h3>
        <div className="report-kpis">
          <div className="rkpi"><div className="rk-n" style={{ color: scoreColor(s.pct) }}>{s.pct}%</div><div className="rk-l">Score · {s.points}/{s.max}</div></div>
          <div className="rkpi"><div className="rk-n">{s.verdictAcc}%</div><div className="rk-l">Verdicts</div></div>
          <div className="rkpi"><div className="rk-n">{s.severityAcc}%</div><div className="rk-l">Severity exact</div></div>
          <div className="rkpi"><div className="rk-n">{s.techniqueAcc}%</div><div className="rk-l">ATT&amp;CK</div></div>
        </div>
      </div>
      <div className="drill-cols">
        <div className="card">
          <h4>By category</h4>
          {s.byCategory.map(bar)}
        </div>
        <div className="card">
          <h4>By correct verdict</h4>
          {s.byVerdict.map(bar)}
          {s.confusions.length > 0 && (
            <ul className="small" style={{ marginTop: 10 }}>
              {s.confusions.map((c) => <li key={c.actual + c.chosen}>Called a <b>{VERDICT_LABEL[c.actual].toLowerCase()}</b> a <b>{VERDICT_LABEL[c.chosen].toLowerCase()}</b> ×{c.count}</li>)}
            </ul>
          )}
        </div>
      </div>
      {(s.confusions.length > 0 || habits.length > 0) && (
        <div className="card mentor-plan">
          <div className="mentor-head"><span className="mentor-badge">Senior analyst</span><span className="small dim">what I would have you work on</span></div>
          {s.confusions.slice(0, 2).map((c) => (
            <p key={c.actual + c.chosen}><b>You called a {VERDICT_LABEL[c.actual].toLowerCase()} a {VERDICT_LABEL[c.chosen].toLowerCase()} {c.count === 1 ? 'once' : `${c.count} times`}.</b> {VERDICT_CONFUSION[`${c.actual}>${c.chosen}`]}</p>
          ))}
          {habits.length > 0 && (<>
            <div className="drill-label">Habits to build, from the alerts you dropped points on</div>
            <ul>
              {habits.map((h) => <li key={h.id}>{h.habit} <button className="linkish small" onClick={() => onOpen(h.id)}>#{DRILL_ALERTS.findIndex((a) => a.id === h.id) + 1}</button></li>)}
            </ul>
          </>)}
        </div>
      )}
      {s.missedTechniques.length > 0 && (
        <div className="card">
          <h4>ATT&amp;CK techniques to review</h4>
          <table className="data report-table">
            <thead><tr><th>Alert</th><th>Right answer</th><th>You chose</th></tr></thead>
            <tbody>
              {s.missedTechniques.map((m) => {
                const a = DRILL_ALERTS.find((x) => x.id === m.alertId)!;
                return (
                  <tr key={m.alertId}>
                    <td><button className="linkish" onClick={() => onOpen(a.id)}>#{DRILL_ALERTS.indexOf(a) + 1} {a.title}</button></td>
                    <td><span className="mono">{m.id}</span> <span className="dim small">{ATTACK[m.id]}</span></td>
                    <td><span className="mono">{m.chose}</span></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <div className="flex" style={{ justifyContent: 'flex-end' }}>
        <button className="btn danger sm" id="drill-reset" onClick={onReset}>Clear drill progress</button>
      </div>
    </div>
  );
}

function Toolbox() {
  const [b64, setB64] = useState('');
  let out = '';
  let err = '';
  if (b64.trim()) { try { out = decodeBase64(b64); } catch { err = 'Not valid Base64.'; } }
  return (
    <details className="card drill-tools">
      <summary><b>Analyst toolbox</b> <span className="small dim">· Base64 decoder (handles PowerShell -enc)</span></summary>
      <textarea id="drill-b64" rows={2} className="mono" placeholder="Paste a Base64 string, e.g. the value after -enc" value={b64} onChange={(e) => setB64(e.target.value)} />
      {err && <div className="small" style={{ color: 'var(--red)' }}>{err}</div>}
      {out && <pre className="drill-decoded mono" id="drill-b64-out">{out}</pre>}
    </details>
  );
}
