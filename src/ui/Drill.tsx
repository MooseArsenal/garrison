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
import {
  GENERATED_LABEL, GENERATOR_TECHNIQUES, GeneratorError, MAX_SEED, generateAlerts, parseSeed, type Rejected,
} from '../drill/pack-generated';

const VERDICT_LABEL = Object.fromEntries(VERDICTS.map((v) => [v.id, v.label])) as Record<DrillVerdict, string>;
const CATEGORY_LABEL = Object.fromEntries(CATEGORIES.map((c) => [c.id, c.label])) as Record<DrillCategory, string>;
const sevLabel = (s: DrillSeverity) => s[0].toUpperCase() + s.slice(1);

type Diffs = 'all' | `${DrillDifficulty}`;
type Cats = 'all' | DrillCategory;

/** A temporary run of alerts that replaces the filtered list: a practice
 *  session weighted toward weak spots. Answers given in a deck are tracked for
 *  the session, so an alert answered before is presented fresh. */
type Deck =
  | { kind: 'practice'; alerts: DrillAlert[] }
  | { kind: 'generated'; alerts: DrillAlert[]; seed: number; technique: string | null; rejected: Rejected[] };
const GENERATED_COUNTS = [8, 16, 24];
const ALERT_BY_ID = new Map(DRILL_ALERTS.map((a) => [a.id, a]));

export function Drill({ onExit }: { onExit: () => void }) {
  const [progress, setProgress] = useState<DrillProgress>(loadDrill);
  const [diff, setDiff] = useState<Diffs>('all');
  const [cat, setCat] = useState<Cats>('all');
  const [onlyOpen, setOnlyOpen] = useState(false);
  const [view, setView] = useState<'drill' | 'summary' | 'progress' | 'generated'>('drill');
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
  const numberOf = (a: DrillAlert) => (deck?.kind === 'generated' ? deck.alerts.indexOf(a) : DRILL_ALERTS.indexOf(a)) + 1;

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
    else if (deck) { endDeck(); setView('progress'); toast(deck.kind === 'generated' ? 'Generated set complete' : 'Practice session complete', 'good'); }
    else if (Object.keys(progress.answers).length >= DRILL_ALERTS.length) setView('summary');
    else go(1);
  }
  function startPractice(ids: string[]) {
    const alerts = ids.map((id) => ALERT_BY_ID.get(id)).filter((a): a is DrillAlert => !!a);
    if (!alerts.length) return;
    setDeck({ kind: 'practice', alerts }); setDeckAnswers({}); setCurrentId(alerts[0].id); setView('drill');
  }
  /** Deal a set from the generator. Returns an error message, or '' when it worked. */
  function startGenerated(seed: number, technique: string | null, count: number): string {
    try {
      const batch = generateAlerts({ seed, count, technique });
      if (!batch.alerts.length) return 'Every generated alert failed validation, so there is nothing to show. Try another seed.';
      setDeck({ kind: 'generated', alerts: batch.alerts, seed: batch.seed, technique, rejected: batch.rejected });
      setDeckAnswers({}); setCurrentId(batch.alerts[0].id); setView('drill');
      return '';
    } catch (e) { return e instanceof GeneratorError ? e.message : 'The generator failed.'; }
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
          <button className={`btn sm ${view === 'generated' ? 'primary' : 'ghost'}`} id="drill-generated-tab" title={GENERATED_LABEL} onClick={() => setView('generated')}>Generated practice</button>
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

      {view === 'generated'
        ? <GeneratedSetup current={deck?.kind === 'generated' ? deck : null} onDeal={startGenerated} />
        : view === 'progress'
        ? <ProgressView history={history} onChange={setHistory} onPractice={startPractice} onOpen={openAlert} />
        : view === 'summary'
        ? <Summary progress={progress} onReset={() => setConfirmReset(true)} onOpen={openAlert} />
        : (
          <>
            {deck?.kind === 'practice' && (
              <div className="card deck-banner" id="drill-deck-banner">
                <div className="between wrap">
                  <span><b>Practice session</b> <span className="small dim">· {deck.alerts.length} alerts weighted toward your weak spots · {Object.keys(deckAnswers).length} done</span></span>
                  <button className="btn ghost sm" id="drill-deck-end" onClick={endDeck}>End session</button>
                </div>
              </div>
            )}
            {deck?.kind === 'generated' && (
              <div className="card deck-banner gen" id="drill-generated-banner" role="note">
                <div className="between wrap">
                  <span><b>⚠ {GENERATED_LABEL}</b> <span className="small dim">· seed <span className="mono">{deck.seed}</span>{deck.technique ? <> · <span className="mono">{deck.technique}</span></> : ''} · {deck.alerts.length} alerts · {Object.keys(deckAnswers).length} done</span></span>
                  <span className="flex" style={{ gap: 8 }}>
                    <button className="btn ghost sm" onClick={() => setView('generated')}>New set</button>
                    <button className="btn ghost sm" id="drill-deck-end" onClick={endDeck}>Back to reviewed alerts</button>
                  </span>
                </div>
                <div className="small dim">Built from templates by a script, with made-up hosts, users and addresses. They pass the same automatic checks as the reviewed alerts, but no person has read them: if one looks wrong, trust the reviewed set.</div>
                {deck.rejected.length > 0 && (
                  <details className="small">
                    <summary>{deck.rejected.length} generated alert{deck.rejected.length === 1 ? '' : 's'} failed validation and {deck.rejected.length === 1 ? 'was' : 'were'} left out</summary>
                    <ul>{deck.rejected.map((r) => <li key={r.id}><span className="mono">{r.id}</span> {r.title}: {r.problems.join(' · ')}</li>)}</ul>
                  </details>
                )}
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
                  saved={answers[current.id]} mentor={mentor} generated={deck?.kind === 'generated'}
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

function AlertWork({ alert, number, saved, mentor, generated, onSubmit, onPrev, onNext }: {
  alert: DrillAlert; number: number; saved?: DrillAnswer & { score: number }; mentor: boolean; generated?: boolean;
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
          <span className="small dim">{generated ? 'G' : '#'}{number} · {CATEGORY_LABEL[alert.category]}{generated && <> · <span className="gen-flag">{GENERATED_LABEL}</span></>}</span>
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

/** Start screen for generated practice: pick a seed, optionally one technique, and deal. */
function GeneratedSetup({ current, onDeal }: {
  current: { seed: number; technique: string | null } | null;
  onDeal: (seed: number, technique: string | null, count: number) => string;
}) {
  const [seedText, setSeedText] = useState<string>(() => String(current ? current.seed + 1 : 1));
  const [technique, setTechnique] = useState<string>(current?.technique ?? '');
  const [count, setCount] = useState<number>(GENERATED_COUNTS[0]);
  const [err, setErr] = useState('');
  const seed = parseSeed(seedText);
  function deal() {
    if (seed === null) return;
    // the technique comes from a fixed list, never from typed text
    setErr(onDeal(seed, GENERATOR_TECHNIQUES.includes(technique) ? technique : null, GENERATED_COUNTS.includes(count) ? count : GENERATED_COUNTS[0]));
  }
  return (
    <div className="drill-summary">
      <div className="card deck-banner gen" role="note">
        <b>⚠ {GENERATED_LABEL}</b>
        <div className="small dim">These alerts are assembled by a script from templates and a seed number: no AI, no network. Hosts, users, times, counts and addresses change with the seed, and each technique comes both as a real attack and as a harmless look-alike, so you cannot answer from memory. Every one passes the same automatic checks as the 105 reviewed alerts, and any that fails is left out and listed. No instructor has read them.</div>
      </div>
      <div className="card">
        <h4>Deal a generated set</h4>
        <div className="drill-filters">
          <label>Seed
            <input id="gen-seed" className="mono" inputMode="numeric" maxLength={10} value={seedText} style={{ width: '9em' }}
              onChange={(e) => setSeedText(e.target.value.replace(/[^0-9]/g, '').slice(0, 10))}
              onKeyDown={(e) => { if (e.key === 'Enter') deal(); }} />
          </label>
          <button className="btn ghost sm" onClick={() => setSeedText(String(Math.floor(Math.random() * 1_000_000)))}>Random seed</button>
          <label>Technique
            <select id="gen-technique" value={technique} onChange={(e) => setTechnique(e.target.value)}>
              <option value="">All {GENERATOR_TECHNIQUES.length}</option>
              {GENERATOR_TECHNIQUES.map((t) => <option key={t} value={t}>{t} {ATTACK[t]}</option>)}
            </select>
          </label>
          <label>Alerts
            <select id="gen-count" value={count} onChange={(e) => setCount(Number(e.target.value))}>
              {GENERATED_COUNTS.map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
          </label>
          <span className="grow" />
          <button className="btn primary" id="gen-deal" disabled={seed === null} onClick={deal}>Deal generated alerts</button>
        </div>
        {seed === null && <div className="small mentor-err">The seed is a whole number from 0 to {MAX_SEED}.</div>}
        {err && <div className="small mentor-err" role="alert">{err}</div>}
        <p className="small dim" style={{ marginBottom: 0 }}>The same seed always deals the same alerts, so you can share a seed with a study partner or repeat a set. Results count toward the Progress view under the "Generated practice" pack; they are not added to your 105-alert score or to the Weak areas view.</p>
      </div>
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
