// Progress view for the triage drill: results over time per ATT&CK technique,
// tactic, alert pack and difficulty tier, the weak spots, a "practise these
// next" queue, and reset / export / import of the learner's own history.
//
// Everything here stays in the browser. The export is a JSON file the learner
// saves themselves; an imported file is untrusted and goes through the strict
// validator in src/drill/history.ts before anything is kept.
import React, { useMemo, useRef, useState } from 'react';
import { DRILL_ALERTS } from '../drill/alerts';
import {
  HISTORY_KEY, MAX_EVENTS, MAX_IMPORT_BYTES, RECENT_N, WEAK_BELOW,
  exportHistory, importHistory, mergeHistory, practiceQueue, resetHistory, saveHistory, summarizeHistory,
  type DrillHistory, type Stat,
} from '../drill/history';
import { loadProgress } from '../engine/progress';
import { TIER_LABELS, TIER_ORDER, type Tier } from '../engine/types';
import { ALL_SCENARIOS } from '../scenarios';
import { Modal, scoreColor, useToast } from './common';

const QUEUE_SIZE = 10;
const KIND_LABEL: Record<Stat['kind'], string> = { technique: 'Technique', tactic: 'Tactic', pack: 'Pack', difficulty: 'Tier' };

function ago(days: number): string { return days === 0 ? 'today' : days === 1 ? 'yesterday' : `${days} days ago`; }

function Bars({ stats, empty }: { stats: Stat[]; empty: string }) {
  if (!stats.length) return <div className="small dim">{empty}</div>;
  return (
    <>
      {stats.map((b) => (
        <div key={b.key} className="drill-bar prog-bar" title={`${b.attempts} attempt${b.attempts === 1 ? '' : 's'} · all-time ${b.avg}% · last practised ${ago(b.daysSince)}`}>
          <span className="drill-bar-l">{b.label}</span>
          <span className="drill-bar-t"><i style={{ width: `${b.recent}%`, background: scoreColor(b.recent) }} /></span>
          <span className="drill-bar-n mono">{b.recent}%<span className="dim"> · {b.attempts}</span></span>
        </div>
      ))}
    </>
  );
}

/** Ticket-case scores by career tier, read from the existing case history. */
function caseTiers(): { tier: Tier; attempts: number; avg: number }[] {
  try {
    const tierOf = new Map(ALL_SCENARIOS.map((s) => [s.id, s.tier]));
    const history = loadProgress().history;
    return TIER_ORDER.map((tier) => {
      const scores = history.filter((h) => h && tierOf.get(h.scenarioId) === tier && typeof h.score === 'number' && h.score >= 0 && h.score <= 100).map((h) => h.score);
      return { tier, attempts: scores.length, avg: scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : 0 };
    }).filter((t) => t.attempts > 0);
  } catch { return []; }
}

export function ProgressView({ history, onChange, onPractice, onOpen }: {
  history: DrillHistory;
  onChange: (h: DrillHistory) => void;
  onPractice: (ids: string[]) => void;
  onOpen: (id: string) => void;
}) {
  const toast = useToast();
  const s = useMemo(() => summarizeHistory(history), [history]);
  const queue = useMemo(() => practiceQueue(history, QUEUE_SIZE), [history]);
  const tiers = useMemo(caseTiers, []);
  const [confirmReset, setConfirmReset] = useState(false);
  const [pending, setPending] = useState<DrillHistory | null>(null);
  const [importError, setImportError] = useState('');
  const fileInput = useRef<HTMLInputElement>(null);

  function download() {
    const blob = new Blob([exportHistory(history)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `garrison-drill-history-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = ''; // let the same file be chosen again
    setImportError(''); setPending(null);
    if (!file) return;
    // refuse on size before reading a byte of it
    if (file.size > MAX_IMPORT_BYTES) { setImportError(`That file is too large (limit ${Math.round(MAX_IMPORT_BYTES / 1024)} KB).`); return; }
    let text: string;
    try { text = await file.text(); } catch { setImportError('That file could not be read.'); return; }
    const result = importHistory(text);
    if (!result.ok) { setImportError(result.error); return; }
    if (!result.history.events.length) { setImportError('That export holds no results.'); return; }
    setPending(result.history);
  }

  function applyImport(mode: 'merge' | 'replace') {
    if (!pending) return;
    const next = mode === 'merge' ? mergeHistory(history, pending) : pending;
    saveHistory(next); onChange(next); setPending(null);
    toast(`Imported ${pending.events.length} result${pending.events.length === 1 ? '' : 's'}`, 'good');
  }

  const alertNumber = (id: string) => DRILL_ALERTS.findIndex((a) => a.id === id) + 1;
  const alertTitle = (id: string) => DRILL_ALERTS.find((a) => a.id === id)?.title ?? id;

  return (
    <div className="drill-summary">
      <div className="card">
        <h3 className="report-h">{!s.attempts ? 'Nothing recorded yet' : s.weak.length ? `Weak spots: ${s.weak.slice(0, 3).map((w) => w.label).join(' · ')}` : 'No weak spots in your recent results'}</h3>
        {s.attempts > 0 ? (
          <div className="report-kpis prog-kpis">
            <div className="rkpi"><div className="rk-n">{s.attempts}</div><div className="rk-l">Attempts · {s.alerts} alert{s.alerts === 1 ? '' : 's'}</div></div>
            <div className="rkpi"><div className="rk-n" style={{ color: scoreColor(s.avg) }}>{s.avg}%</div><div className="rk-l">Average score</div></div>
            <div className="rkpi"><div className="rk-n">{s.verdictAcc}%</div><div className="rk-l">Verdicts right</div></div>
            <div className="rkpi"><div className="rk-n">{s.techniqueAcc}%</div><div className="rk-l">ATT&amp;CK right</div></div>
            <div className="rkpi"><div className="rk-n" style={{ color: s.noteAvg === null ? undefined : scoreColor(s.noteAvg) }}>{s.noteAvg === null ? '—' : `${s.noteAvg}%`}</div><div className="rk-l">Note grade · {s.noteCount} note{s.noteCount === 1 ? '' : 's'}</div></div>
          </div>
        ) : <p className="small dim">Every alert you submit from now on is recorded here, in this browser only: which technique it was, how you scored, your note grade if you wrote one, and when. Triage a few alerts and come back.</p>}
      </div>

      <div className="drill-cols">
        <div className="card">
          <h4>Weak spots</h4>
          {s.weak.length === 0
            ? <div className="small dim">{s.attempts ? `Nothing under ${WEAK_BELOW}% with at least two attempts. Weak spots are judged on your last ${RECENT_N} attempts in each area.` : 'No results yet.'}</div>
            : (
              <table className="data">
                <thead><tr><th>Area</th><th>Last {RECENT_N}</th><th>Notes</th><th>Tries</th><th>Last</th></tr></thead>
                <tbody>
                  {s.weak.map((w) => (
                    <tr key={w.kind + w.key}>
                      <td><span className="chip">{KIND_LABEL[w.kind]}</span> {w.label}</td>
                      <td className="mono" style={{ color: scoreColor(w.recent), fontWeight: 700 }}>{w.recent}%</td>
                      <td className="mono">{w.noteAvg === null ? '—' : `${w.noteAvg}%`}</td>
                      <td className="mono">{w.attempts}</td>
                      <td className="small dim nowrap">{ago(w.daysSince)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
        </div>

        <div className="card">
          <div className="between">
            <h4 style={{ marginBottom: 0 }}>Practise these next</h4>
            <button className="btn primary sm" id="drill-practice-start" disabled={!queue.length} onClick={() => onPractice(queue.map((q) => q.id))}>Start practice session ({queue.length})</button>
          </div>
          <div className="small dim" style={{ margin: '6px 0 8px' }}>{s.attempts ? 'Drawn at random, with the odds weighted toward your weak spots, areas you have not practised lately, and alerts you have not seen.' : 'No history yet, so this is a random mix.'}</div>
          <ol className="prog-queue">
            {queue.map((q) => (
              <li key={q.id}>
                <button className="linkish" onClick={() => onOpen(q.id)}>#{alertNumber(q.id)} {alertTitle(q.id)}</button>
                <span className="small dim"> · {q.reason}</span>
              </li>
            ))}
          </ol>
        </div>
      </div>

      <div className="drill-cols">
        <div className="card"><h4>By ATT&amp;CK tactic</h4><Bars stats={s.byTactic} empty="No results yet." /><div className="tiny dim">A technique that belongs to several tactics counts toward each.</div></div>
        <div className="card">
          <h4>By alert pack</h4><Bars stats={s.byPack} empty="No results yet." />
          <h4 style={{ marginTop: 14 }}>By difficulty tier</h4><Bars stats={s.byDifficulty} empty="No results yet." />
          {tiers.length > 0 && (<>
            <h4 style={{ marginTop: 14 }}>Ticket cases by career tier</h4>
            {tiers.map((t) => (
              <div key={t.tier} className="drill-bar prog-bar">
                <span className="drill-bar-l">{TIER_LABELS[t.tier]}</span>
                <span className="drill-bar-t"><i style={{ width: `${t.avg}%`, background: scoreColor(t.avg) }} /></span>
                <span className="drill-bar-n mono">{t.avg}%<span className="dim"> · {t.attempts}</span></span>
              </div>
            ))}
            <div className="tiny dim">From your case history elsewhere in Garrison (average score per attempt). The drill itself has no career tiers.</div>
          </>)}
        </div>
      </div>
      <div className="tiny dim" style={{ margin: '-4px 0 12px' }}>Bars show the average triage score over your last {RECENT_N} attempts in each area; the number after the dot is how many attempts in total. Hover a bar for the all-time average and when you last practised it.</div>

      {s.byTechnique.length > 0 && (
        <div className="card">
          <h4>By ATT&amp;CK technique <span className="dim small" style={{ fontWeight: 400 }}>· weakest first</span></h4>
          <div className="prog-scroll">
            <table className="data">
              <thead><tr><th>Technique</th><th>Last {RECENT_N}</th><th>All-time</th><th>Verdict</th><th>Note grade</th><th>Tries</th><th>Last practised</th></tr></thead>
              <tbody>
                {s.byTechnique.map((t) => (
                  <tr key={t.key}>
                    <td><span className="mono">{t.key}</span> <span className="dim small">{t.label.slice(t.key.length + 1)}</span></td>
                    <td className="mono" style={{ color: scoreColor(t.recent), fontWeight: 700 }}>{t.recent}%</td>
                    <td className="mono">{t.avg}%</td>
                    <td className="mono">{t.verdictAcc}%</td>
                    <td className="mono">{t.noteAvg === null ? '—' : `${t.noteAvg}% (${t.noteCount})`}</td>
                    <td className="mono">{t.attempts}</td>
                    <td className="small dim nowrap">{ago(t.daysSince)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card">
        <h4>Your data</h4>
        <p className="small dim" style={{ marginTop: 0 }}>
          Kept only in this browser's local storage (<span className="mono">{HISTORY_KEY}</span>), up to the latest {MAX_EVENTS.toLocaleString('en-US')} results. Each result is an alert id, its technique, pack and difficulty, your scores and a time. No name, and none of your note text. Garrison has no server, so nothing is uploaded; export makes a file on your own computer.
        </p>
        <div className="flex wrap" style={{ gap: 8 }}>
          <button className="btn sm" id="drill-history-export" disabled={!s.attempts} onClick={download}>Export as JSON</button>
          <button className="btn sm" id="drill-history-import" onClick={() => fileInput.current?.click()}>Import from JSON…</button>
          <input ref={fileInput} id="drill-history-file" type="file" accept="application/json,.json" hidden onChange={(e) => void onFile(e)} />
          <span className="grow" />
          <button className="btn danger sm" id="drill-history-reset" disabled={!s.attempts} onClick={() => setConfirmReset(true)}>Reset progress history</button>
        </div>
        {importError && <div className="small mentor-err" role="alert" id="drill-history-import-error" style={{ marginTop: 8 }}>{importError}</div>}
      </div>

      {pending && (
        <Modal title="Import drill history?" onClose={() => setPending(null)}
          footer={<>
            <button className="btn ghost" onClick={() => setPending(null)}>Cancel</button>
            <button className="btn" id="drill-history-merge" onClick={() => applyImport('merge')}>Add to mine</button>
            <button className="btn danger" id="drill-history-replace" onClick={() => applyImport('replace')}>Replace mine</button>
          </>}>
          <p>The file passed every check and holds <b>{pending.events.length}</b> result{pending.events.length === 1 ? '' : 's'}. This browser currently holds <b>{history.events.length}</b>.</p>
          <p className="small dim">"Add to mine" keeps both and drops exact repeats. "Replace mine" discards what is stored here first. Either way only the latest {MAX_EVENTS.toLocaleString('en-US')} results are kept.</p>
        </Modal>
      )}

      {confirmReset && (
        <Modal title="Reset progress history?" onClose={() => setConfirmReset(false)}
          footer={<>
            <button className="btn ghost" onClick={() => setConfirmReset(false)}>Keep it</button>
            <button className="btn danger" id="drill-history-reset-confirm" onClick={() => { onChange(resetHistory()); setConfirmReset(false); toast('Progress history cleared', 'info'); }}>Clear history</button>
          </>}>
          <p>This removes all {history.events.length} recorded result{history.events.length === 1 ? '' : 's'} from this browser. It cannot be undone; export first if you want a copy. Your latest answers in the Alerts view and your case progress elsewhere in Garrison are not touched.</p>
        </Modal>
      )}
    </div>
  );
}
