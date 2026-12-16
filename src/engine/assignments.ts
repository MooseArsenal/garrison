// Link-based assignments (no backend). A teacher encodes an assignment into a
// URL (#assign=<code>); a student works it and encodes a completion receipt
// they send back; the teacher's gradebook decodes pasted receipts. All state
// lives in the URL/clipboard and the browser — nothing is stored server-side.
// Receipts are self-reported (practice-grade), not a verified credential.

export interface Assignment {
  v: 1;
  title: string;
  from: string;        // instructor name
  note?: string;       // instructions / due date
  pass: number;        // passing score (0-100)
  items: string[];     // ordered scenario ids
  pathId?: string;     // optional source learning path (recommended reading)
  created: string;     // ISO date
}

export interface Receipt {
  v: 1;
  a: string;           // assignment title
  by: string;          // student name
  at: string;          // ISO date
  pass: number;
  results: { id: string; score: number; passed: boolean; attempts: number }[];
}

function b64urlEncode(obj: unknown): string {
  const json = JSON.stringify(obj);
  const b64 = btoa(unescape(encodeURIComponent(json)));
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode<T>(code: string): T | null {
  try {
    const b64 = code.trim().replace(/-/g, '+').replace(/_/g, '/');
    const json = decodeURIComponent(escape(atob(b64)));
    return JSON.parse(json) as T;
  } catch { return null; }
}

export const encodeAssignment = (a: Assignment): string => b64urlEncode(a);
// Decoded links and receipts are untrusted input (anyone can craft one), so
// every field is type-checked, length-capped and clamped before the UI sees it.
const MAX_ITEMS = 200;
const ID_RE = /^[\w-]{1,80}$/;
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);
const str = (x: unknown, max: number): string => (typeof x === 'string' ? x.slice(0, max) : '');
const num = (x: unknown, lo: number, hi: number, dflt: number): number =>
  typeof x === 'number' && Number.isFinite(x) ? Math.min(hi, Math.max(lo, Math.round(x))) : dflt;

export function decodeAssignment(code: string): Assignment | null {
  const a = b64urlDecode<unknown>(code);
  if (!isObj(a) || a.v !== 1 || !Array.isArray(a.items)) return null;
  const items = Array.from(new Set(a.items.filter((x): x is string => typeof x === 'string' && ID_RE.test(x)))).slice(0, MAX_ITEMS);
  if (!items.length) return null;
  const pathId = str(a.pathId, 80);
  return {
    v: 1,
    title: str(a.title, 200) || 'Assignment',
    from: str(a.from, 120),
    note: str(a.note, 2000) || undefined,
    pass: num(a.pass, 0, 100, 70),
    items,
    pathId: ID_RE.test(pathId) ? pathId : undefined,
    created: str(a.created, 40),
  };
}

export const encodeReceipt = (r: Receipt): string => b64urlEncode(r);
export function decodeReceipt(code: string): Receipt | null {
  const r = b64urlDecode<unknown>(code);
  if (!isObj(r) || r.v !== 1 || !Array.isArray(r.results)) return null;
  const results = r.results
    .filter((x): x is Record<string, unknown> => isObj(x) && typeof x.id === 'string' && ID_RE.test(x.id))
    .slice(0, MAX_ITEMS)
    .map((x) => ({ id: x.id as string, score: num(x.score, 0, 100, 0), passed: x.passed === true, attempts: num(x.attempts, 0, 9999, 0) }));
  return { v: 1, a: str(r.a, 200), by: str(r.by, 120), at: str(r.at, 40), pass: num(r.pass, 0, 100, 70), results };
}

export function assignmentLink(a: Assignment): string {
  const base = typeof location !== 'undefined' ? location.origin + location.pathname : '';
  return `${base}#assign=${encodeAssignment(a)}`;
}
