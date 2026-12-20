# Security

## Reporting a problem

Please report vulnerabilities privately through GitHub's private vulnerability
reporting: open the **Security** tab of
[MooseArsenal/garrison](https://github.com/MooseArsenal/garrison/security/advisories/new)
and choose **Report a vulnerability**. Please do not open a public issue.
Include what you did, what happened and what you expected.

## What Garrison is

A static browser app (TypeScript, React, Vite). It has no server, no accounts
and no database, and it never touches a real system: every host, user, address
and domain in it belongs to a fictional company. Progress is stored only in the
learner's own browser (`localStorage`).

## Design

**No network by default**
- The standard production build makes no network requests. Fonts are bundled,
  and the build ships a Content-Security-Policy: `default-src 'self'`,
  `script-src 'self'` (no inline script), `connect-src 'none'`,
  `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`.
- The light/dark choice is applied by a small same-origin script and kept in
  `localStorage` under `garrison-theme`.

**Live mentor (optional, off by default)**
- "Ask the senior" in the triage drill is compiled in only when the build is
  made with `VITE_GARRISON_AI=on`. Otherwise its code and the Anthropic SDK are
  not in the bundle.
- With it on, the only change to the policy is
  `connect-src https://api.anthropic.com`. Requests go from the learner's
  browser straight to the Claude API through the official SDK, with a key the
  learner pastes in. No key ships with the app.
- The key is held in memory. If the learner ticks "keep until I close this
  tab" it is also kept in `sessionStorage`. It is never written to
  `localStorage`, a URL, a share link, an assignment or exported progress.
- Before the learner submits an answer, the answer key is not in the prompt.
  Replies are rendered as plain text. The model gets no tools.
- "Ask the senior to review my note" uses the same path and key handling. The
  learner's note is untrusted input to that prompt: it is sent as one JSON
  string with angle brackets escaped, inside its own tags, with an instruction
  to treat it as material under review. The reply is displayed as text and is
  never parsed, so nothing a note or a reply says can change a score.

**Report grading (analyst note)**
- The note score comes only from `src/drill/noteGrade.ts`, a deterministic
  rubric matcher that runs in the browser with no network and no AI. The note
  is capped at 2,000 characters, handled as plain text and rendered as text.
  `npm run test:grading` covers hostile input (markup, text that asks for
  points, result-shaped JSON, very long and repetitive strings).

**Untrusted input**
- Assignment links and returned receipts are decoded, validated and rendered
  as text; nothing from them is executed or inserted as HTML.
- A drill-history file chosen for import is untrusted. Files over 1 MB are
  refused before they are read. The content must be the exact export format
  (fixed keys, version 1, at most 2,000 results); every result is checked for
  exact fields, types and ranges, and one bad result rejects the whole file.
  Nothing from a file is rendered as HTML, and no free text is imported at
  all: a result holds only ids, numbers, flags and a timestamp.

**Stored data**
- Drill history is kept in `localStorage` under `garrison-drill-history-v1`:
  alert id, technique, pack, difficulty, scores and a timestamp per result,
  capped at the latest 2,000. It holds no name and no note text. Data read
  back is validated the same way as an import; invalid results are dropped
  and a wrong version or shape discards everything. For a reviewed alert the
  technique, pack and difficulty are re-derived from the alert, not taken
  from storage.
- Export creates a file locally through a `blob:` URL; nothing is uploaded.

**Generated practice alerts**
- Generated alerts are built in the browser from fixed templates and a seed
  number. No AI and no network are involved, and the only learner input is
  the seed (digits only, 0 to 4294967295) and a technique chosen from a fixed
  list.
- Every generated alert is checked before it is shown: the same per-alert
  rules as the reviewed set, plus documentation-only values (RFC 5737 IPv4,
  RFC 3849 IPv6, `example.com` / `.net` / `.org` and `.test` names) and
  techniques that exist and are current in the ATT&CK table. One that fails
  is dropped and listed, not shown.
- They are labelled "Generated, not reviewed by an instructor", carry
  `gen-` ids, and are never part of the reviewed 105 or of
  `npm run export:seed`.
- `npm run generate:drill` writes only to the git-ignored `drill-review/`
  folder. It accepts no output path, validates its arguments, and refuses to
  write if git would track that folder.

**ATT&CK data is fetched at build time only**
- `npm run sync:attack` is run by a maintainer, not by the app. It downloads
  MITRE's Enterprise ATT&CK file over https from `raw.githubusercontent.com`
  (redirects refused, time and size limited) and reduces it to technique ids,
  names and tactics in `src/drill/attack.generated.json`, which is reviewed
  and committed like any other source file.

## Known limits

- With the live mentor on, the alert text, the learner's questions and (after
  they submit) their answer and notes are sent to Anthropic. A key pasted into
  a browser can be read by anyone with access to that browser session; use a
  key with a spend limit, and not on a shared computer.
- The policy is delivered in a `<meta>` tag, so `frame-ancestors` and other
  header-only directives are not set. Add them at the web server if you host
  a build.
- The note grader matches a rubric; it does not understand prose. A learner
  can score well by listing the right values and terms. The UI says this.
- Grading runs in the browser. A learner can edit their own stored progress;
  receipts are a teaching aid, not proof of an exam result.
