# 🛡️ Garrison

**Train · Triage · Escalate**

A browser-based training simulator that takes you from the IT help desk to the incident response team. Garrison drops you into a fictional company's ticket queue and SOC, hands you the same tools a real analyst uses, and grades every move — what you checked, what you did, the order you did it in, and how you closed it.

[![License: MIT](https://img.shields.io/badge/License-MIT-B0472C.svg)](LICENSE)
![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?logo=typescript&logoColor=white)
![React](https://img.shields.io/badge/React-18-3E6B72?logo=react&logoColor=white)
![Vite](https://img.shields.io/badge/Vite-5-9A7B3A?logo=vite&logoColor=white)
![Scenarios](https://img.shields.io/badge/scenarios-100-3E7A5A)
![Ladder](https://img.shields.io/badge/ladder-SD%20%E2%86%92%20SOC%20%E2%86%92%20CIRT-B0472C)

> **What this is — and isn't.** Garrison is a **learning simulator**. Everything happens against a fictional company (Kestrel Dynamics) modelled entirely in the browser. It **connects to nothing**, touches no real systems, accounts, or networks, and stores your progress only in your own browser. It's a flight simulator for IT and security operations — practise the decisions before a real ticket, caller, or incident is on the line.

Cases arrive in a **shift queue** — email, SMS, Sametime, phone, self-service portal, and Splunk / CrowdStrike / DLP alerts — just like a real desk. You work what's at the top; the rest waits. Or hit **▶ Start shift** for an endless run that deals you case after case with a running score and streak, then a shift summary.

![Garrison — the Service Desk shift queue](docs/screenshots/home.png)

---

## Quickstart

```bash
git clone https://github.com/MooseArsenal/garrison.git
cd garrison
npm install
npm run dev          # open the printed URL (http://localhost:5180)
```

That's the whole setup — no database, no account, no backend. To build a static bundle you can host anywhere:

```bash
npm run build && npm run preview
```

---

## Why it exists

Breaking into cybersecurity has a chicken-and-egg problem: every job wants experience, and experience is hard to get before the job. Quiz sites test whether you *recognise* an answer. Garrison tests **what you actually do next** — one case threaded through real tools, where the wrong move (resetting a password before Security sees the sign-ins, isolating a domain controller over an authorised scan, wiring a wire transfer to an attacker) costs you the score the way it would cost you on the job.

- **A real career ladder** — Service Desk I → Service Desk II → SOC Analyst I → SOC Analyst II → CIRT. Each tier unlocks when you pass 75% of the one below.
- **Decisions, not trivia** — verify, investigate, contain, document, escalate, and communicate. Escalating correctly is a *win*; some cases are deliberately above your tier.
- **Honest grading** — seven skills scored per case (technical, investigation, security judgment, communication, documentation, process, efficiency) with a full debrief against a competent analyst's approach.
- **Industry-standard tools** — the workflows and terminology transfer straight to a real SOC.
- **Triage drill** — 111 quick-fire alerts where you call the verdict, severity and MITRE ATT&CK technique, then see the evidence and the next step a Tier 1 analyst would take.
- **Practice like a shift** — an endless mode deals case after case with a running score and streak, then an end-of-shift summary, so you can drill without clearing tiers.
- **Guided learning paths** — ordered curricula that pair each SOP (with a knowledge check) with the cases that apply it, so you learn the concept before you're tested on it.
- **Assign & grade** — a teacher console builds an assignment into a shareable link and decodes returned receipts in a gradebook, all with no backend or accounts.
- **No two runs alike** — many scenarios randomize their indicators (malicious IPs, domains, hashes) every attempt, so you have to actually look them up instead of memorizing the answer.

---

## The career ladder

| Tier | Scenarios | What you practise |
|------|:---------:|-------------------|
| **Service Desk I** | 24 | Password/MFA resets, lockouts, hardware & printers, Wi-Fi, onboarding & offboarding, phishing triage, vishing, found-USB — verify the caller, fix it, or escalate cleanly. |
| **Service Desk II** | 21 | Driver/BSOD, cached-credential VPN traps, Kerberos clock skew, Group Policy, mapped drives, BitLocker recovery, access control, least-privilege pushback. |
| **SOC Analyst I** | 21 | Alert triage: true / false / benign classification, phishing campaigns, endpoint malware, password spray, MFA fatigue, credential-theft tools, ransomware canaries. |
| **SOC Analyst II** | 17 | Investigation & hunting: BEC, lateral movement, OAuth-consent & AiTM token theft, web-app attacks, Kerberoasting, DNS tunneling, data staging, cross-estate scoping. |
| **CIRT** | 17 | Incident command: ransomware & double extortion, domain & tenant compromise, insider sabotage, wire fraud, lost-device breach, OT/plant, APT dwell — lifecycle, evidence, and who to notify (and when). |

**100 scenarios** in all, and the roster keeps growing.

---

## Cloud track

Four learning paths, one per tier from Service Desk II to CIRT, take the same habits into AWS and Kubernetes. Each pairs a short SOP with a case in Kestrel's `kd-prod` account:

| Path | SOP | Case |
|------|-----|------|
| **1 · Exposed credentials** (Service Desk II) | KB-0022 | A developer pushed an access key to a public repository and thinks deleting the file fixed it. |
| **2 · Reading the audit trail** (SOC I) | KB-0023 | The pipeline's key is being used from a second address: read CloudTrail in order and find what was left behind. |
| **3 · Roles, trust and exposure** (SOC II) | KB-0023 | Three assumed roles between a stolen sign-in and administrator, plus a world-readable backup bucket. |
| **4 · Kubernetes and tenant incidents** (CIRT) | KB-0024 | A cryptominer that turns out to be a node compromise with cloud credentials taken off the cluster. |

The cases use the existing SIEM (`index=cloud`), directory and incident tools, so there is nothing new to learn about the simulator, only about the cloud. The triage drill has a matching **Cloud & Kubernetes** pack: stolen instance credentials, a self-granted cluster-admin binding, a snapshot shared with an unknown account, and three alerts that look alarming and are not. Everything is fictional and offline: no cloud account is needed or contacted.

## Learning paths

Not sure where to start? **Learning paths** are guided mini-curricula that pair the playbook with practice: read the relevant SOP, pass a quick knowledge check, then work the cases that apply it. Steps unlock in order, so you build the concept before you're tested on it. There are paths for each tier, from *Service Desk Foundations* to *Incident Command*.

![Learning path detail](docs/screenshots/learn.png)

Each lesson is a real SOP with a one-question check that reinforces the rule:

![Lesson with knowledge check](docs/screenshots/lesson.png)

---

## Triage drill

Sometimes you just want reps. **🎯 Triage drill** (top of the home screen, or `#drill`) deals single alerts as they'd land in a SOC queue — raw Sysmon, Windows Security, EDR, Suricata, DNS, proxy, email-gateway and Okta fields plus the enrichment the SIEM attached — and you make three calls:

| Call | Points | Notes |
|------|:------:|-------|
| **Verdict** | 50 | True positive · benign true positive (real behaviour, but authorized) · false positive (the behaviour the rule hunts for didn't happen) |
| **Severity** after triage | 20 | Half credit one step off |
| **ATT&CK technique** the detection is about | 30 | Four choices; IDs and names come from MITRE's live Enterprise bundle (ATT&CK v20.1 at the last `npm run sync:attack`) |

Each answer reveals the key evidence, the next step, and why. The **Weak areas** view breaks your score down by category and by verdict type, lists verdict mix-ups ("called a benign true positive a true positive ×2") and the techniques to review. A built-in Base64 decoder handles PowerShell `-enc` blobs.

111 alerts across endpoint (32), network (27), email (20), identity & cloud (26) and cloud & Kubernetes (6), at three difficulty levels, with a deliberate mix of 63 true positives, 23 benign true positives and 25 false positives. They cover 78 different ATT&CK techniques, from LSASS dumping and Kerberoasting to CloudTrail tampering, HTML smuggling and container escapes. Every external indicator uses documentation ranges (RFC 5737) and `example.*` domains.

### Mentor mode: a senior analyst at the next desk

Mentor mode (on by default; untick it in the filter bar for a quick-fire run) turns each alert into a coached walkthrough instead of an answer key:

- **Before you answer**, the senior frames the alert — what kind of detection it is, how noisy it usually is, what triage has to settle — and, if you ask for a nudge, puts three or four guiding questions to you one at a time. They point at where to look, never at the answer (the validator rejects any pre-answer text that names a verdict, severity or technique).
- **After you answer**, you get a debrief on *your* call: what calling a benign true positive a true positive says about how you read it, why your severity was high or low, and why the technique you picked is not what the detection saw. Then the senior's own read: the fields that matter and how to read each value, why the verdict and not the nearest other one, what moves the severity, why each other technique is wrong, the mistake new analysts usually make on this alert, where to pivot next and what result would change the call, the ticket note they would leave (next to yours), and one habit to take away.

All of that is written content shipped with the app and works offline: every one of the 111 alerts has its own coaching notes in `src/drill/coach/`, and `npm run validate:drill` fails if any alert is missing them or if a note references a field or technique the alert does not have.

**Ask the senior (optional, live, off by default).** The standard build makes no network requests at all: the live chat is not compiled in and the Content-Security-Policy says `connect-src 'none'`. To add it, build (or run the dev server) with `VITE_GARRISON_AI=on` (`1` and `true` also work; see `.env.example`). Then, if you want to ask free-form questions ("what does LogonType 3 mean?", "review my notes"), paste your own Claude API key into the mentor panel. Garrison has no server, so the question goes from your browser straight to `api.anthropic.com`. What is sent: the alert, your questions, and — only after you have submitted — the answer key, your answer and your notes. Before you submit the answer key is not in the prompt at all, so the mentor cannot give it away. The key is held in memory (optionally `sessionStorage` until the tab closes); it is never written to `localStorage`, share links, assignments or exported progress. Use a key with a spend limit, and not on a shared computer. The default model is `claude-opus-5-5`; the panel offers Sonnet and Haiku as cheaper choices. With the flag on, the only change to the policy is `connect-src https://api.anthropic.com`.

### Report grading: the analyst note

Making the call is half the job; the other half is the note the next analyst reads. Before you submit an alert you can write the note you would leave on the ticket, and it is scored out of 100 against a rubric:

| Element | Points | What earns it |
|---------|:------:|---------------|
| **What happened** | 20 | One sentence naming the activity the detection saw (or the ATT&CK ID) |
| **Evidence cited** | 30 | Specific values from the alert's own fields: the address, host, account, file name, access mask, ticket number. About three, at least one from a field that decides the call |
| **Verdict and severity** | 15 | The verdict in words (11) and the severity after triage (4) |
| **Action taken** | 15 | What you did: contain, block, reset, purge, close, ask for tuning… matched to what this alert calls for |
| **Escalation** | 10 | Whether it was escalated and to whom, or that it was closed without escalation |
| **Clarity and brevity** | 10 | 25 to 200 words, separate statements, no run-on sentence |

Every line comes back with its reason ("You cited client_ip (198.51.100.23)", "You did not state the verdict"), followed by a model note for comparison.

There is no hand-written answer key per alert. `src/drill/noteGrade.ts` derives each rubric from data the alert already carries (its fields and enrichment, title, technique, verdict, severity, next step, and the coaching notes' list of deciding fields), so new alerts are gradable the moment they exist. The grader is deterministic and runs entirely in the browser: no network, no AI. **It is rubric matching, not a judgement of prose**, and the panel says so: it can tell that a note quotes the source IP and states a verdict, not whether the note reads well, and a list of the right words scores like a clear sentence. `npm run test:grading` unit-tests it (including that the model note for all 105 alerts satisfies its own rubric, that evidence from a different alert earns nothing, and that a note asking for points gets none).

In a build made with `VITE_GARRISON_AI=on`, the panel also offers **Ask the senior to review my note**, a second opinion from the live mentor on how the note reads, using the same key handling as the chat. The note is sent as quoted, delimited data with an instruction to treat it as material under review; the reply is shown as plain text beneath the score and is never read back into it. The rubric score is the same with or without the review.

Ticket scenarios (the Service Desk → CIRT cases) keep their existing documentation scoring, which uses a note rubric written per scenario; this grader applies to drill alerts only.

### Progress over time, weak spots and a practice queue

The **Progress** tab in the drill keeps a history of every alert you submit (the Weak areas tab still shows your latest answer to each alert). Results are broken down four ways:

- **per ATT&CK technique** (weakest first: recent average, all-time average, verdict accuracy, note-grade average, attempts, last practised),
- **per ATT&CK tactic** (a technique that belongs to several tactics counts toward each),
- **per alert pack** (core set, endpoint, network, email, identity & cloud, generated practice),
- **per difficulty tier** (easy / medium / hard). The drill has no career tiers of its own, so the view also shows your ticket-case average per career tier, read from the case history Garrison already keeps.

A **weak spot** is any of those areas with at least two attempts whose average over your last five attempts is under 75%, so an area you have since fixed drops off the list. **Practise these next** draws ten reviewed alerts at random with the odds weighted toward weak techniques, tactics, packs and tiers, toward anything not practised for two weeks, and toward alerts you have not seen; each entry says why it is there. **Start practice session** deals exactly those alerts, each presented fresh, and returns you to the Progress view at the end.

Your data stays yours. The history lives only in this browser's `localStorage` under `garrison-drill-history-v1`, capped at the latest 2,000 results. A result is an alert id, its technique, pack and difficulty, your scores and a timestamp: no name and none of your note text. Whatever is read back is validated field by field, and anything that does not pass (or is from another version) is discarded rather than trusted. **Export as JSON** saves a file to your own computer; **Import from JSON** accepts only that format, refuses files over 1 MB before reading them, rejects the whole file if a single result is malformed, and then asks whether to add to or replace what is stored. **Reset progress history** clears it. `npm run test:progress` covers the validation, the caps, export/import and the queue weighting.

### Generated practice: new alerts from a seed

The 111 reviewed alerts can be learned by heart. The **Generated practice** tab deals fresh ones built by a script from templates and a seed number. There is no AI and no network involved, and the same seed always deals exactly the same alerts, so a set can be repeated or shared by quoting its seed.

Every generated alert is labelled **"Generated, not reviewed by an instructor"**, in the banner above the set and on the alert itself. That label is the honest position: the templates were written by hand, but nobody has read the particular alert in front of you.

- **Templates.** Eight ATT&CK techniques so far: T1053.005 scheduled task, T1136.001 local account, T1110.003 password spraying, T1078.004 cloud accounts, T1114.003 email forwarding rule, T1566.002 spearphishing link, T1046 network service discovery and T1071.004 DNS. Each has a real-attack variant and a benign look-alike (an approved change, a sanctioned exercise, or a rule firing on something else entirely), so the same technique turns up as a true positive and as a false alarm and the title alone never settles it.
- **What varies.** Hosts, users, departments, times, counts, addresses, domains, process and task names, ticket numbers and the order of the answer options.
- **Only reserved values.** Hosts are under `.test`, domains under `example.com` / `.net` / `.org`, IPv4 addresses come from the RFC 5737 documentation ranges and IPv6 from the RFC 3849 prefix `2001:db8::/32`, and every account is an obvious demo account (`demo.*`, `adm.demo.*`, `svc_demo_*`). Command lines are kept tame; nothing generated is a working attack.
- **Same checks as the written alerts.** The per-alert rules `npm run validate:drill` applies were moved into one shared module (`src/drill/validate.ts`) and the generator runs every alert through them, plus stricter ones: the technique and all four options must exist and be current in `src/drill/attack.generated.json`, addresses must be documentation addresses (private ranges are refused too), names must be reserved names, the answer key must score 100 against itself and the note rubric must be reachable from the alert's own data. An alert that fails is **rejected and reported**, never shown: the in-app banner lists it and the command prints it.
- **Kept apart from the reviewed set.** Generated alerts have ids `gen-SEED-N`, live in their own pack, are never part of the 111, and are never written by `npm run export:seed`. Results count in the Progress view under "Generated practice"; they do not change the 105-alert score or the Weak areas tab, and the practice queue never draws from them.

For authors, the same generator writes a batch to review:

```bash
npm run generate:drill -- --seed 7 --count 12                      # all templates
npm run generate:drill -- --seed 7 --count 6 --technique T1046     # one technique
```

The batch (alerts, coaching notes and any rejections with reasons) goes to `drill-review/`, which is git-ignored; the command takes no output path and refuses to write if git would track that folder. It exits 1 if anything was rejected. A technique that is not in the ATT&CK table, is revoked, or has no template yet is refused with a message saying which. Promoting an alert into a real pack is a manual step after a person has read it. `npm run test:generator` checks determinism, validates 2,400 generated alerts, confirms each technique appears with both outcomes, proves that deliberately broken templates are rejected with the right reason, and confirms nothing generated reaches the seed export.

---

## Assign & grade (for teachers)

Garrison has a **Teacher console** for instructors and study groups — with no backend, no accounts, and no student data leaving the browser.

- **Build** an assignment from a learning path or a hand-picked set of cases, set a title, instructions, and a pass mark, and get a **shareable link**. The whole assignment is encoded in the URL, so there's nothing to host.
- Students open the link, work the cases in **assignment mode**, then generate a **submission receipt** — a short code they send back however the class already communicates (email, Classroom, Teams).
- The **gradebook** decodes pasted receipts into a roster with per-case scores.

![Teacher console — assignment builder](docs/screenshots/teacher.png)

Receipts are self-reported (practice-grade), so this fits homework and study groups rather than proctored exams — but it lets a mentor point someone at exactly the right cases and see how they did, with zero setup.

---

## The tools

Garrison's consoles are styled after the products a real best-of-breed SOC runs, so the muscle memory carries over. Every scenario gives you the tools its tier would actually have.

| Console | Modelled on | What you do in it |
|---------|-------------|-------------------|
| **Splunk** | Splunk SIEM | Search every log with real **SPL** — `search`, `where`, `stats`, `table`, `top`, `sort`, `dedup`, and field pivots. |
| **CrowdStrike Falcon** | CrowdStrike EDR | Read process trees, **Network Contain** a host, run RTR triage, kill processes. |
| **ServiceNow** | ServiceNow ITSM | Work the incident record: priority, work notes, classification, disposition. |
| **Okta / AD** | Okta + Active Directory | Users, groups, the **System Log** of sign-ins, sessions and MFA factors. |
| **Proofpoint** | Proofpoint email security | Smart Search, header/SPF-DKIM-DMARC analysis, quarantine, mailbox rules. |
| **VirusTotal** | VirusTotal | Reputation and detection ratios for IPs, domains, hashes and URLs. |
| **Palo Alto** | Palo Alto NGFW | Firewall / proxy / mail-gateway / DNS-sinkhole blocks. |
| **Remote Desktop** | Windows console | Task Manager, Services, Event Viewer, Device Manager, and a **live terminal** with real commands. |
| **Knowledge Base** | internal SOPs | The playbooks and runbooks the grader holds you to. |

### Investigate like the real thing

Search a realistic, noisy multi-source log set (auth, dns, proxy, firewall, cloud, email, EDR, VPN, DHCP) in SPL, then pivot — the same query language you'll write on the job. Hunting here means filtering genuine noise, not spotting the one obvious line:

![Splunk — SPL search with stats](docs/screenshots/splunk.png)

Read the process tree and contain the host in an EDR that behaves like Falcon:

![CrowdStrike Falcon — process tree](docs/screenshots/falcon.png)

Pull a user's sign-in history to tell a routine lockout from an attack:

![Okta / Active Directory — sign-in System Log](docs/screenshots/directory.png)

---

## How grading works

Every case is scored purely from **what you did** — the log of your actions plus the closure form — against the approach a competent analyst would take. You get:

- a **0–100 score** and pass/fail (70 to pass),
- a **per-skill breakdown** across the seven skills,
- the **costly mistakes** that hurt you most and *why*,
- feedback on your reply to the requester, and a **debrief** that teaches the underlying lesson.

Taking a forbidden action (say, sending a password to a personal email, or notifying regulators without Legal) caps your score no matter how much else you got right — because it would in real life.

### Documentation is guided

New to a help desk or SOC and unsure *what* to write down? The work-notes panel isn't a blank box — it's the field template a real analyst fills in, with a one-line prompt under each field telling you what belongs there (and an example). Service Desk, SOC, and CIRT each get the template that fits the role, so you learn the shape of good documentation as you go.

![Guided case documentation](docs/screenshots/documentation.png)

### Track your progress

A shareable **training report** — overall score, a seven-skill radar, strengths versus focus areas, per-tier progress, and recent activity — that you can print or save as PDF. It's a self-reported practice record generated in your own browser, not a verified credential, but it's a concrete way to show an interviewer what you've been drilling.

![Garrison — training report](docs/screenshots/report.png)

---

## Project structure

```
src/
  engine/            the simulator core (no UI)
    world.ts         the fictional company: users, hosts, servers, logs, KB, intel
    types.ts         the Scenario schema
    grading.ts       seven-skill scoring from the action log + closure
    spl.ts           the Splunk SPL query engine
    terminal.ts      the Windows command emulator
  scenarios/         one file per tier — data, not code (sd1.ts, soc1.ts, …)
  drill/             triage drill alerts (alerts.ts + pack-*.ts), scoring (scoring.ts)
                     the analyst-note rubric grader (noteGrade.ts) and the
                     progress history, weak spots and practice queue (history.ts)
                     the per-alert checks shared by validator and generator (validate.ts)
  drill/generator/   templates and sample values for generated practice alerts;
                     drill/pack-generated.ts builds and checks them from a seed
  drill/coach/       per-alert senior-analyst coaching notes for mentor mode
  ai/                optional live mentor (Claude API, learner-supplied key)
  ui/                React app: the tool consoles, work panel, briefing, debrief
docs/
  SCENARIO_AUTHORING.md   how to write a new scenario
scripts/
  validate.ts        proves every scenario is completable and grades correctly
  validate-drill.ts  checks the drill's answer keys, indicators and scoring
  test-grading.ts    unit tests for the analyst-note grader
  test-progress.ts   unit tests for progress tracking, import validation and the queue
  test-generator.ts  unit tests for the scenario generator and the shared alert checks
  generate-drill.ts  writes a generated batch to drill-review/ for a person to review
```

Scenarios are **data**. Each one patches a copy of the world and declares, as matchers over the action log, what a good analyst checks, does, and must not do. Adding a scenario is adding one object — see [docs/SCENARIO_AUTHORING.md](docs/SCENARIO_AUTHORING.md).

### Every scenario is provably winnable

`npm run validate` synthesises the ideal analyst's actions from each scenario's own grading rules, runs the real grading engine, and asserts the run passes with a high score — while an empty attempt fails. If a scenario can't be completed with its documented tools, or grades wrong, the check fails instead of teaching you something false. All 96 pass. `npm run validate:drill` does the same for the triage drill: every answer key is consistent, every indicator is fictional, and the scoring, weak-area summary and saved progress behave as documented. It also fails if any ATT&CK technique ID used by an alert, an answer option or the coaching notes is unknown to, or revoked in, the technique table generated from MITRE's live bundle, and prints the replacement ID.

Two maintainer scripts keep the drill in step with the rest of the MooseArsenal suite:

- `npm run sync:attack` downloads MITRE's Enterprise ATT&CK STIX bundle (https, one pinned URL, no redirects, time and size limited) and regenerates `src/drill/attack.generated.json`, the table the app reads technique names and the ATT&CK version from. This happens at build time only; the app never fetches it. `npm run sync:attack -- --check` reports whether the committed table is out of date.
- `npm run export:seed` writes the drill's alerts as a sample-event seed for detection-rule testing (`dist-export/drill-seed.json`, or a path you give). `npm run export:seed -- --check <path>` compares an existing seed file with the drill and lists every record and field that differs.

---

## Tech stack

TypeScript · React 18 · Vite 5. No backend, no database — progress lives in `localStorage`. The app makes no network requests; the one exception is the opt-in live mentor above (`VITE_GARRISON_AI=on`), which loads the official Anthropic SDK on demand and uses a key you supply. ATT&CK technique names come from MITRE's live STIX bundle at build time (`npm run sync:attack`), never at run time. Styled in the shared **MooseArsenal campaign-map** theme (Fraunces + IBM Plex, topographic ink on map paper), light by default with a dark mode toggle in the header (remembered in `localStorage` as `garrison-theme`).

---

## Responsible use & trademarks

Garrison is an **independent training project** for personal skill development. The tool consoles are *styled after* well-known products so that skills transfer to real work — Splunk, CrowdStrike Falcon, ServiceNow, Okta, Proofpoint, VirusTotal, and Palo Alto Networks are trademarks of their respective owners. Garrison is **not affiliated with, endorsed by, or built from** any of them, and includes none of their software; the names identify the *style* being emulated, nothing more. All companies, users, hosts, and data in the simulator are fictional.

---

## License

MIT — see [LICENSE](LICENSE).
