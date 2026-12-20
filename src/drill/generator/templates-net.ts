// Scenario templates: mail, mailbox and network detections.
// Same rules as templates-host.ts: each technique has a real-attack variant
// and a benign look-alike, built only from reserved documentation values.

import type { Template } from './types';

export const NET_TEMPLATES: Template[] = [
  // ───────────────────────── Mail forwarding rule ─────────────────────────
  {
    technique: 'T1114.003', category: 'identity',
    frame: 'Mailbox audit rules that flag forwarding to an outside address catch one of the commonest steps in business email compromise, and they also catch every legitimate hand-off of a mailbox to a partner or a service. The audit record shows what the rule does. Whether it should exist depends on who created it, from where, and whether the business asked for it.',
    ask: [
      'What exactly do the actions do to a matching message, beyond sending a copy somewhere?',
      'Which words is the rule matching on, and what kind of mail would that select?',
      'Where was the session that created the rule signed in from, and is that usual for this mailbox?',
      'Is there any record that the business asked for mail to go to that outside address?',
    ],
    whyNot: {
      'T1098.002': 'Additional Email Delegate Permissions is granting another account rights over a mailbox, such as full access or send-as. Nothing here changes permissions. An inbox rule moves or copies messages without giving anyone access to the mailbox itself.',
      'T1530': 'Data from Cloud Storage is pulling files out of storage services such as buckets or document libraries. The data here is mail in a mailbox, taken by a rule that fires on each new message.',
      'T1020': 'Automated Exfiltration is a general description of data leaving by an automatic process. Where a more specific technique exists you use it, and automatic forwarding of mail has one of its own.',
    },
    habit: 'Read every action in a mailbox rule, not only the forward: the ones that hide messages tell you who the rule is hiding from.',
    variants: [
      (v) => {
        const name = v.pick(['..', '.', 'rss', '_']);
        return {
          title: 'Inbox rule forwards payment mail to an outside address',
          source: 'Mail audit log · New-InboxRule', difficulty: 2,
          fields: [
            ['user', v.mail],
            ['operation', 'New-InboxRule'],
            ['rule_name', name],
            ['conditions', 'SubjectOrBodyContainsWords: invoice, payment, remittance, bank details'],
            ['actions', `ForwardTo: archive-${v.n(11, 98)}@${v.domain}; MarkAsRead: True; MoveToFolder: RSS Subscriptions`],
            ['client_ip', v.ip],
            ['session', `Started ${v.earlier} from ${v.ip} after correct password and an approved MFA prompt`],
          ],
          context: [
            `${v.user} works in ${v.dept} and normally signs in from the Denver office.`,
            `${v.ip} is a hosting-provider address never seen for this mailbox.`,
            'External auto-forwarding is not allowed by policy and no exception is recorded for this mailbox.',
          ],
          verdict: 'true_positive', severity: 'high',
          evidence: [
            `A rule with a throwaway name ("${name}") copies every payment-related message to an outside mailbox.`,
            'It also marks those messages read and moves them to RSS Subscriptions, so the mailbox owner never sees them.',
            `It was created from an unfamiliar hosting address minutes after a new session started.`,
          ],
          nextStep: `Remove the rule, revoke sessions for ${v.mail}, reset the password and MFA, block ${v.domain}, warn Finance to verify recent bank-detail changes by phone, and escalate to Tier 2.`,
          explain: 'Automatic forwarding of selected mail to an outside address is the Email Forwarding Rule technique. Attackers use it to watch invoice threads so they can step in with new bank details at the right moment. Hiding the messages is a second technique worth adding to the notes.',
          read: [
            ['rule_name', `"${name}" is not a name a person gives a rule they mean to keep. It is chosen to be skipped over in the rules list.`],
            ['conditions', 'The keywords select exactly the mail that matters for payment fraud and nothing else. Somebody tidying their inbox does not filter on "bank details".'],
            ['actions', 'Forwarding is only the first action. Marking the message read and filing it under RSS Subscriptions means the owner never sees the original, which serves nobody but an intruder.'],
            ['client_ip', `${v.ip} is a rented server with no history for this user. The person who made the rule was not sitting in the Denver office.`],
            ['session', 'Correct password and an approved prompt mean the attacker had the password and the user accepted a push they did not start. The rule was made a few minutes into that session.'],
          ],
          verdictWhy: `An outsider's session created a hidden rule that copies payment mail out of the company and conceals the originals, against policy and with no business request. The behaviour the rule looks for happened and was not authorised. It would be acceptable only with a recorded exception and a creator the business can name, and there is neither.`,
          severityWhy: `High: mail is leaving now and the attacker can read live invoice threads, which is the setup for fraudulent payment instructions. It becomes critical once a payment has been redirected or more mailboxes carry the same rule.`,
          trap: `Deleting the rule and closing the alert. The rule is a symptom: the account is compromised, so the session, the password and the MFA registration all have to be dealt with, and Finance needs to know before the next payment run.`,
          pivots: [
            `Message trace for mail sent to ${v.domain} since ${v.earlier}: which threads were forwarded tells you which suppliers and payments are exposed.`,
            `New-InboxRule and Set-Mailbox forwarding operations across all mailboxes in the last week. The same destination or the same keyword list elsewhere means more compromised accounts.`,
            `Sign-in history for ${v.mail}: the first appearance of ${v.ip} marks the start of the compromise and the window to review.`,
          ],
        };
      },
      (v) => {
        const partner = `payroll-desk.example.${v.pick(['org', 'net'])}`;
        return {
          title: 'Inbox rule forwards mail to an outside address',
          source: 'Mail audit log · New-InboxRule', difficulty: 2,
          fields: [
            ['user', 'payroll-queries@kestrel.example.com (shared mailbox)'],
            ['operation', 'New-InboxRule'],
            ['rule_name', `Forward to payroll provider (${v.change})`],
            ['conditions', 'SentTo: payroll-queries@kestrel.example.com'],
            ['actions', `ForwardTo: kestrel-intake@${partner}; KeepCopy: True`],
            ['client_ip', v.egress],
            ['session', `${v.admin} via the mail admin console, managed device, MFA satisfied`],
          ],
          context: [
            `Change ${v.change} (approved by the HR director): "Route payroll-queries to the outsourced payroll provider from ${v.date}".`,
            `${partner} is the contracted payroll provider; a forwarding exception for this mailbox is recorded against ${v.change}.`,
            `${v.egress} is listed in the network zone "Office internet egress".`,
          ],
          verdict: 'benign_true_positive', severity: 'informational',
          evidence: [
            `The rule was created by a mail administrator from the office, on a managed device, and is named after change ${v.change}.`,
            'The destination is the contracted payroll provider and a forwarding exception is on record for this mailbox.',
            'It keeps a copy in the mailbox and hides nothing.',
          ],
          nextStep: `Confirm ${v.change} names this mailbox and this destination, note the ticket and the exception in the case, close as benign true positive, and ask for mailboxes with a recorded exception to be excluded from the rule.`,
          explain: 'Mail really is being forwarded outside the company, so the detection is correct. It is authorised: an approved change, a recorded policy exception, an administrator on a managed device, and a rule that keeps copies rather than hiding them. Compare the actions with a malicious rule and the difference is plain.',
          read: [
            ['rule_name', `The name says what the rule is for and cites ${v.change}. Rules made to be found are labelled; rules made to be missed are called ".." or similar.`],
            ['conditions', 'It matches everything sent to one shared mailbox, which is what a hand-off to a service provider needs. It is not picking out payment words from a person\'s own mail.'],
            ['actions', 'ForwardTo with KeepCopy leaves every original in place, unread state untouched. Nothing is marked read or moved to an obscure folder.'],
            ['client_ip', `${v.egress} is the office egress. The administrator was on the corporate network, not on an address nobody recognises.`],
            ['session', `${v.admin} is a named mail administrator working in the admin console on a managed device. That is the expected way for this change to be made.`],
          ],
          verdictWhy: `The rule detects external forwarding and that is exactly what was set up, so the detection is right. A signed-off change and a recorded exception cover this mailbox and this destination, and the rule is open about what it does. Without the exception on record, or with hiding actions added, the same event would be a serious finding.`,
          severityWhy: `Informational: approved, documented and transparent, with nothing at risk beyond what the business has accepted. It would rise if the destination or the conditions differed from what the change describes.`,
          trap: `Accepting it because the rule name mentions a change number. Anyone can type a change number into a rule name. Open the change and the exception register and check the mailbox and the destination against them.`,
          pivots: [
            `Open ${v.change} and the forwarding-exception register: the mailbox, the destination ${partner} and the start date must all match the rule.`,
            `Other forwarding rules pointing at ${partner}. Only this shared mailbox should have one; a personal mailbox forwarding there is not covered by the exception.`,
          ],
        };
      },
    ],
  },

  // ───────────────────────── Phishing link ─────────────────────────
  {
    technique: 'T1566.002', category: 'email',
    frame: 'Link-based detections fire after delivery, when a URL in a message that already reached inboxes is judged suspicious. The gateway can tell you what the message looks like. It cannot tell you who sent it on whose authority, or what the people who received it did next, and those two things decide the call.',
    ask: [
      'Does the sending domain belong to the organisation the display name claims to be?',
      'What do the authentication results prove, and what do they not prove?',
      'How many people received it, and what does the proxy say about clicks and form submissions?',
      'Is anything in the headers or the enrichment tied to an exercise or a campaign someone owns?',
    ],
    whyNot: {
      'T1566.001': 'Spearphishing Attachment is a message that carries a file. This one carries a link and no attachment; the user is sent to a web page, which is the link sub-technique.',
      'T1534': 'Internal Spearphishing is sent from an account inside the organisation that has already been taken over. The sender here is an outside domain, so the message came in from the internet.',
      'T1204.001': 'User Execution: Malicious Link applies to the moment a user clicks. The detection fired on the message and its URL being delivered; clicks are a consequence you record separately in the notes.',
    },
    habit: 'For any delivered phish, count three numbers before the verdict: delivered, clicked, submitted.',
    variants: [
      (v) => {
        const recipients = v.n(18, 90);
        const clicks = v.n(1, 5);
        const posts = v.pick([0, 1, 1]);
        const lure = `worksuite-signin.${v.domain.split('.').slice(1).join('.')}`;
        return {
          title: 'Credential phishing link delivered to staff',
          source: 'Email gateway · Phish URL detection (post-delivery)', difficulty: 1,
          fields: [
            ['from', `"WorkSuite Security" <no-reply@${lure}>`],
            ['subject', 'Action required: your password expires today'],
            ['recipients', `${recipients} (${v.dept} and two other teams)`],
            ['url', `https://${lure}/auth?session=<recipient>`],
            ['auth_results', `spf=pass (${lure}) dkim=none dmarc=none`],
            ['sending_ip', v.ip],
            ['delivered', `${recipients} / ${recipients}`],
          ],
          context: [
            `Proxy: ${clicks} user${clicks === 1 ? '' : 's'} opened the URL; ${posts ? `1 POST to /auth from ${v.user}` : 'no POST to /auth from anyone'}.`,
            'The company signs in to WorkSuite at login.kestrel.example.com; the domain in this message was registered 4 days ago.',
            'Security-awareness calendar: no simulation scheduled this month.',
          ],
          verdict: 'true_positive', severity: posts ? 'high' : 'medium',
          evidence: [
            'A look-alike of the mail provider\'s sign-in page on a 4-day-old domain, with urgency in the subject line.',
            'SPF passes only for the sender\'s own domain, which proves nothing about who they claim to be.',
            posts ? `${clicks} click${clicks === 1 ? '' : 's'} and one form submission by ${v.user}: at least one password has been handed over.` : `${clicks} click${clicks === 1 ? '' : 's'} but no form submission, so no credential is confirmed lost.`,
          ],
          nextStep: posts
            ? `Purge the message from all ${recipients} mailboxes, block ${lure}, reset the password for ${v.user} and revoke their sessions, check the other clickers' sign-ins, and escalate to Tier 2.`
            : `Purge the message from all ${recipients} mailboxes, block ${lure}, contact the ${clicks} user${clicks === 1 ? '' : 's'} who clicked to confirm nothing was entered, then document and close.`,
          explain: posts
            ? 'A link to a fake sign-in page is Spearphishing Link. A form submission means a password was probably captured, which is why this is rated high rather than medium.'
            : 'A link to a fake sign-in page is Spearphishing Link. The campaign is real and was delivered, but nobody submitted the form, so the rating stays at medium.',
          read: [
            ['from', `The display name says WorkSuite Security but the address is at ${lure}, a domain the provider does not own. The display name is free text; the domain is what counts.`],
            ['url', `The link goes to the same look-alike domain and carries the recipient in the query string, so the page can greet each victim and the sender can track who clicked.`],
            ['auth_results', 'spf=pass means the message really came from the domain in the address. The attacker owns that domain, so it passes. No DKIM and no DMARC means nothing else vouches for it.'],
            ['recipients', `${recipients} recipients across teams is a campaign, not a one-off. Every one of those mailboxes still holds the message until it is purged.`],
            ['delivered', 'All of them were delivered, which is why this is a post-delivery alert. The clean-up is yours; the gateway has already let it through.'],
          ],
          verdictWhy: `An outside sender impersonating the mail provider sent a credential-harvesting link to ${recipients} staff and it was delivered. That is a phishing campaign and nobody authorised it: the awareness calendar is empty. It would be authorised only if it matched a simulation the security team owned, with the vendor's sending range and campaign header to prove it.`,
          severityWhy: posts
            ? `High: a user submitted the form, so assume a working password is in the attacker's hands. With clicks but no submission it would be medium.`
            : `Medium: delivered and clicked, but nothing was submitted, so there is exposure without a confirmed loss. One form submission would make it high.`,
          trap: `Reading spf=pass as "the email is legitimate". SPF only says the sending server is allowed to send for the domain in the address, and the attacker registered that domain. Check whose domain it is before you read the authentication line.`,
          pivots: [
            `Proxy logs for ${lure} from every host: the full list of who opened the page and who sent a POST. Each POST is a password to reset.`,
            `Sign-in logs for every user who clicked, from the delivery time onward, for a success from a new address. That is the attacker using what they collected.`,
            `Gateway search for the same sending address ${v.ip} or the same subject in the last week. Earlier waves may have gone unnoticed.`,
          ],
        };
      },
      (v) => {
        const recipients = v.n(120, 400);
        const campaign = `KD-AW-${v.n(100, 899)}`;
        return {
          title: 'Credential phishing link delivered to staff',
          source: 'Email gateway · Phish URL detection (post-delivery)', difficulty: 1,
          fields: [
            ['from', '"IT Service Desk" <servicedesk@phish-sim.example.com>'],
            ['subject', 'Action required: confirm your mailbox before it is archived'],
            ['recipients', `${recipients} (All Staff, batch ${v.n(1, 3)} of 4)`],
            ['url', 'https://phish-sim.example.com/l/<token>'],
            ['auth_results', 'spf=pass dkim=pass (phish-sim.example.com) dmarc=pass'],
            ['sending_ip', v.ip],
            ['header', `X-Awareness-Campaign: ${campaign}`],
          ],
          context: [
            `Security-awareness calendar: phishing simulation ${campaign}, ${v.date} and the two days after, owner ${v.admin}.`,
            `${v.ip} is in the allow-listed sending range of the awareness-training vendor.`,
            'The landing page records the click and shows a training notice; it has no password field.',
          ],
          verdict: 'benign_true_positive', severity: 'informational',
          evidence: [
            `The campaign header, the vendor sending range and the awareness calendar all match simulation ${campaign}.`,
            'The message really is a phishing lure, built on purpose by the company\'s own exercise.',
            'The landing page collects no credentials.',
          ],
          nextStep: `Confirm ${campaign} with ${v.admin}, close as benign true positive, and do not purge the messages, which would ruin the exercise.`,
          explain: 'The gateway correctly recognised a phishing lure, so the detection was right, and the activity is authorised. Verify it with the campaign owner rather than trusting the header alone, because an attacker can copy a header.',
          read: [
            ['from', 'A simulation domain posing as the service desk. It is meant to look like a phish, which is why the gateway flagged it; the question is who is behind it.'],
            ['header', `X-Awareness-Campaign: ${campaign} is how the training vendor labels its messages. It is a strong hint and no more than that, since anyone can add a header.`],
            ['sending_ip', `${v.ip} sits in the vendor's allow-listed range. Unlike the header, a sending address is hard to fake, so this is the stronger of the two checks.`],
            ['recipients', 'All staff in numbered batches is how the exercise plan says the simulation goes out. A real campaign rarely announces that it is batch two of four.'],
          ],
          verdictWhy: `The gateway looks for credential-phishing links and this message is one, so the rule fired correctly. It is the company's own exercise: the calendar entry, the vendor address range and the campaign header agree, and the page takes no passwords. If the sending address were outside the vendor range, the header alone would not be enough and you would treat it as real.`,
          severityWhy: `Informational: a planned exercise with a named owner and no credential collection. There is nothing to contain; removing the messages would do harm.`,
          trap: `Purging the campaign from every mailbox because the alert says phishing, and wiping out the exercise. The opposite mistake is trusting the header by itself. Check the calendar and the sending range, then leave the messages where they are.`,
          pivots: [
            `Ask ${v.admin} to confirm ${campaign} is running today and that this subject line is one of theirs. The owner's word closes it.`,
            `Compare ${v.ip} with the vendor's published sending range. A lure that copies the header but comes from elsewhere is a real phish hiding behind the exercise.`,
          ],
        };
      },
    ],
  },

  // ───────────────────────── Internal port scan ─────────────────────────
  {
    technique: 'T1046', category: 'network',
    frame: 'Scan signatures fire on a host opening connections to many ports or many addresses in a short time. Some systems do that for a living and most must never do it. The packets look much the same either way, so the call rests on what the source is, when it ran, and whether somebody scheduled it.',
    ask: [
      'What kind of asset is src_host, and who is responsible for it?',
      'What do the destination range and the port list say about what the source was looking for?',
      'Does the timing line up with any scheduled job or approved window?',
      'Is there anything in the probes themselves that identifies the tool that sent them?',
    ],
    whyNot: {
      'T1018': 'Remote System Discovery is working out which hosts exist, for example with a ping sweep or a directory query. This traffic goes further and probes ports on those hosts to find what is listening.',
      'T1040': 'Network Sniffing is passive: capturing traffic that passes an interface. A scan is active and noisy, sending thousands of packets of its own, which is why an IDS can see it.',
      'T1135': 'Network Share Discovery is listing the shares a host offers, usually over SMB with a logged-on session. Half-open probes across many ports never get as far as asking for a share list.',
    },
    habit: 'Identify the source asset before you read a single packet detail: the same scan is routine from one machine and an intrusion from another.',
    variants: [
      (v) => {
        const hosts = v.n(120, 250);
        const mins = v.n(9, 38);
        // a weekday afternoon that is not the scanner's Tuesday night window
        const when = `2026-11-${v.pick(['04', '05', '06', '12', '13', '19', '20', '26'])} ${v.pick(['13', '14', '15', '16'])}:${v.time.slice(3)}`;
        return {
          title: 'Port scan of the server network from a user laptop',
          source: 'Network IDS · Internal scan signature', difficulty: 1, when,
          fields: [
            ['src_host', `${v.ws} (user laptop, ${v.dept})`],
            ['logged_on_user', v.user],
            ['dest', `Server network "SRV-A", ${hosts} addresses`],
            ['dest_ports', '22, 135, 139, 445, 1433, 3389, 5985'],
            ['flags', 'SYN only'],
            ['rate', `about ${v.n(300, 900)} packets per second for ${mins} min`],
            ['started', when],
          ],
          context: [
            `${v.wsShort} is a standard ${v.dept} laptop; no scanning or administration tools are approved for it.`,
            'The vulnerability scanner appliance is SRV-SCAN-01 and runs on Tuesdays 01:00 to 03:00; this is not that host or that window.',
            `EDR on ${v.wsShort}: the connections come from a process named netscan64.exe in the user's Downloads folder.`,
          ],
          verdict: 'true_positive', severity: 'high',
          evidence: [
            `A ${v.dept} laptop probed ${hosts} server addresses on remote-administration and database ports.`,
            'It is not the scanner appliance and not inside the scanner\'s window.',
            'The traffic comes from an unapproved scanning tool run from the Downloads folder.',
          ],
          nextStep: `Contain ${v.wsShort} in the EDR, collect netscan64.exe, check whether any probed server accepted a connection from the laptop afterwards, and escalate to Tier 2.`,
          explain: 'Probing internal hosts for listening services is Network Service Discovery. From a user laptop it usually means an intruder mapping where to go next, or an insider doing something they should not; either way it is real and unapproved.',
          read: [
            ['src_host', `${v.wsShort} is an ordinary ${v.dept} laptop. Nothing in that role needs to talk to ${hosts} servers, and no tool on it is approved to.`],
            ['dest_ports', 'SSH, RPC, SMB, SQL Server, RDP and WinRM are the ports you use to log on to or administer a server. The list is a search for ways in, not a check on one application.'],
            ['flags', 'SYN-only packets are half-open probes: send the first packet of a connection, note the answer, never complete it. Normal software finishes its connections.'],
            ['rate', `Hundreds of packets a second for ${mins} minutes is a tool working through a list. No person and no business application produces that pattern.`],
          ],
          verdictWhy: `A user laptop ran an unapproved scanner against the server network on logon and admin ports, outside any window. The behaviour the signature looks for happened and nobody authorised it. From the scanner appliance, during its approved window, the same packets would be expected and you would be confirming the schedule instead.`,
          severityWhy: `High: this is the discovery step that comes just before lateral movement, from a machine that should not be doing it, and the tool is running under a user's session. A follow-on logon to one of the probed servers would make it critical.`,
          trap: `Assuming it is "probably IT testing something" because scans are common. IT scans from the scanner appliance in its window. A laptop in ${v.dept} doing it is the case the rule exists for; check the asset before you reach for the benign explanation.`,
          pivots: [
            `Authentication logs on the probed servers for logons from ${v.wsShort} after ${when.slice(11, 16)}. A success means the scan found something and it was used.`,
            `EDR on ${v.wsShort}: how netscan64.exe arrived and what launched it. A browser download by the user and a remote shell dropping it are very different stories.`,
            `Ask ${v.user}'s manager, through the incident lead, whether there is any reason for this. Do not tip off the user directly before the host is contained.`,
          ],
        };
      },
      (v) => {
        const hosts = v.n(180, 250);
        // a Tuesday in the training month, just after the window opens
        const when = `2026-11-${v.pick(['03', '10', '17', '24'])} 01:0${v.n(0, 9)}:${v.n(10, 59)}`;
        return {
          title: 'Port scan of the server network',
          source: 'Network IDS · Internal scan signature', difficulty: 1, when,
          fields: [
            ['src_host', 'SRV-SCAN-01.kestrel.test (vulnerability scanner appliance)'],
            ['logged_on_user', 'svc_demo_scanner'],
            ['dest', `Server network "SRV-A", ${hosts} addresses`],
            ['dest_ports', '1 to 1024, 1433, 3389, 5985, 8080'],
            ['flags', 'SYN only'],
            ['rate', `about ${v.n(1500, 2600)} packets per second for ${v.n(35, 70)} min`],
            ['started', when],
          ],
          context: [
            `Change ${v.change} (standing, approved): weekly authenticated vulnerability scan, Tuesdays 01:00 to 03:00, owner ${v.admin}.`,
            'SRV-SCAN-01 is registered in the asset inventory as the scanner appliance, owned by the Security team.',
            'The HTTP probes carry the scanner product\'s plugin markers.',
          ],
          verdict: 'benign_true_positive', severity: 'informational',
          evidence: [
            'The source is the company\'s own scanner appliance, running as its service account.',
            `It started inside the approved weekly window under ${v.change}.`,
            'The probes carry the scanner product\'s own markers, matching the tool on that appliance.',
          ],
          nextStep: `Verify the source is SRV-SCAN-01 and the start time is inside the ${v.change} window, close as benign true positive, and suppress this signature for the appliance during the window.`,
          explain: 'It really is a port scan, so the signature is right. It is authorised: the scanner appliance, its service account, its standing change and its window all match. The same alert from a user laptop would be a serious true positive, which is why you check the source asset every time.',
          read: [
            ['src_host', 'SRV-SCAN-01 is the registered vulnerability scanner. Scanning the server network is its entire job, and the asset inventory names the Security team as owner.'],
            ['dest_ports', 'Every port from 1 to 1024 plus common extras is a full service inventory, which is what a vulnerability scanner does. An intruder usually goes for a short list of logon ports.'],
            ['started', 'Just after 01:00 on the scheduled night is the start of the standing window. Time alone proves little, but it agrees with everything else.'],
            ['logged_on_user', 'svc_demo_scanner is the appliance\'s own service account. The scan is the scheduled job, not a person logged on to the box running something by hand.'],
          ],
          verdictWhy: `The signature detects scanning and a scan took place, so the detection is correct. The source is the scanner appliance, in its approved window, using its own account and tool markers, so the activity is authorised. Had any one of those been different, a different source or a different night, it would need a real investigation.`,
          severityWhy: `Informational: scheduled, owned and expected. The only follow-up is a suppression so the SOC is not paged for it every week.`,
          trap: `Suppressing the signature for the whole network to stop the weekly noise. Scope the suppression to this one source and this one window; the same signature is the only warning you get when a laptop starts doing it.`,
          pivots: [
            `Confirm the alert's source address maps to SRV-SCAN-01 in the asset inventory and not to a host that merely has a similar name.`,
            `Check the scanner's own job log for a run that started at the same minute. A scan with no matching job means something else on the appliance is sending the traffic.`,
          ],
        };
      },
    ],
  },

  // ───────────────────────── DNS as a channel ─────────────────────────
  {
    technique: 'T1071.004', category: 'network',
    frame: 'Volume-based DNS analytics flag a host that makes far more queries of an unusual type than its neighbours. Plenty of ordinary systems are heavy DNS users, so the count on its own means little. What matters is how the names are built, how many different domains are involved, and what kind of machine is asking.',
    ask: [
      'Are the queries spread over many different domains, or packed under a single parent domain?',
      'What do the labels in sample_query look like: words, or long strings of encoded characters?',
      'What role does src_host play, and would that role explain this type of lookup?',
      'How old is the domain being queried, and does any other host talk to it?',
    ],
    whyNot: {
      'T1568.002': 'A domain generation algorithm produces many different registered domain names so malware can find its server, and most of them fail to resolve. Tunnelling is the reverse: one domain, with the data carried in an endless series of subdomains beneath it.',
      'T1572': 'Protocol Tunneling wraps one network protocol inside another, such as SSH carried over HTTPS, to cross a boundary. Here DNS queries themselves are the message format, which the DNS application-layer technique describes more exactly.',
      'T1095': 'Non-Application Layer Protocol covers channels built on raw ICMP, TCP or UDP with no application protocol on top. DNS is an application-layer protocol, so that technique does not fit a DNS-borne channel.',
    },
    habit: 'Count the parent domains before you count the queries: one parent with thousands of unique children is the shape that matters.',
    variants: [
      (v) => {
        const total = v.n(3200, 9800);
        const age = v.n(3, 12);
        const label = v.pick(['mzxw6ytboi2gk3tfon2ca43pnvsq', 'nbswy3dpeb3w64tmmqqho2lumbqq', 'orugs4zanfzsa5dfon2gs3thebsgc5a']);
        return {
          title: 'High-volume TXT queries with long unique subdomains',
          source: 'DNS analytics · TXT volume and label length', difficulty: 2,
          fields: [
            ['src_host', `${v.ws} (user laptop, ${v.dept})`],
            ['window', '30 min'],
            ['query_type', `TXT (${total.toLocaleString('en-US')} queries)`],
            ['parent_domains', `1 (${v.domain})`],
            ['unique_subdomains', (total - v.n(5, 40)).toLocaleString('en-US')],
            ['avg_label_length', `${v.n(44, 58)} characters`],
            ['sample_query', `${label}.t${v.n(1, 9)}.${v.domain}`],
          ],
          context: [
            `${v.domain} was registered ${age} days ago and has no reputation history.`,
            `No other Kestrel host has ever queried ${v.domain}.`,
            `EDR on ${v.wsShort}: the queries come from a process running out of the user's AppData\\Roaming folder.`,
          ],
          verdict: 'true_positive', severity: 'high',
          evidence: [
            `Thousands of TXT queries, nearly every one to a subdomain never used twice, all under one ${age}-day-old domain.`,
            'The sample label is a long Base32-style string (lower-case letters and the digits 2 to 7): encoded data, not a host name.',
            'One laptop is the only host in the company talking to the domain, from a process in a user-writable folder.',
          ],
          nextStep: `Sinkhole or block ${v.domain}, contain ${v.wsShort}, collect the process and its file from the EDR, and escalate to Tier 2.`,
          explain: 'Carrying commands or stolen data inside DNS queries is Application Layer Protocol: DNS. It works because almost every network lets DNS out. The signature is one parent domain with a huge number of long, never-repeated subdomains.',
          read: [
            ['parent_domains', `Every query sits under ${v.domain}. Whoever runs that domain's name server receives every one of them, which makes the name server the other end of a channel.`],
            ['unique_subdomains', 'Almost no subdomain repeats. Real host names are looked up over and over; a name used once is a message, and thousands of them are a conversation.'],
            ['avg_label_length', 'Labels near the 63-character limit are being used to carry as much data as possible per query. Ordinary host names are short and readable.'],
            ['sample_query', 'The first label has no vowels-and-words pattern, only lower-case letters and digits 2 to 7. That alphabet is Base32, a common way to pack arbitrary bytes into a DNS name.'],
            ['query_type', 'TXT records can return a large free-form answer, so they suit sending data back to the client. A user laptop has little reason to ask for thousands of them.'],
          ],
          verdictWhy: `A single laptop sent thousands of long encoded names to one brand-new domain that nobody else uses, from a process in a user-writable folder. That is data moving through DNS and nobody authorised it. It would be a false alarm if the queries were spread over many established domains and came from a system whose job involves such lookups.`,
          severityWhy: `High: an active channel is open from a user machine to infrastructure the attacker controls, and data may already have left. Evidence of what was sent, or the same domain queried from a server, would raise it to critical.`,
          trap: `Looking only at whether the queries were answered and dismissing it because "DNS is allowed". The channel works through the query itself: the data is in the name, and it reaches the attacker's name server whether or not a useful answer comes back.`,
          pivots: [
            `EDR on ${v.wsShort}: the process making the queries, its file hash and how it started. That identifies the implant and the persistence to remove.`,
            `DNS logs for ${v.domain} over the past month from any host. The first query marks when the infection began.`,
            `Total bytes carried in the query names since the first lookup. That is the upper bound on how much data has left.`,
          ],
        };
      },
      (v) => {
        const total = v.n(4200, 9000);
        const senders = v.n(900, 2400);
        return {
          title: 'High-volume TXT queries from one host',
          source: 'DNS analytics · TXT volume and label length', difficulty: 2,
          fields: [
            ['src_host', 'SRV-MAIL-02.kestrel.test (inbound mail gateway)'],
            ['window', '30 min'],
            ['query_type', `TXT (${total.toLocaleString('en-US')} queries)`],
            ['parent_domains', `${senders.toLocaleString('en-US')} different domains`],
            ['unique_subdomains', 'mostly _dmarc.<domain>, <selector>._domainkey.<domain> and the bare domain'],
            ['avg_label_length', `${v.n(7, 12)} characters`],
            ['sample_query', `_dmarc.${v.domain}`],
          ],
          context: [
            'SRV-MAIL-02 is the inbound mail gateway; it checks SPF, DKIM and DMARC for every message it receives.',
            `Mail volume in the window: ${(senders * v.n(2, 4)).toLocaleString('en-US')} inbound messages after a newsletter send to all staff.`,
            'The rule threshold is a fixed number of TXT queries per host, with no allowance for mail servers.',
          ],
          verdict: 'false_positive', severity: 'informational',
          evidence: [
            `The queries go to ${senders.toLocaleString('en-US')} different sender domains, not to many subdomains of one domain.`,
            'The names are the standard SPF, DKIM and DMARC lookups, short and readable, with no encoded labels.',
            'The source is the mail gateway, whose job is to make exactly these lookups for every inbound message.',
          ],
          nextStep: 'Close as false positive and ask detection engineering to exclude the mail gateways from the volume rule, or to require a single parent domain with long unique labels.',
          explain: 'The rule counts TXT queries per host, and a mail gateway validating senders makes thousands of them. No data was encoded into DNS names and no single domain was on the receiving end, so the behaviour the rule is named for did not happen. The fix belongs in the rule logic.',
          read: [
            ['src_host', 'An inbound mail gateway performs SPF, DKIM and DMARC checks on every message. All three are TXT lookups, so this host is the heaviest legitimate TXT user on the network.'],
            ['parent_domains', `${senders.toLocaleString('en-US')} different domains is one lookup set per sending organisation. A DNS channel needs one domain whose name server the attacker controls; there is no such single destination here.`],
            ['unique_subdomains', '_dmarc and _domainkey are fixed, well-known labels defined by the mail authentication standards. They are the same for every domain and carry no data.'],
            ['avg_label_length', 'Short labels cannot carry a payload. Encoded data pushes labels towards the 63-character limit, and these are nowhere near it.'],
          ],
          verdictWhy: `The rule fired on volume alone. The lookups are ordinary mail authentication against thousands of different domains with short standard labels, from the server whose purpose is to make them. No channel exists, so the hunted behaviour did not occur. It is not a benign true positive, because that would mean data really was moving through DNS with permission.`,
          severityWhy: `Informational: normal operation of a mail server during a busy half hour. There is nothing to contain and no exposure; the outcome is a tuning request.`,
          trap: `Reacting to the query count and the word TXT without looking at how the names are distributed. Thousands of queries to thousands of domains is a busy mail server; thousands of queries to one young domain is the thing to worry about.`,
          pivots: [
            `Group the window's TXT queries from SRV-MAIL-02 by parent domain. If any single domain accounts for a large share with long unique labels, that slice deserves its own look.`,
            `Compare the query count with the inbound message count for the same half hour. Roughly three lookups per message is what sender authentication produces.`,
          ],
        };
      },
    ],
  },
];
