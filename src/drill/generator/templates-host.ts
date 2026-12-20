// Scenario templates: endpoint and identity detections.
//
// A template is one ATT&CK technique with the text that does not depend on the
// outcome (how a senior frames the detection, the questions to ask, why the
// other techniques are wrong) and two or more variants that fill in the log:
// at least one where the activity is a real attack and one benign look-alike,
// so the same technique shows up as both a true and a false alarm.
//
// Command lines are deliberately tame. Nothing here is a working attack.

import type { Template } from './types';

export const HOST_TEMPLATES: Template[] = [
  // ───────────────────────── Scheduled task ─────────────────────────
  {
    technique: 'T1053.005', category: 'endpoint',
    frame: 'Task-creation events are steady background noise on a Windows estate: installers, updaters and management agents register tasks every day. The event only tells you a task now exists. Triage has to settle who created it, what it will run and how often, and whether anyone can vouch for it.',
    ask: [
      'Who is the SubjectUserName, and is creating tasks on this host part of that account\'s job?',
      'Where does the Command point: a vendor install folder, or somewhere any user can write to?',
      'What do the Triggers and the RunLevel tell you about how often it runs and with what rights?',
      'Does the enrichment tie this task to a change, a deployment or a product somebody owns?',
    ],
    whyNot: {
      'T1547.001': 'Registry Run keys and the Startup folder are a different autostart mechanism. Nothing in this event writes a Run value or drops a file into Startup; what was created is a Task Scheduler object, which has its own technique.',
      'T1543.003': 'A Windows service is created through the Service Control Manager and is logged as event 7045 with an ImagePath. This is event 4698 from Task Scheduler. Both survive a reboot, but you map the mechanism the log shows.',
      'T1059.001': 'PowerShell would be the technique if the detection had fired on a PowerShell process or script block. The event here is the creation of the task; whatever the task goes on to run is a second technique for the notes.',
    },
    habit: 'For any new autostart entry, answer three things before the verdict: who made it, what it runs, and who vouches for it.',
    variants: [
      (v) => {
        const bin = v.pick(['syncsvc', 'updcheck', 'hostsync', 'wintask']);
        const task = v.pick(['SyncCheck', 'UpdateOrchestratorHelper', 'TelemetrySync', 'DeviceCare']);
        const every = v.pick([15, 20, 30]);
        return {
          title: 'Scheduled task created to run a binary from a public folder',
          source: 'Windows Security · Event ID 4698', difficulty: 2,
          fields: [
            ['Computer', v.ws],
            ['EventID', '4698 — A scheduled task was created'],
            ['SubjectUserName', v.user],
            ['TaskName', `\\Microsoft\\Windows\\${task}`],
            ['Triggers', `LogonTrigger (any user); TimeTrigger repeat PT${every}M`],
            ['RunLevel', 'HighestAvailable'],
            ['Command', `C:\\Users\\Public\\${bin}.exe`],
            ['Arguments', `--quiet --endpoint ${v.domain}`],
          ],
          context: [
            `${v.user} works in ${v.dept} and is not in any IT administration group.`,
            `C:\\Users\\Public\\${bin}.exe: unsigned, first seen on this host at ${v.earlier}.`,
            `Change calendar: nothing scheduled for ${v.wsShort}. Microsoft ships no task called ${task}.`,
          ],
          verdict: 'true_positive', severity: 'high',
          evidence: [
            `The task sits under \\Microsoft\\Windows\\ to pass for a system task, but ${task} is not a Microsoft task and a ${v.dept} user created it.`,
            `It runs an unsigned ${bin}.exe from C:\\Users\\Public, a folder any user can write to, that appeared minutes earlier.`,
            `It fires at every logon and every ${every} minutes with the highest available rights, and is pointed at ${v.domain}.`,
          ],
          nextStep: `Contain ${v.wsShort} in the EDR, export the task XML, collect ${bin}.exe, block ${v.domain}, and escalate to Tier 2 with the process tree around ${v.hhmm}.`,
          explain: 'A scheduled task survives reboots and re-runs on a timer, which is why it is a favourite way to keep a foothold. The detection fired on the task being created, so the technique is the scheduled task; what the binary does once it runs is a separate question for the investigation.',
          read: [
            ['SubjectUserName', `${v.user} is an ordinary ${v.dept} account. Users do not normally register tasks at all, let alone ones that claim to belong to Windows, so the creator is the first thing that does not fit.`],
            ['TaskName', `The \\Microsoft\\Windows\\ path is where the operating system keeps its own tasks. Anything can be created there by an account with the rights, and attackers use it because few people read that folder closely.`],
            ['Command', `C:\\Users\\Public is writable by every user on the machine. Legitimate software installs under Program Files and is signed; a fresh unsigned ${bin}.exe in a public folder is somebody's dropped file.`],
            ['Triggers', `A logon trigger for any user plus a repeat every ${every} minutes means it comes back after a reboot and keeps running all day. That is a persistence schedule, not a one-off maintenance job.`],
          ],
          verdictWhy: `A non-IT user created a task disguised as a Windows task that repeatedly runs an unsigned binary from a world-writable folder, with no change to explain it. The behaviour the rule looks for happened and nobody authorised it. If the creator had been the deployment account and the command a signed vendor binary under a change ticket, you would be confirming that ticket instead.`,
          severityWhy: `High: the task exists and will run with elevated rights at the next logon or within ${every} minutes, so assume the binary has executed. It is one workstation and there is no sign yet of stolen credentials or movement to other hosts, which is what would make it critical.`,
          trap: `Stopping at "users create tasks sometimes" because the task name looks official. The name is the disguise. Read the command and the creator: an official-sounding task that runs a file from C:\\Users\\Public is the opposite of reassuring.`,
          pivots: [
            `EDR process tree on ${v.wsShort} around ${v.earlier}: what wrote ${bin}.exe to C:\\Users\\Public and what called the task registration. A browser or mail client as the ancestor gives you the delivery route.`,
            `Proxy and DNS logs for ${v.domain} from every host. A second source means the same file landed somewhere else too.`,
            `Search event 4698 across the estate for the task name ${task} or the same command. A match on another host turns one infection into a campaign.`,
          ],
        };
      },
      (v) => {
        const vendor = v.pick(['Northlight', 'Brightway', 'Stonegate']);
        const collection = v.pick(['All Workstations', 'Finance Laptops', 'Pilot Ring 2']);
        return {
          title: 'Scheduled task created by the software deployment account',
          source: 'Windows Security · Event ID 4698', difficulty: 2,
          fields: [
            ['Computer', v.ws],
            ['EventID', '4698 — A scheduled task was created'],
            ['SubjectUserName', 'svc_demo_deploy'],
            ['TaskName', `\\${vendor}\\${vendor} Agent Update`],
            ['Triggers', 'DailyTrigger 03:00'],
            ['RunLevel', 'HighestAvailable'],
            ['Command', `C:\\Program Files\\${vendor}\\Agent\\${vendor.toLowerCase()}-update.exe`],
            ['Arguments', '/scheduled /silent'],
          ],
          context: [
            `Change ${v.change} (approved): "Deploy ${vendor} Agent 4.2 to ${collection}", window ${v.date} ${v.earlier.slice(0, 2)}:00 to ${v.hhmm.slice(0, 2)}:59, owner ${v.admin}.`,
            `${v.wsShort} is a member of the ${collection} collection.`,
            `${vendor.toLowerCase()}-update.exe: signed by ${vendor} Software, hash matches the package in the software library.`,
          ],
          verdict: 'benign_true_positive', severity: 'informational',
          evidence: [
            `The creator is the deployment service account, inside the window of approved change ${v.change}.`,
            `The command is a vendor-signed updater under Program Files whose hash matches the packaged version.`,
            `${v.wsShort} is in the collection the change targets, so this host was meant to receive it.`,
          ],
          nextStep: `Confirm ${v.change} covers ${v.wsShort} and this window, note the ticket in the case, close as benign true positive, and ask detection engineering to exclude tasks created by svc_demo_deploy that run signed binaries.`,
          explain: 'A task really was created, so the rule did its job; what makes it acceptable is that the change ticket, the deployment account, the signature and the target collection all agree. Compare it with a task created by an ordinary user that runs a file from a public folder: same event, same technique, opposite call.',
          read: [
            ['SubjectUserName', 'svc_demo_deploy is the account the software deployment system uses. Creating tasks during an install is what it is for, which makes it plausible here, and also makes it an account worth watching outside change windows.'],
            ['Command', `A path under C:\\Program Files\\${vendor} needs administrator rights to write to, and the enrichment says the file is signed and its hash matches the library copy. That is what a real install looks like.`],
            ['TaskName', `The task lives in the vendor's own folder and is named for what it does. Nothing is pretending to be part of Windows, which is the usual tell when a task is hiding.`],
            ['Triggers', 'One run a day at 03:00 is an ordinary update check. There is no logon trigger and no repeat every few minutes, the schedule you see when something needs to stay running.'],
          ],
          verdictWhy: `The rule looks for new scheduled tasks and one was created, so the detection is correct. It is authorised: an approved change names this product, this collection and this window, and the creator and the signed binary match it. It would be a real problem if the account had created the task outside any change, or the command had pointed at an unsigned file.`,
          severityWhy: `Informational: expected activity with a ticket behind it and nothing at risk. It would rise only if the details stopped matching the change, for example a different binary, a host outside the collection or a time well outside the window.`,
          trap: `Either escalating because "a task running as highest available at 3 AM" sounds alarming, or closing it on the account name alone. The account name is a claim. The ticket, the signature and the collection membership are the proof, and you check all three.`,
          pivots: [
            `Open ${v.change} and confirm the product, the target collection and the window match what the event shows. A mismatch in any of them means this is not the change you think it is.`,
            `Event 4698 by svc_demo_deploy across the estate in the same window. The same task on every host in the collection is a deployment; one host on its own is worth a second look.`,
          ],
        };
      },
    ],
  },

  // ───────────────────────── Local account created ─────────────────────────
  {
    technique: 'T1136.001', category: 'endpoint',
    frame: 'Account-creation events are rare on workstations and routine on a few managed systems, so the event carries more signal than most. It records that a local account now exists. What it cannot tell you is whether the person who made it had a reason, and that is the part triage has to establish.',
    ask: [
      'Who is the SubjectUserName, and does that account normally administer this machine?',
      'What does the name of the new account suggest, and does it follow the naming the IT team uses?',
      'What happened to the new account straight afterwards: was it added to a privileged group?',
      'Is there a request or change in the enrichment that asked for an account on this host?',
    ],
    whyNot: {
      'T1136.002': 'A domain account is created on a domain controller and exists across the directory. The TargetDomainName here is the machine itself, so the account is local to one host. The difference matters for scoping: local means one box.',
      'T1098': 'Account Manipulation is about changing an account that already exists, such as adding credentials or permissions to it. The detection here is the birth of a new account; the group change that follows is the supporting detail.',
      'T1078.003': 'Valid Accounts: Local Accounts is the use of an existing local account to log on. Nothing in this event is a logon. If the new account is later used to sign in, that would be the technique for that event.',
    },
    habit: 'A new account is a question, not an answer: find the request that asked for it before you decide what it means.',
    variants: [
      (v) => {
        const acct = v.pick(['svc_demo_update$', 'demo_support_adm1n', 'svc_demo_backup$', 'demo_helpdesk$']);
        return {
          title: 'Local account created and added to Administrators',
          source: 'Windows Security · Event ID 4720', difficulty: 1,
          fields: [
            ['Computer', v.ws],
            ['EventID', '4720 — A user account was created'],
            ['SubjectUserName', v.user],
            ['TargetUserName', acct],
            ['TargetDomainName', v.wsShort],
            ['Related 4688', `net.exe user ${acct} * /add (parent cmd.exe, started ${v.earlier})`],
            ['Related 4732', `${acct} added to BUILTIN\\Administrators ${v.n(8, 40)} seconds later`],
          ],
          context: [
            `${v.user} works in ${v.dept}. The account gained local administrator rights on ${v.wsShort} at ${v.earlier}; no request explains why.`,
            'IT naming standard: local support accounts are named lsa-<asset tag> and are created by the imaging process only.',
            'No change or service request references this host this week.',
          ],
          verdict: 'true_positive', severity: 'high',
          evidence: [
            `A ${v.dept} user created a local account from a command prompt and made it an administrator within a minute.`,
            `The name ${acct} imitates a service or support account and does not follow the IT naming standard.`,
            `There is no request or change for ${v.wsShort}, and the creating account itself picked up admin rights unexpectedly at ${v.earlier}.`,
          ],
          nextStep: `Contain ${v.wsShort}, disable ${acct} and reset ${v.user}, collect the 4688 process history around ${v.earlier}, and escalate to Tier 2 to find how ${v.user} became a local administrator.`,
          explain: 'A hidden local administrator is a way back in that survives a password reset of the original account. The event that fired is the account being created, which is the local-account technique; adding it to Administrators is the follow-up that shows intent.',
          read: [
            ['SubjectUserName', `${v.user} is a ${v.dept} account. Creating local accounts needs administrator rights, so either the user was given rights they should not have or somebody else is driving the session.`],
            ['TargetUserName', `${acct} is built to be overlooked in a list of accounts. Real support accounts here follow the lsa-<asset tag> pattern, and this one does not.`],
            ['Related 4688', 'net.exe run from an interactive cmd.exe is somebody typing the command, not the imaging process or a management agent creating the account as part of a build.'],
            ['Related 4732', 'Membership of BUILTIN\\Administrators within a minute of creation is the point of the exercise: the account exists to hold administrator rights on this machine.'],
          ],
          verdictWhy: `A non-IT user created a disguised local account by hand and promoted it to administrator, with no request behind it. That is the behaviour the rule exists for, and it was not authorised. Had the creator been a service-desk administrator working a ticket, with an account named to the standard, you would be confirming the ticket and closing it.`,
          severityWhy: `High: there is now a second administrator on ${v.wsShort} that only the intruder knows about, and the user's own session appears to be under someone else's control. It is one workstation so far; the same account appearing on other hosts or on a server would make it critical.`,
          trap: `Treating it as a policy problem ("a user should not have admin rights") and passing it to the service desk. How the user got those rights at ${v.earlier} is the incident. An unexplained privilege gain followed by a hidden admin account is an intrusion until shown otherwise.`,
          pivots: [
            `Logon events for ${acct} anywhere in the estate after ${v.hhmm}. Any successful logon means the account is already in use.`,
            `What changed at ${v.earlier} on ${v.wsShort}: group membership events for ${v.user} and the process tree before the cmd.exe. That is where the privilege came from.`,
            `Event 4720 across all workstations for the same account name. The same name elsewhere means a script is doing this, not a person on one machine.`,
          ],
        };
      },
      (v) => {
        const tag = v.n(20000, 89999);
        return {
          title: 'Local account created on a workstation by the service desk',
          source: 'Windows Security · Event ID 4720', difficulty: 1,
          fields: [
            ['Computer', v.ws],
            ['EventID', '4720 — A user account was created'],
            ['SubjectUserName', v.admin],
            ['TargetUserName', `lsa-${tag}`],
            ['TargetDomainName', v.wsShort],
            ['Related 4688', `net.exe user lsa-${tag} * /add (parent: remote support session of ${v.admin})`],
            ['Related 4732', 'none: the account was not added to any privileged group'],
          ],
          context: [
            `Request ${v.request} (assigned to ${v.admin}): "${v.wsShort} going to the ${v.dept} front desk as a shared kiosk, needs a local sign-in account".`,
            `Asset tag of ${v.wsShort} is ${tag}. IT naming standard: local support accounts are named lsa-<asset tag>.`,
            `${v.admin} is in the Service Desk Administrators group.`,
          ],
          verdict: 'benign_true_positive', severity: 'informational',
          evidence: [
            `The creator is a service-desk administrator and request ${v.request} is assigned to that person for this host.`,
            `The account name follows the IT standard and carries this machine's own asset tag.`,
            'The account was not given administrator rights or added to any privileged group.',
          ],
          nextStep: `Confirm ${v.request} names ${v.wsShort}, record the ticket in the case, close as benign true positive, and suggest the rule ignore lsa- accounts created by Service Desk Administrators.`,
          explain: 'The rule correctly saw a local account being created. It is acceptable because someone whose job it is did it under a request, to the naming standard, without extra privileges. The proof is the ticket and the details matching it, never the fact that an administrator was involved.',
          read: [
            ['SubjectUserName', `${v.admin} is a service-desk administrator, so creating accounts on workstations is within the role. That makes the event plausible; the request is what makes it authorised.`],
            ['TargetUserName', `lsa-${tag} matches the IT naming standard and the number is this machine's asset tag. Someone following the documented procedure produces exactly this name.`],
            ['Related 4688', 'The command came from a remote support session, the normal way the service desk works on a user machine, rather than from an unexplained local command prompt.'],
            ['Related 4732', 'No privileged group was touched. A kiosk sign-in account needs no administrator rights, and the absence of a 4732 fits the stated purpose.'],
          ],
          verdictWhy: `A local account was created, which is what the rule looks for, so the detection is right. A request assigned to the creator asks for it on this host, the name is to standard and no privilege was added, so it is authorised work. If the request had not existed, or the account had been made an administrator, the same event would be a real concern.`,
          severityWhy: `Informational: documented, expected and limited in scope, with nothing at risk. It would move up only if the account were later granted administrator rights or used somewhere other than this kiosk.`,
          trap: `Closing it the moment you see an administrator's name in SubjectUserName. Administrator accounts are what attackers want most. The call rests on the request, the naming standard and the missing group change lining up, and you say so in the note.`,
          pivots: [
            `Open ${v.request} and check it names ${v.wsShort} and was raised before the account was created. A ticket opened afterwards is a cover story, not an authorisation.`,
            `Other account-creation events by ${v.admin} today. One account for one ticket is normal; a run of them without tickets would change the picture.`,
          ],
        };
      },
    ],
  },

  // ───────────────────────── Password spraying ─────────────────────────
  {
    technique: 'T1110.003', category: 'identity',
    frame: 'Rules that count failed sign-ins for many accounts from one address catch real guessing campaigns, and they also catch anything that makes a lot of people fail at once behind a shared address. The count is only the trigger. Look at where the address belongs, why each attempt failed, and what happened to those accounts next.',
    ask: [
      'Whose address is client_ip: a hosting provider, a home connection, or one of your own egress points?',
      'What does the failure reason say actually went wrong for each of these sign-ins?',
      'How many attempts did each account get, and what does that pattern tell you about a lockout threshold?',
      'Did any of these accounts go on to sign in successfully, and from where?',
    ],
    whyNot: {
      'T1110.001': 'Password guessing is many passwords tried against one account. Here it is the other way round: many accounts, each tried once or twice, which is the shape that stays under a per-account lockout threshold.',
      'T1110.004': 'Credential stuffing replays username and password pairs from an earlier breach, so each account is tried with its own leaked password. Nothing here shows breached pairs; the rule and the pattern are about one guess spread across many accounts.',
      'T1621': 'MFA request generation is flooding a user with push prompts after the password is already known. These sign-ins never got as far as a second factor; they stopped at the password step.',
    },
    habit: 'Before counting failures, read the failure reason: it tells you whether anyone was guessing at all.',
    variants: [
      (v) => {
        const users = v.n(28, 96);
        const hit = v.pick([0, 0, 1]);
        return {
          title: `Failed sign-ins for ${users} accounts from one address`,
          source: 'Identity provider log · Many users, one source', difficulty: hit ? 2 : 1,
          fields: [
            ['client_ip', v.ip],
            ['event', 'user.session.start · FAILURE'],
            ['failure_reason', 'INVALID_CREDENTIALS'],
            ['distinct_users', String(users)],
            ['attempts_per_user', '1'],
            ['window', `${v.n(8, 19)} min`],
            ['user_agent', 'python-requests/2.31.0'],
            ['successes_from_ip', hit ? `1 (${v.mail}, then MFA challenge sent)` : '0'],
          ],
          context: [
            `${v.ip} belongs to a hosting provider and has never been seen for a Kestrel sign-in before.`,
            'The targeted accounts are in alphabetical order by surname.',
            hit ? `${v.user} approved no MFA prompt; the session did not complete.` : 'None of the targeted accounts has a successful sign-in from a new address in the window.',
          ],
          verdict: 'true_positive', severity: hit ? 'high' : 'medium',
          evidence: [
            `One attempt each against ${users} accounts in alphabetical order: the pattern that stays under a per-account lockout.`,
            'A scripting-library user agent from a hosting provider, not people in browsers.',
            hit ? `One password was right: ${v.user} got as far as the MFA challenge, so that credential is known to the attacker.` : 'No attempt from the address succeeded, so no account is confirmed compromised.',
          ],
          nextStep: hit
            ? `Block ${v.ip}, reset the password for ${v.user} and revoke their sessions, confirm no other account succeeded from a new address, and escalate to Tier 2 because one password is confirmed known.`
            : `Block ${v.ip}, confirm none of the ${users} accounts had a success from any new address in the window, check those accounts have MFA enrolled, then document and close.`,
          explain: hit
            ? 'Many accounts, one guess each, is spraying. One guess landed: MFA stopped the sign-in, but the password is burned and will be tried elsewhere, which is why this is rated above an unsuccessful spray.'
            : 'Many accounts, one guess each, is spraying. It is a real attack that failed, so the verdict stands and the severity stays moderate; it would jump the moment one attempt succeeded.',
          read: [
            ['client_ip', `${v.ip} is hosting-provider space with no history for this tenant. Staff sign in from home broadband, mobile carriers and the office, not from rented servers.`],
            ['failure_reason', 'INVALID_CREDENTIALS means the password was wrong. That is a guess being rejected, as opposed to an expired password or a service fault, which fail differently.'],
            ['attempts_per_user', `One try per account is deliberate. Lockout policies count failures per account, so a single guess across ${users} accounts never trips one.`],
            ['user_agent', 'python-requests is a scripting library. No person signs in to the company portal with it, so every one of these attempts came from a program.'],
            ['successes_from_ip', hit ? 'A success at the password step means the guess was correct for that account. MFA held, but a known password is still a finding that needs a reset.' : 'Zero successes is what keeps this contained. It is the first thing to re-check, across all addresses and not only this one.'],
          ],
          verdictWhy: `A script on a rented server tried one password against ${users} accounts in order. The behaviour the rule hunts for happened, and it is hostile. It would be something else only if the failures had another cause, such as a service fault making everyone fail from an office address, and the failure reason rules that out.`,
          severityWhy: hit
            ? `High: one password is confirmed correct, so the attacker holds a working credential even though MFA stopped this session. Without that hit it would be a contained, unsuccessful spray.`
            : `Medium: a real attack with no success and nothing lost. It is more than low because it shows someone is working through the staff list; a single correct password would raise it.`,
          trap: `Closing it as noise because "nothing succeeded", without checking successes from other addresses. Sprayers rotate source addresses. The question is whether any targeted account signed in from anywhere new in the same window.`,
          pivots: [
            `Successful sign-ins for the ${users} targeted accounts from any address not seen for that user before, during and after the window. One of those is a compromised account.`,
            `The same user agent or the same alphabetical pattern from other addresses over the last day. More sources means a distributed spray and a longer block list.`,
            `MFA enrolment for the targeted accounts. Any account without a second factor is the one a correct guess would open.`,
          ],
        };
      },
      (v) => {
        const users = v.n(40, 140);
        return {
          title: `Failed sign-ins for ${users} accounts from one address`,
          source: 'Identity provider log · Many users, one source', difficulty: 2,
          fields: [
            ['client_ip', v.egress],
            ['event', 'user.session.start · FAILURE'],
            ['failure_reason', 'DIRECTORY_AGENT_UNAVAILABLE'],
            ['distinct_users', String(users)],
            ['attempts_per_user', '1 to 4'],
            ['window', `${v.n(6, 14)} min`],
            ['user_agent', 'Chrome, Edge and the desktop mail client (mixed)'],
            ['successes_from_ip', `${users} (every affected user signed in once the window ended)`],
          ],
          context: [
            `${v.egress} is listed in the network zone "Office internet egress".`,
            `Status page: the directory sync agent on ${v.srvShort} was restarted at ${v.earlier} under ${v.change} and took several minutes to reconnect.`,
            'Passwords were not rejected: the identity provider could not reach the directory to check them.',
          ],
          verdict: 'false_positive', severity: 'informational',
          evidence: [
            'The failure reason is the directory agent being unreachable, not wrong passwords: nobody was guessing.',
            `The address is the office's own internet egress, and the clients are ordinary browsers and mail apps.`,
            `Every affected user signed in normally minutes later, and the outage lines up with the agent restart under ${v.change}.`,
          ],
          nextStep: `Close as false positive with a reference to ${v.change}, and ask detection engineering to count only INVALID_CREDENTIALS failures in this rule.`,
          explain: 'The rule counts failures per source address, and a brief directory outage made everyone in the office fail at once. No password was guessed, so the behaviour the rule is named for did not happen. The fix is in the rule logic: count rejected passwords, not every kind of failure.',
          read: [
            ['client_ip', `${v.egress} is in the office egress zone. Everyone in the building shares it, so many accounts from that one address is simply how the office reaches the internet.`],
            ['failure_reason', 'DIRECTORY_AGENT_UNAVAILABLE means the identity provider could not ask the directory. The password was never judged right or wrong, which is the opposite of a guessing attempt.'],
            ['attempts_per_user', 'One to four tries each is people retrying a sign-in that keeps failing. A sprayer keeps to one attempt per account precisely to avoid looking like this.'],
            ['user_agent', 'A mix of real browsers and the mail client is what staff use every day. A spray comes from one tool with one user agent.'],
            ['successes_from_ip', `All ${users} users succeeding once the agent reconnected shows their passwords were fine throughout. An attack does not end with every target signing in normally.`],
          ],
          verdictWhy: `The rule fired on a count of failures, but the failures were a service fault, not rejected passwords, and they came from the company's own office address. Nobody tried to guess anything, so the behaviour did not occur. It is not a benign true positive either: that would mean a real spray that was authorised, such as a sanctioned test.`,
          severityWhy: `Informational: no attack and no exposure, only a short outage with a change ticket behind it. Nothing here needs a security response; the follow-up is a tuning request.`,
          trap: `Seeing a large number of accounts and a single address and blocking it. Blocking the office egress would lock the whole building out. Read the failure reason and the zone before acting on the count.`,
          pivots: [
            `Failure reasons for the same window across all addresses. If INVALID_CREDENTIALS failures from an outside address are mixed in, there may be a real spray hiding inside the outage.`,
            `${v.change} and the agent logs on ${v.srvShort}: confirm the restart time matches the first failure. A gap between them would need another explanation.`,
          ],
        };
      },
    ],
  },

  // ───────────────────────── Impossible travel / cloud account ─────────────────────────
  {
    technique: 'T1078.004', category: 'identity',
    frame: 'Velocity rules compare where two sign-ins appear to come from and flag pairs no traveller could manage. They fire constantly, because the location of an address says where traffic left a network, not where a person is sitting. The useful evidence is everything the two sign-ins have in common, or do not.',
    ask: [
      'Is device_id the same for both sign-ins, and is that device one the company manages?',
      'Who owns the address of the second sign-in: a carrier, a hosting provider, or a service you pay for?',
      'How was the second factor satisfied each time, and was it the same method?',
      'What did the session do straight after the second sign-in?',
    ],
    whyNot: {
      'T1550.004': 'Web session cookie theft reuses an already authenticated session without signing in again. Both entries here are full sign-ins with a password and a second factor recorded, so nothing shows a cookie being replayed.',
      'T1110.003': 'Password spraying is one guess against many accounts and leaves a trail of failures. This is one account and two successful sign-ins; there are no failed attempts in the picture at all.',
      'T1133': 'External Remote Services covers getting in through VPN, remote desktop gateways and similar services. The sign-ins here are to the cloud identity provider itself, and the rule is about the account, not a remote-access service.',
    },
    habit: 'For any location alert, compare the device and the network owner first: geography is the weakest evidence on the page.',
    variants: [
      (v) => {
        const far = v.pick(['Lagos, NG', 'Sao Paulo, BR', 'Hanoi, VN', 'Bucharest, RO']);
        const gap = v.n(9, 34);
        const first = v.ago(gap);
        // the outside address is IPv6 in some draws (RFC 3849 documentation prefix)
        const addr = v.pick([v.ip, v.ip, v.ip6]);
        return {
          title: `Sign-ins from two countries ${gap} minutes apart`,
          source: 'Identity provider log · Velocity anomaly', difficulty: 2,
          fields: [
            ['user', v.mail],
            ['signin_1', `${first} · ${v.egress} · geo Denver, US`],
            ['signin_2', `${v.hhmm} · ${addr} · geo ${far}`],
            ['device_id', `signin_1: ${v.wsShort} (managed) · signin_2: unknown device, not enrolled`],
            ['mfa', 'signin_1: authenticator app, number match · signin_2: SMS code'],
            ['asn_2', 'Hosting provider (virtual private servers)'],
            ['after_signin_2', 'Opened mail, searched "invoice" and "wire", downloaded 14 attachments'],
          ],
          context: [
            `${v.user} works in ${v.dept} in Denver and has no travel booked.`,
            `SMS was added as a second factor for ${v.mail} at ${v.ago(gap + v.n(3, 20))} today, from ${addr}; the user's normal factor is the authenticator app.`,
            `${addr} has never been seen for any Kestrel account.`,
          ],
          verdict: 'true_positive', severity: 'high',
          evidence: [
            'The second sign-in is from an unenrolled device on a rented server, while the first is the user at their managed laptop.',
            'It passed MFA with an SMS factor that was added to the account only today.',
            'The session went straight to mail and pulled payment-related attachments.',
          ],
          nextStep: `Revoke all sessions for ${v.mail}, reset the password, remove the SMS factor, block ${addr}, and escalate to Tier 2 with the list of attachments the session downloaded.`,
          explain: 'A stolen cloud credential used from the attacker\'s own machine is Valid Accounts: Cloud Accounts. The distance is what tripped the rule, but the case is made by the new device, the freshly added SMS factor and what the session did.',
          read: [
            ['device_id', `The first sign-in is ${v.wsShort}, a managed laptop. The second is a device the company has never enrolled. Two different machines means two different people unless the user can explain the second one.`],
            ['asn_2', 'Virtual private servers are rented by the hour. Staff do not sign in from them; people who want a disposable address do.'],
            ['mfa', 'The user normally approves with the authenticator app. The second sign-in used SMS, a weaker factor, and the enrichment shows it was added today. Adding your own factor is how an intruder gets past MFA for good.'],
            ['after_signin_2', 'Searching mail for invoice and wire and downloading attachments is preparation for payment fraud. A person who had simply moved networks would carry on with their work.'],
          ],
          verdictWhy: `Someone other than the user signed in to the account from a rented server on an unknown device, using a second factor planted earlier the same day, and went through the mailbox. That is a compromised cloud account in use. It would be a false alarm only if both sign-ins shared the same managed device and the far address belonged to a network the company uses.`,
          severityWhy: `High: an outsider holds a working session with their own MFA factor and has already taken financial mail. It is one account; evidence of a rule created in the mailbox, a payment changed or an administrator account involved would make it critical.`,
          trap: `Resetting the password and stopping there. The attacker registered their own SMS factor, so a new password alone leaves them a way back through self-service recovery. Sessions, password and factors all have to go.`,
          pivots: [
            `Audit log for ${v.mail} since this morning: factor changes, mailbox rules, forwarding and app consents. Each one is a persistence mechanism to remove.`,
            `Other accounts signing in from ${addr} or the same hosting network. A second account there means the same actor has more than one credential.`,
            `How the password was lost: mail gateway and proxy logs for ${v.user} over the past week for a sign-in page on an unfamiliar domain.`,
          ],
        };
      },
      (v) => {
        const far = v.pick(['Amsterdam, NL', 'Frankfurt, DE', 'Dublin, IE', 'London, GB']);
        const gap = v.n(6, 25);
        return {
          title: `Sign-ins from two countries ${gap} minutes apart`,
          source: 'Identity provider log · Velocity anomaly', difficulty: 2,
          fields: [
            ['user', v.mail],
            ['signin_1', `${v.ago(gap)} · ${v.egress} · geo Denver, US`],
            ['signin_2', `${v.hhmm} · ${v.ip} · geo ${far}`],
            ['device_id', `${v.wsShort} (managed, compliant) on both sign-ins`],
            ['mfa', 'authenticator app, number match, on both sign-ins'],
            ['asn_2', 'Secure web gateway provider under contract to Kestrel'],
            ['after_signin_2', 'Continued the same document-editing session; no new applications opened'],
          ],
          context: [
            `${v.ip} is listed in the network zone "Secure web gateway egress".`,
            'The gateway provider moves sessions between its regional nodes when one is busy.',
            `${v.user} badged into the Denver office this morning and has not badged out.`,
          ],
          verdict: 'false_positive', severity: 'informational',
          evidence: [
            'Both sign-ins come from the same managed, compliant laptop with the same strong second factor.',
            `The far address is the company's own web gateway provider, listed as a corporate network zone.`,
            'The user is physically in the Denver office; only the exit point of the traffic moved.',
          ],
          nextStep: 'Close as false positive and ask for the "Secure web gateway egress" zone to be excluded from velocity checks.',
          explain: 'The rule is meant to catch a stolen cloud credential used from somewhere the owner is not. Nobody else used the account: one device, one user, traffic routed through a different gateway node. Proxies, gateways and mobile carriers make location the least reliable field in the event.',
          read: [
            ['device_id', `${v.wsShort} on both sign-ins, managed and compliant. One device cannot be in two countries, so the second location is about the network path and not about a second person.`],
            ['asn_2', 'The address belongs to the secure web gateway the company pays for. Its traffic exits wherever the provider has capacity, which is often another country.'],
            ['mfa', 'The same authenticator-app number match both times. A stolen password does not come with the user\'s phone, and no weaker fallback factor was used.'],
            ['after_signin_2', 'The session simply carried on with what it was doing. There is no burst of mail searches, downloads or new applications that an intruder exploring an account produces.'],
          ],
          verdictWhy: `The rule assumes two places means two people. Here it is one enrolled laptop whose traffic left through a different node of the company's own gateway, with the same strong factor, while the user sat in the office. The account was not used by anyone else, so the behaviour the rule hunts for did not happen. Calling it a benign true positive would be wrong: that label is for hostile-looking activity that really occurred and was authorised.`,
          severityWhy: `Informational: no compromise and nothing at risk. The only action is to stop the rule firing on the gateway's addresses.`,
          trap: `Either dismissing every travel alert as "VPN noise" without looking, or resetting the user's password to be safe. The first misses the real ones; the second punishes the user for a routing change. The device and the network owner settle it in under a minute.`,
          pivots: [
            `Confirm ${v.ip} really is in the gateway provider's published range and in the corporate zone list. An address that merely looks similar would reopen the question.`,
            `Other users with the same Denver-then-${far.split(',')[0]} pair in the last hour. Several at once is the gateway rebalancing; that pattern is the evidence for the tuning request.`,
          ],
        };
      },
    ],
  },
];
