import type { Coach } from '../coach';

// Senior-analyst coaching notes for the endpoint alerts, keyed by alert id.
export const COACH_ENDPOINT: Record<string, Coach> = {
  'td-26': {
    frame: 'A signed Windows binary reaching out to the internet is the kind of process alert you will see every week, and most of the time the binary itself tells you nothing. What matters is who started it, what it was told to fetch, and whether anything came back. Settle those three before you decide anything.',
    ask: [
      'Look at ParentImage first: what does it tell you about how this command got started, a document, a script, or a person?',
      'Read the whole CommandLine, including the part after the # character: who is that text written for?',
      'The RunMRU value repeats the command. What does a write to that registry key mean the user physically did?',
      'What does the enrichment say happened to the download, and did the process do anything afterwards?',
    ],
    read: [
      ['ParentImage', 'explorer.exe as the parent means the command came from the desktop shell: the Run dialog, a shortcut or a double-click. A macro would show Word or Excel here, a script would show wscript or powershell. This one was started by a person.'],
      ['CommandLine', 'mshta.exe runs HTML Applications with full script access and no browser sandbox. Pointing it at a bare IP address over plain HTTP has no business use. Everything after the # is ignored by mshta: it is there for the human, dressed up as a CAPTCHA step.'],
      ['RunMRU (Sysmon 13)', 'RunMRU is the history list of the Win+R dialog. A new value holding the same string proves the user pasted it there themselves, which is the signature of a paste-and-run lure on a web page.'],
      ['IntegrityLevel', 'Medium means a normal user token, not elevated. Had the payload run it would have had the user\'s rights, not administrator rights, which matters for how far it could have gone.'],
    ],
    verdictWhy: 'The rule hunts for mshta fetching remote content and that is exactly what happened, on purpose, driven by an attacker\'s lure. That makes it a true positive even though the proxy stopped it. It is not benign because nobody is authorised to run HTAs from a raw IP, and it is not a false positive because the rule matched the real behaviour. Had the URL been an internal software portal with a change record, you would be looking at a benign true positive.',
    severityWhy: 'The attempt was real but the proxy returned 403 and the EDR shows no child process and no other connection, so nothing executed. That holds it at medium. A 200 response or a child process would make it high at once; a user who reported it themselves before running anything would bring it down to low.',
    whyNot: {
      'T1218.011': 'Rundll32 is the sibling sub-technique: same idea of proxying execution through a signed binary, but the binary here is mshta.exe, not rundll32.exe. Always map to the binary you actually see.',
      'T1204.002': 'Malicious File needs the user to open a file that was delivered to them. Here nothing was delivered: the user pasted a command. The user-execution part of this chain is the copy-and-paste lure, which is a different sub-technique and is not what the detection fired on.',
      'T1059.001': 'There is no PowerShell anywhere in this event. It is a common next stage after an HTA runs, which is why it feels right, but you map what was observed, not what probably would have come next.',
    },
    trap: 'Seeing "403 BLOCKED" and closing it as a false positive or as nothing to do. The control worked, but the user was still tricked and the lure page is still live for everyone else. A blocked attack is a true positive with a lower severity, and it still has follow-up work.',
    pivots: [
      'Proxy logs for any other client that requested 198.51.100.44 or docs-portal.example.net in the last 7 days. One more host turns a single user mistake into a campaign.',
      'EDR process timeline on DEN-LT-1033 for the ten minutes after 09:14:21: any mshta, powershell, wscript or cmd child, or a second attempt with a different URL, means the block was not the end of it.',
      'Browser history on DEN-LT-1033 just before 09:13:40 to find what sent lchen to the lure page: an email link, a search ad or a compromised site each lead to a different containment step.',
    ],
    habit: 'Read the parent process before the command line: how something was started tells you who to ask and what else to look for.',
  },

  'td-27': {
    frame: 'Event 7045 is written every time Windows registers a new service, and in a company that patches and deploys software you will see a steady stream of them. The rule here fires on a service name it has not seen before that starts at boot with the highest local rights. The event tells you what was installed. It does not tell you who decided to install it, and that is the question you have to settle.',
    ask: [
      'What do StartType and AccountName together tell you about how much power this service has and how long it will stay?',
      'Read the Installer field: where did the package come from, which account ran it, and from which machine?',
      'The enrichment says how many other hosts got the same service and when. What does that pattern look like to you?',
      'What record would you need to see before you accept that someone was allowed to do this, and does it cover this tool, this host group and this date?',
    ],
    read: [
      ['ServiceName', 'Velociraptor is a real open-source forensics and response agent. It gives whoever controls its server remote collection and command execution on the endpoint, so the name is neither reassuring nor alarming on its own. Intruders deploy the same tool for their own use.'],
      ['ImagePath', 'A full path under Program Files, a config file beside it and "service run" is what a proper installer produces. Compare that with what you see in intrusions: a binary in ProgramData, Temp or a user profile, or cmd.exe and powershell.exe as the service binary.'],
      ['AccountName', 'LocalSystem is the most powerful local account. Any service running under it can read every file and touch every process on the machine, which is why the rule cares. Agents that need to collect forensic data legitimately need it too.'],
      ['StartType', 'Auto start means the service comes back at every boot without anyone logging in. That is the persistence part of the detection: a demand-start service that runs once is a different behaviour.'],
      ['Installer', 'msiexec /i with /qn is a silent MSI install. The package came from a hidden share on the file server, run by a service account over a network logon (Type 3) from 10.10.10.72. Every one of those four facts is something you can check against what the Security team says it uses.'],
    ],
    verdictWhy: 'A new auto-start SYSTEM service was created, so the rule saw exactly what it is built for: this is not a false positive. It is benign because the authorisation is specific and it all lines up: CHG-2402 names the tool, the device group and the dates, the same service landed on 141 other Engineering workstations in one window, and the hash matches the package on the Security share. Take away the change record, or point the install at a share nobody owns, and the same event is a true positive, because an unapproved remote agent running as SYSTEM is an intrusion.',
    severityWhy: 'Authorised work with a change record, a known source and a matching hash carries no risk to rate, so it stays informational. It would move up only if something stopped matching: DEN-WS-2022 turning out to be outside the Engineering scope, or a different hash on this one host, would make it at least medium until explained.',
    whyNot: {
      'T1569.002': 'Service Execution is about running something now through the service control manager, usually a temporary service that is created, started and removed, the way PsExec works. This service is installed to stay and start at every boot, which is persistence, not one-off execution.',
      'T1053.005': 'A scheduled task is the other common way to make something run again on Windows, but it lives in the Task Scheduler and shows up as Security 4698 or a schtasks command. Nothing here touched the Task Scheduler: the event is a service install.',
      'T1547.001': 'Run keys and the Startup folder launch a program when a user logs on, in that user\'s session. A service is registered with the service control manager and starts at boot with no user at all. Different mechanism, different log source.',
    },
    trap: 'Two opposite mistakes. One is recognising Velociraptor as a security tool and closing it on the name alone. The other is recognising it as something attackers deploy and escalating without reading the change record. The name decides nothing: the change, the fleet pattern and the hash do.',
    pivots: [
      'System log 7045 for ServiceName Velociraptor across the fleet for 6 to 8 October: every host should be an Engineering workstation inside the CHG-2402 window. A server, a laptop from another department or an install outside the dates is not covered by the change.',
      'Open client.config.yaml on DEN-WS-2022 and check which server the client reports to. It must be Kestrel\'s own Velociraptor server. A client pointing anywhere else is someone else\'s agent, whatever the service is called.',
      'Security log on DEN-WS-2022 for svc_dfir logons around 14:22: they should all be Type 3 from 10.10.10.72. The same account logging on from any other source means the deployment credential is being used by someone other than the deployment server.',
    ],
    habit: 'For any new service, read four things in order: what binary, from where, installed by whom, and under which approval.',
  },

  'td-28': {
    frame: 'This is a behavioural EDR rule on a Linux web server: the process that serves web pages started a command shell. On a healthy site that almost never happens, so this rule is quiet and deserves attention each time. A few applications do shell out by design, for image conversion or PDF tools. So the question is simple: what asked the web server to run a shell, and what did the shell do?',
    ask: [
      'Which process is the parent of /bin/sh, and is running shell commands part of that process\'s normal job on this host?',
      'Read the three commands in command_line one by one. What would a person learn from each of them?',
      'Look at the script path and its creation time. What is that folder for, and what kind of file is supposed to live there?',
      'Put the nginx_access line next to the script field: who made the request, from where, and what did the server answer?',
    ],
    read: [
      ['parent', 'php-fpm is the PHP worker pool behind nginx. Its job is to run the portal\'s PHP code and return HTML. When it spawns /bin/sh, some PHP code called a system-command function, and you need to know which file contained that code.'],
      ['command_line', 'id shows which account you are running as, uname -a shows the kernel and distribution, and cat on the .env file prints the application secrets. That is the order someone types in when they have just landed on a box and want to know where they are and what they can take. No application feature runs those three together.'],
      ['script', 'The file that ran is a .php sitting in an uploads folder, created by php-fpm itself at 03:12:09. Upload folders hold data that users send in. A script there means the upload feature accepted something it should have refused, and the web server is willing to execute it.'],
      ['nginx_access', 'A POST from 203.0.113.58 straight to the uploaded file, answered with 200 and 1184 bytes. POST is how commands are passed to a planted script, and the response body is the command output going back to the caller.'],
      ['user', 'www-data is the unprivileged web account. That limits the attacker to what the web application can read and write, which still includes the application code and its secrets. It is not root, and that is worth stating in the escalation.'],
    ],
    verdictWhy: 'It is a true positive because every link is present: a PHP file appeared in a folder meant for PDFs, an outside address posted to it three minutes later, and the web server ran reconnaissance commands and read the credentials file as a result. It cannot be a false positive, the web server really did spawn a shell, and it is not benign because no portal feature uploads PHP and prints .env. Had the parent been a known conversion job running a fixed command that appears in the 90-day history, you would be writing it up as expected behaviour.',
    severityWhy: 'Critical: an outside party has working command execution on an internet-facing server right now, and has already read the file holding the database password. What holds it from being worse is that it is www-data, not root, and the host sits in the DMZ. If the upload had been written but never requested, it would be high. Nothing here brings it lower.',
    whyNot: {
      'T1190': 'Exploiting the public-facing upload form is how the file got onto the server, three minutes earlier. It belongs in the case notes as initial access, but the detection did not see the upload flaw. It saw the planted script being used to run commands.',
      'T1059.004': 'A Unix shell did run, and that is the execution detail inside this event. But the shell is the result, not the story: what the rule caught is a web server running commands on behalf of a planted script. Pick the technique that explains why the shell exists.',
      'T1105': 'Ingress Tool Transfer is bringing tools or payloads onto a compromised host. The PHP file arriving could loosely be called that, but nothing in this event is a download. The commands are id, uname and cat, all already on the box.',
    },
    trap: 'Reading "id; uname -a" as harmless because those commands change nothing, and rating the alert on what was damaged. Nothing was damaged. The point is that a stranger can run any command they like, and the next one will not be id.',
    pivots: [
      'nginx access log on DEN-WEB01 for 203.0.113.58 across the whole day, and for any request to a .php path under /uploads/. You are looking for the upload request before 03:12:09, which shows the flaw used, and for other planted files.',
      'EDR process history for every child of php-fpm on DEN-WEB01 since 03:12: each later command tells you what the attacker did next. Any outbound connection, download or attempt to reach internal addresses widens the scope past this one server.',
      'Database audit log for connections using the portal account from any host other than DEN-WEB01 after 03:15:47. A hit means the password read from .env has already been used.',
      'File listing of /var/www/portal for anything created or modified after 03:12:09 by www-data. A second script outside the uploads folder is a backup way in that survives deleting inv_7731.php.',
    ],
    habit: 'When a server process spawns a shell, find the request that caused it: the web log and the process tree together tell the whole story.',
  },

  'td-29': {
    frame: 'This is a custom rule that matches a text pattern in a command line, and its logic is printed right in the alert. Rules like this are cheap to write and noisy to live with, because net.exe is used all day by help desks and login scripts. Whenever the rule logic is shown to you, read it before you read anything else. The question is whether this command did what the alert title says it did.',
    ask: [
      'Read command_line word by word. What does each of the two arguments after "net user" actually do?',
      'Now read rule_logic. What exactly does that pattern require, and what does it not require?',
      'If the action in the alert title had really happened, which Windows event would exist, and what does the enrichment say about it?',
      'Who is ksingh, and is there anything in the enrichment that explains why they would be looking at jmorales?',
    ],
    read: [
      ['command_line', 'net user <name> /domain asks a domain controller to display that account: full name, password last set, expiry, lockout state, group memberships. It reads and prints. Creating an account needs a password argument and /add, and neither is here.'],
      ['rule_logic', 'The pattern is "user", a word, then another word. It was written to catch "net user bob P@ssw0rd /add" but it never checks for /add, so "net user jmorales /domain" satisfies it just as well. The rule matches a shape, not an action.'],
      ['user', 'ksingh is a Help Desk technician. Looking up account status is the first thing a technician does on a lockout call, so the actor fits the command. Note that this is supporting detail: the command would be a lookup no matter who ran it.'],
      ['parent', 'cmd.exe as the parent means someone typed it at a prompt or ran it from a batch file. For a technician working a ticket that is ordinary. The same lookup spawned by a Word document or a script host would deserve a second look as reconnaissance.'],
    ],
    verdictWhy: 'It is a false positive because the behaviour the rule is named for, creating an account, did not happen: the command has no /add, and there is no 4720 on the laptop or on any domain controller. It is not a benign true positive, because that label would mean an account really was created and someone was allowed to create it. The one fact that would flip it is a 4720 event: with an account created and no ticket you would have a true positive, with a ticket a benign one.',
    severityWhy: 'Nothing was created, changed or exposed, and the lookup matches an open ticket, so there is no risk to rate and it sits at informational. It would only rise if the same host showed a run of lookups across many accounts and groups with no ticket behind them, which would be a discovery pattern and a different alert.',
    whyNot: {
      'T1098': 'Account Manipulation is changing an existing account to keep or widen access: adding it to a group, resetting its password, adding credentials. The /domain switch only displays. No attribute of jmorales was modified.',
      'T1078.003': 'Valid Accounts: Local Accounts describes an attacker logging in with a real local account they obtained. This event is not a logon at all, and the only account in use is ksingh\'s own domain account doing their own job.',
      'T1531': 'Account Access Removal is locking users out on purpose, by deleting accounts or changing passwords, usually to slow down the response. The ticket mentions a lockout, but the technician is reading the lockout state, not causing it.',
    },
    trap: 'Seeing the help desk ticket and closing it as a benign true positive. The ticket is real, but it explains why a lookup was run, and a lookup is not what the rule hunts. Label it benign and detection engineering adds an exception for ksingh instead of fixing the pattern, and the rule keeps firing for everyone else.',
    pivots: [
      'Security log 4720 on DEN-LT-1112 and on the domain controllers for the last 24 hours, filtered on ksingh as the subject. The enrichment says there are none. A single hit would overturn the whole call.',
      'EDR process search on DEN-LT-1112 for net.exe and net1.exe today. One lookup for the user on the ticket is help desk work. A string of "net user", "net group" and "net localgroup" across many names in a minute is someone mapping the domain.',
      'Count how often this rule has fired in the last 30 days and how many of those command lines contained /add. That number is the evidence detection engineering needs to tighten the pattern.',
    ],
    habit: 'When the alert shows you its rule logic, test the command against what the rule is meant to catch, not against what it happens to match.',
  },

  'td-30': {
    frame: 'Sysmon events 19, 20 and 21 record the three parts of a permanent WMI event subscription. These are rare on workstations. A few management and hardware vendor agents create them at install time, and once you know those by name the rule is quiet. So when one appears, the work is to read what it is set to run and what makes it fire, then ask whether anything Kestrel owns would build that.',
    ask: [
      'Three objects were created with the same name. What does each of them do, and what do you get when all three exist together?',
      'Read the Query in the filter: under what condition does it match, and when in a machine\'s day does that condition occur?',
      'Look at Destination: what are the flags before -File for, and what do you make of the folder the script sits in?',
      'What does the enrichment tell you about where wu.ps1 came from and whether any Kestrel software sets up subscriptions like this?',
    ],
    read: [
      ['Type', 'Command Line means a CommandLineEventConsumer, the kind that starts a program. The other kind you will meet is ActiveScript, which runs VBScript or JScript directly. Both run as SYSTEM when the subscription fires, regardless of who created them.'],
      ['Destination', '-nop skips the PowerShell profile and -w hidden suppresses the window, so the user never sees it run. Legitimate scheduled maintenance has no reason to hide. The script lives in a made-up folder under ProgramData with a name borrowed from Windows Update, which does not ship PowerShell scripts there.'],
      ['Sysmon 19 (filter)', 'The filter is the trigger. This WQL polls every 60 seconds and matches when system uptime is between 240 and 325 seconds, so it fires once, about four minutes after every boot. That exact uptime window is a widely copied persistence recipe, and no inventory tool needs it.'],
      ['Sysmon 21 (binding)', 'The binding ties the filter to the consumer. Without it the other two do nothing. Seeing 19, 20 and 21 with the same name inside the same minute tells you a complete, working subscription was installed in one go, by a script or a tool.'],
      ['User', 'Creating a permanent subscription needs administrator rights. kbrooks has them through a legacy exception, which explains how this was possible. It says nothing about whether kbrooks did it knowingly: whatever is running in their session has the same rights.'],
    ],
    verdictWhy: 'It is a true positive: a complete boot-triggered subscription that runs a hidden script from a folder no Kestrel package owns, created one minute after that script was dropped. The rule matched the real behaviour, so it is not a false positive, and no inventory entry or change makes it authorised. The single fact that would flip it to benign is a known product: if the consumer name and script path belonged to a management agent in Kestrel\'s inventory, you would close it against that package.',
    severityWhy: 'High because the persistence is installed and working, it runs as SYSTEM at every boot, and the account involved has local admin. It is held below critical because this is one workstation and the alert shows no credential theft, lateral movement or data leaving yet. Evidence that wu.ps1 has already run and called out, or the same subscription on a second host, would push it up.',
    whyNot: {
      'T1047': 'Windows Management Instrumentation as a technique is using WMI to do something right now, such as wmic process call create against a local or remote host. Here WMI is used to leave a standing trigger that fires later with nobody present. That is persistence, and it has its own technique.',
      'T1053.005': 'A scheduled task would achieve the same run-after-boot effect, and that is why it tempts. But tasks live in the Task Scheduler and are logged as 4698 or a schtasks command line. These objects live in the WMI repository, which is precisely why attackers pick them: fewer people look there.',
      'T1543.003': 'A Windows service is another boot persistence method, registered with the service control manager and logged as 7045. No service was created here. Map the mechanism you can see in the log, not the general goal of surviving a reboot.',
    },
    trap: 'Trusting the name. "WindowsUpdateCheck" running a script called wu.ps1 reads like housekeeping, and a new analyst skims past it. Names are free. Read the trigger and the command instead, and ask whether Microsoft or your own IT would ever build it this way.',
    pivots: [
      'EDR process tree on DEN-WS-2014 from 16:45 to 16:49: find the powershell.exe that wrote wu.ps1 at 16:47 and walk up to its parent. A browser, an Office document or an archive tool at the top tells you how it got in.',
      'Collect wu.ps1 and read it. What it downloads or connects to gives you indicators to block and search for, and tells you whether the payload stage has already happened.',
      'Sysmon 19, 20 and 21 across the fleet for the name WindowsUpdateCheck or any consumer whose Destination contains powershell. A second host means this is not one user\'s bad download.',
      'Check whether DEN-WS-2014 has rebooted since 16:48. If it has, the subscription has fired, so look for powershell.exe starting about four minutes after boot with a WMI provider host as its parent.',
    ],
    habit: 'For any persistence alert, read two things before the name: what it runs, and what makes it fire.',
  },

  'td-31': {
    frame: 'Defender writes event 5001 whenever real-time protection goes off. You will see it when another antivirus product takes over, during some imaging and troubleshooting work, and when something unwelcome wants the scanner out of the way. The event alone cannot tell those apart. What can is the process that issued the change and what that process did in the seconds that followed.',
    ask: [
      'Which process actually made the change, and how many separate protections does that one command touch?',
      'Look at Parent: where on disk does it run from, is it signed, and what does that folder name tell you about how it arrived?',
      'What does the integrity level in User / Integrity mean for what this process was allowed to change?',
      'Line up the timestamps in the enrichment: the download, this event, and the network connection. What order did things happen in?',
    ],
    read: [
      ['Preceding 5007', 'Event 5007 records a Defender configuration change and shows the registry value that moved. DisableRealtimeMonitoring going to 1 is the setting behind the 5001 that followed. Reading 5007 next to 5001 tells you it was a deliberate settings change, not a service crash or an engine update.'],
      ['Process (Halberd)', 'Set-MpPreference is the supported cmdlet for Defender settings. This call turns off real-time monitoring, scanning of downloaded files and attachments, and script scanning, all at once, from a hidden window. An admin troubleshooting a problem turns off one thing, visibly, and turns it back on.'],
      ['Parent', 'An unsigned executable running from a 7zS folder under Temp. That folder pattern is where a 7-Zip self-extracting archive unpacks itself. So the user ran a packed installer, and the first thing its helper did was reach for the antivirus.'],
      ['User / Integrity', 'High integrity means the process holds an elevated administrator token. Set-MpPreference needs that. rkhan has local admin, so the elevation prompt was theirs to accept, and whatever they launched inherited the right to change security settings.'],
    ],
    verdictWhy: 'It is a true positive: protection really was turned off, by an unsigned helper from a cracked-software archive, and fifteen seconds later the same binary connected to an unknown outside address. The rule saw the real behaviour, so it is not a false positive, and no one authorised it: the exception EXC-114 explains why Tamper Protection did not stop it, it is not permission to disable Defender. The fact that would flip it is the parent: the same command issued by the endpoint team\'s management tooling under a change would be benign.',
    severityWhy: 'High: the antivirus is off, an unknown binary is running elevated, and it has already talked to an outside host with nothing watching. It is held below critical because it is one field laptop and the alert shows no credential theft, spread or data loss yet. Had Tamper Protection refused the change it would drop to medium. Signs of credential dumping or a second host would raise it.',
    whyNot: {
      'T1685.001': 'This sub-technique is about tampering with Windows Event Logging: stopping the event log service or changing audit policy so actions are not recorded. Logging is untouched here, and in fact the logs are how you caught it. The target was the antivirus.',
      'T1564.012': 'File/Path Exclusions is the quieter cousin: leave the scanner running but tell it to ignore a folder or process, for example with Add-MpPreference -ExclusionPath. Here no exclusion was added. The protections were switched off outright.',
      'T1112': 'A registry value did change, and the 5007 shows it, so this is tempting. But Modify Registry is the generic technique for when the registry change is itself the point. When the change exists to switch off a security tool, map to the more specific goal.',
    },
    trap: 'Reading "Field Service laptops keep local admin" and "exception EXC-114" as an explanation and closing it as expected. The exception explains why the control failed. It does not make an unsigned crack installer disabling the antivirus acceptable. Do not confuse "was able to" with "was allowed to".',
    pivots: [
      'EDR timeline on DEN-LT-1083 from 18:57 onward for every child process and file write by setup_helper.exe. A dropped executable, a new service, a scheduled task or a Run key is the persistence you will need to remove.',
      'Proxy and firewall logs for 203.0.113.19 from any Kestrel host in the last 30 days. Another client talking to it means the same archive, or the same malware, is elsewhere.',
      'Look up the hash of setup_helper.exe and of PDFStudioPro_2026_full_crack.zip in the EDR across the fleet, and check Chrome history for the site it came from, so the download source can be blocked.',
      'Defender operational log on DEN-LT-1083 for 5001 and 5007 after 19:02:55. If protection is re-enabled and then drops again, something on the host is still turning it off.',
    ],
    habit: 'When a security control is switched off, the next thirty seconds of that process\'s activity tell you why.',
  },

  'td-32': {
    frame: 'Rundll32 is a Windows program whose whole job is to load a DLL and call a function in it. Windows itself uses it constantly, for Control Panel items, printer dialogs and file viewers, so any rule that keys on rundll32 fires a lot. This one matches a folder name anywhere in the command line. The question to settle is which DLL was loaded, and which part of the command line the rule actually matched.',
    ask: [
      'Split command_line into its parts: which piece is the DLL, which is the function being called, and which is the argument handed to that function?',
      'Where does the DLL live on disk, and could an ordinary user write a file into that folder?',
      'Read rule_logic: which part of this command line satisfied the pattern?',
      'What do the loaded-modules field and the children / network field tell you about what this process did once it started?',
    ],
    read: [
      ['command_line', 'The syntax is rundll32 <dll>,<function> <arguments>. The DLL is PhotoViewer.dll under Program Files, the function is ImageView_Fullscreen, and the argument is a .jpg path. The code that ran is the first part. The Temp path is only the picture it was asked to show.'],
      ['rule_logic', 'The rule checks for the Temp folder string anywhere in the command line. It cannot tell a DLL loaded from Temp, which is the dangerous case, from a data file in Temp being passed to a system DLL. That is a gap in the pattern, not a finding about this host.'],
      ['modules_loaded (Sysmon 7)', 'Sysmon event 7 lists every DLL a process loads, with its signature. This is the field that settles it: only the Microsoft-signed PhotoViewer.dll and System32 libraries, nothing from AppData. If an attacker DLL had run, it would be in this list.'],
      ['parent', 'explorer.exe as parent means the user double-clicked something. Explorer then looked up the program registered for .jpg and ran it, which on these laptops is this exact rundll32 command. The Temp1_ prefix on the folder is what Explorer creates when you open a file straight out of a zip.'],
      ['children / network', 'No child process and no network connection. An image viewer shows a picture and exits. A loader would normally spawn something or call out, so the absence here agrees with everything else.'],
    ],
    verdictWhy: 'It is a false positive because the behaviour the rule hunts, rundll32 executing a DLL from a user-writable folder, did not occur: the DLL came from Program Files and is Microsoft-signed, and the module list shows nothing from AppData. It is not a benign true positive, since that would mean a DLL really ran from Temp and someone had approved it. The single fact that flips it is the first argument: put a DLL path under AppData there and it becomes a true positive regardless of the ticket or the user.',
    severityWhy: 'The user opened a photo from a zip the gateway had already sandboxed as twelve clean JPEGs, and the viewer loaded nothing unexpected, so there is nothing to rate above informational. It would only move if the module list showed an unsigned DLL from the user profile, at which point you are at high.',
    whyNot: {
      'T1218.010': 'Regsvr32 is the sibling proxy-execution binary, used to register DLLs and abused to fetch and run scriptlets. The binary in this event is rundll32.exe, and regsvr32 does not appear anywhere in the process tree.',
      'T1204.002': 'The user did open a file from an email attachment, which is why this one tempts. But the technique needs that file to be the attacker\'s payload. Here it is a JPEG that the sandbox cleared, opened by the default viewer.',
      'T1574.001': 'DLL hijacking is getting a trusted program to load the wrong DLL by planting one where the loader will find it first. The module list shows the genuine PhotoViewer.dll from its installed location and nothing planted beside it.',
    },
    trap: 'Reading left to right, seeing rundll32 and AppData Local Temp in the same line, and stopping there. Both are words that appear in real attacks, and the alert title puts them together for you. The line only makes sense once you separate the code being run from the data being handed to it.',
    pivots: [
      'Sysmon event 7 for the rundll32.exe process on DEN-LT-1036 at 11:20:40: confirm every ImageLoaded path is under Windows or Program Files and signed. One unsigned module from the user profile reverses the call.',
      'File listing of the Temp1_site_photos.zip folder under owilson\'s Temp: it should hold image files only. An .lnk, .dll, .js or .exe extracted alongside the photos would mean the zip was not what the sandbox thought.',
      'Rule history for the last 30 days: count hits where the DLL argument is PhotoViewer.dll or another Program Files or System32 path. That figure supports the request to match on the DLL path only.',
    ],
    habit: 'In any command line, separate the code that runs from the data it is given before you judge a suspicious path.',
  },

  'td-33': {
    frame: 'Remote support tools are a standing headache for a SOC: the help desk uses them every day, and intruders and phone scammers use the very same signed clients. The EDR flags every session start because it cannot know whose session it is. You can. The question is who is on the other end of the connection and whether the person at the keyboard asked for it.',
    ask: [
      'In command_line, find the h= and p= values. What do they tell you about where this client is connecting?',
      'Who owns that relay address, and how would you confirm it is the one IT actually runs?',
      'The technician field names a person and a join time. What else in the enrichment should line up with that name and that time?',
      'If the same client were pointed at a relay you had never heard of, which of your answers would change?',
    ],
    read: [
      ['process', 'ScreenConnect installs under Program Files (x86) in a folder carrying an instance fingerprint in brackets. The client is properly signed whoever deploys it, so the signature proves nothing about intent. The fingerprint is worth comparing with other Kestrel machines: it should be the same on all of them.'],
      ['command_line', 'The h= parameter is the relay host the client calls and p= is the port. This is the field that decides the alert. Here it is support.kestreldynamics.com, which IT runs. An attacker using the same product would have their own server name in that position.'],
      ['network', 'The connection goes to 198.51.100.30 on 8041, and it resolves from the same name as h=. Check both: a command line that names your relay while the traffic goes somewhere else would be a problem. Here they agree.'],
      ['technician', 'ksingh joined thirteen seconds after the client started. A named technician from the help desk, on a session the user requested, is what supported work looks like. A session with no technician identity, or one outside working hours with no ticket, is not.'],
      ['user', 'The service runs as SYSTEM and attaches to the logged-on user\'s desktop session, here gwood. That is normal for a support client, and it is also why these tools are powerful: whoever controls the relay gets a SYSTEM-level foothold.'],
    ],
    verdictWhy: 'The rule fired on a remote-control session starting and one did, so it is not a false positive. It is benign because three independent things agree: the relay is Kestrel\'s own approved instance, the user opened REQ-50731 seven minutes earlier asking to be remoted into, and the technician who joined is the one assigned. The fact that would flip it to a true positive is the relay: the same client calling any host other than support.kestreldynamics.com is someone else controlling the laptop.',
    severityWhy: 'An approved tool, the company\'s own relay, a matching ticket and the assigned technician leave no risk to rate, so it is informational. A session to the right relay with no ticket and no known technician would deserve at least medium until explained. A session to an unknown relay would be high.',
    whyNot: {
      'T1021.001': 'Remote Desktop Protocol is the native Windows service on port 3389, logged as a Type 10 logon. This is a third-party support client making an outbound connection to a relay on 8041. Different tool, different logs, different controls.',
      'T1133': 'External Remote Services is an attacker coming in through the organisation\'s own remote access front doors, such as a VPN or a gateway, usually with stolen credentials. Here an agent on the laptop dials out to a relay, and the session was requested by the user.',
      'T1105': 'Ingress Tool Transfer is copying tools or payloads onto a host. Support tools can transfer files, and that would be worth noting if it happened, but this alert is about a control session starting. No file transfer is shown.',
    },
    trap: 'Closing on the product name: "ScreenConnect is our tool, so it is fine." The product is also the favourite of tech-support scammers and ransomware crews, and it looks identical on the endpoint. The relay host in the command line is the only thing that tells yours from theirs.',
    pivots: [
      'EDR search across the fleet for ScreenConnect client processes where the h= value is anything other than support.kestreldynamics.com. Any hit is an unapproved instance and should be treated as an intrusion until proven otherwise.',
      'ScreenConnect server audit log for the session ending 7a15: confirm ksingh as the host, the join time of 10:09:44, and what was done in the session. Commands or file transfers unrelated to an Excel add-in would need explaining.',
      'Ticket REQ-50731: confirm it was opened by gwood through the normal portal at 10:02 and assigned to ksingh. A ticket created by the technician after the session started does not carry the same weight.',
    ],
    habit: 'With any remote access tool, check where it connects before you check what it is called.',
  },

  'td-34': {
    frame: 'This is a behavioural EDR detection built from two signals together: a very large number of file renames in a short time, and text files being dropped across many folders. Rules like this do misfire, on backup agents, bulk converters and sync clients, which is why you still read the fields. But this is one of the few alert types where the clock matters more than the write-up. Decide quickly what the process is and whether the original files are still usable.',
    ask: [
      'What do you know about the process doing this: where does it run from, is it signed, and how long has it existed on this host?',
      'Look at the rename example and the write entropy. What has happened to the content of those files, not just their names?',
      'Read note_created. What kind of software leaves a text file like that in every folder it touches?',
      'Check the enrichment for where the user is and what is happening on the file server right now. What does that tell you about how much time you have?',
    ],
    read: [
      ['process', 'A binary in ProgramData under a folder named for Intel, with a name that imitates the Intel graphics service, unsigned and first seen thirteen minutes before the alert. Real Intel components are signed and live under System32 or Program Files. A new unsigned file with a borrowed vendor name is a disguise.'],
      ['files_renamed', '6,412 files in four minutes is far beyond anything a person does, and the count covers both the local D: drive and a share on DEN-FS01. The share is the part to act on: the process is working through everything this account can write to over the network.'],
      ['write_entropy', 'Entropy measures how random the bytes are, on a scale up to 8 bits per byte. Ordinary documents and CAD files sit well below that. 7.99 means the new content is indistinguishable from random, which is what encrypted or compressed data looks like. Combined with in-place renames, the originals have been overwritten.'],
      ['note_created', 'The same text file in 218 folders, telling the reader the network is encrypted and giving a contact address and a victim ID. That is a ransom note. No backup tool, converter or sync client writes instructions to contact someone for decryption.'],
    ],
    verdictWhy: 'It is a true positive on every signal at once: an unsigned impostor binary, thousands of files overwritten with random-looking content and given a new extension, and ransom notes in hundreds of folders, at 04:44 with the user logged off since yesterday. It is not a false positive, the encryption is real, and nothing about it could be authorised. What would have made this a false positive is a signed, known agent writing new output files while leaving the source files untouched and leaving no note.',
    severityWhy: 'Critical: data is being destroyed right now, it has reached the shared engineering drive on the file server, and the count is still rising. Nothing holds it down. The only version of this that rates lower is one the EDR killed after a handful of local files with no share reached, which would be high with a restore to do.',
    whyNot: {
      'T1485': 'Data Destruction is wiping or overwriting data with no way back and no offer to restore it, as wipers do. Here the files are encrypted and a note offers decryption for contact. The intent to extort is what separates the two, and the note is the evidence.',
      'T1490': 'Inhibit System Recovery is the step of deleting shadow copies, disabling recovery features or removing backups so the victim cannot restore. It often happens minutes before encryption and is worth hunting for on this host, but this alert shows the encryption itself.',
      'T1491.001': 'Internal Defacement is changing what users see, such as wallpapers or intranet pages, to intimidate or send a message. The ransom note is a message, but the detection fired on mass file encryption, which is the actual damage.',
    },
    trap: 'Investigating first. A new analyst wants to understand how igfxsvc.exe got there before touching anything, and every minute of that costs more of the engineering share. On this alert you isolate the host, then you investigate. The other common slip is isolating the workstation and forgetting the account, which other sessions may still be using against the share.',
    pivots: [
      'File server audit or share monitor on DEN-FS01 for every source host writing .kd7x files. If DEN-WS-2017 is the only one, isolating it stops the damage. A second source means more than one machine is encrypting.',
      'EDR fleet search for the hash of igfxsvc.exe and for any unsigned binary under the ProgramData Intel folder. Hosts that have the file but have not started renaming yet can be contained before they do.',
      'EDR timeline on DEN-WS-2017 around 04:31 for what wrote igfxsvc.exe and which logon session started it. A remote logon, a service install or a scheduled task there points at the machine the attacker came from.',
      'Authentication logs for pmiller overnight, across all hosts. The user was not at the desk, so any logon tells you where the credentials are being used and whether disabling the account is enough.',
    ],
    habit: 'When data is being destroyed as you read, contain first and take notes second.',
  },

  'td-35': {
    frame: 'Sysmon event 1 fires for every process start, and reg.exe is an everyday administration tool, so most reg.exe alerts are scripts and installers reading or setting a value. What narrows this one is the subcommand and the key it names. Your job is to work out what a person can do with the files this command produced, and whether anyone had a reason to produce them.',
    ask: [
      'What does the "save" subcommand of reg.exe do, as opposed to "query" or "add"?',
      'Two different hives were saved two seconds apart. What does each one hold, and why would someone want both?',
      'Look at where the output went and what the files were called. What does that choice of location and naming suggest?',
      'The enrichment mentions what happened to the two files twelve seconds later, and something about the local Administrator password. How does each change your view?',
    ],
    read: [
      ['CommandLine', 'reg save writes a complete copy of a registry hive to a file. HKLM SAM is the Security Account Manager database, which holds the password hashes of local accounts. Windows keeps that file locked while running, and reg save is one of the simple ways around the lock. The /y just overwrites without asking.'],
      ['FollowedBy', 'The SYSTEM hive contains the boot key that the SAM hashes are encrypted with. SAM alone is useless. SAM plus SYSTEM can be taken to another machine and the hashes extracted at leisure. Seeing the pair saved together is the pattern to remember.'],
      ['IntegrityLevel', 'High means an elevated administrator token. Saving these hives requires it, so the command ran from an elevated prompt. dwatts has local admin for installing tools, which explains how it worked and nothing more.'],
      ['ParentImage', 'cmd.exe as the parent means it was typed or run from a batch file in a console. That fits either a person at the keyboard or an attacker with a shell in that user\'s session. The parent does not separate the two, so you lean on the rest.'],
    ],
    verdictWhy: 'It is a true positive: the two hives needed for offline hash extraction were copied to a world-readable folder under throwaway names and then zipped, with no ticket and no job role that calls for it. The behaviour is real, so it is not a false positive. It is not benign because nothing authorises it: local admin rights are a capability, not an approval. A ticketed forensic collection by IT or Security, with the output going to an evidence location, is what a benign version would look like.',
    severityWhy: 'High because credential material has been taken and packaged for removal, and the shared local Administrator password means one cracked hash opens 40 other developer laptops. It stays below critical because the alert does not show the zip leaving the host or any of those laptops being accessed. Evidence of either would raise it. Unique local passwords through LAPS would have limited the damage to one machine and made medium arguable.',
    whyNot: {
      'T1012': 'Query Registry is reading keys and values to learn about the system, for example reg query to list installed software. That is discovery. Exporting the whole SAM hive is not about learning configuration: the target is the password hashes inside.',
      'T1552.002': 'Credentials in Registry is hunting for passwords that software has left in registry values, such as autologon settings or saved session passwords. The SAM is not a stray stored password. It is the operating system\'s own account database, and it has a dedicated technique.',
      'T1560.001': 'Archive via Utility is the zipping step, and it did happen twelve seconds later, which is why it tempts. But it was PowerShell that zipped, in a separate event, and the detection in front of you fired on reg.exe saving the hives.',
    },
    trap: 'Stopping at "dwatts is a developer with local admin, developers do odd things". Rights explain how, never why. The other slip is treating the two reg.exe commands as two unrelated low-value events, when the pairing of SAM with SYSTEM is the entire meaning.',
    pivots: [
      'EDR file and network activity on DEN-LT-1077 after 13:04:31 for sy.zip: a copy to a USB drive, a browser upload or an outbound transfer of roughly that size means the hashes have left the building and the password rotation is urgent.',
      'EDR process tree for the cmd.exe that ran reg.exe: walk up to see what started it. An interactive console opened by dwatts is an insider question for Tier 2. A parent like a script host or a remote shell means the account is compromised.',
      'Logon events (4624, Type 3) using the local Administrator account on the other developer laptops since 13:04. Any hit sourced from DEN-LT-1077 or an unfamiliar address means a hash is already being used.',
      'Search DEN-LT-1077 for a save of the SECURITY hive as well, or for other credential tools around the same time. It tells you how thorough the collection was.',
    ],
    habit: 'Learn the pairs that only make sense together: SAM saved with SYSTEM means credential extraction, whoever ran it.',
  },

  'td-36': {
    frame: 'This is a regular-expression rule on Linux command lines, looking for a download being fed straight into a command interpreter. Build servers trip rules like this constantly because build jobs download things all day. The rule logic is printed in the alert, so use it. The question is narrow: what program actually received the bytes that curl downloaded?',
    ask: [
      'Follow the pipe in command_line: what is on the left of the | and what exactly is on the right?',
      'Now read rule_logic carefully. Which characters of this command line did the pattern match?',
      'What does the children field list, and what would you expect to see there if the downloaded content had been run?',
      'Where is the download coming from, and what does the build log say was done with the result?',
    ],
    read: [
      ['command_line', 'The outer "sh -c" is just how Jenkins runs any build step. Inside it, curl -fsSL fetches a tarball quietly and writes it to standard output, and the pipe hands those bytes to sha256sum, which prints a hash. Nothing is interpreting the download as commands. Also note it is a .tar.gz, which is not a script at all.'],
      ['rule_logic', 'The pattern wants curl or wget, then a pipe, then optional spaces, then "sh" with an optional "ba" or "z" in front. It does not require the word to end after "sh", so the first two letters of "sha256sum" satisfy it. The match is an accident of spelling.'],
      ['children', 'curl and sha256sum, nothing else. If a shell had consumed the download you would see whatever that script launched: more downloads, package installs, new binaries. The child list is ground truth for what a pipeline did, independent of how the command line reads.'],
      ['parent', 'The Jenkins agent running a named job and build number. That gives you something to look up: job tools-image-build, run 418, has a log and a definition in source control, so you can confirm this step is part of the pipeline rather than something injected into it.'],
    ],
    verdictWhy: 'It is a false positive because the behaviour the rule exists to catch, remote content executed by a shell, never happened: the pipe ends in sha256sum and the only children are curl and sha256sum. It is not a benign true positive, because that would mean a download really was piped into a shell and you had accepted it as approved practice. If the right-hand side of the pipe had been sh or bash, it would be a real hit, and you would then judge it on the source and the job definition.',
    severityWhy: 'No code from the download was executed, the source is the internal repository, and the step is a checksum verification that passed, so there is nothing to rate above informational. The same job fetching from an outside address and piping into a real shell would be at least medium on a build server, since everything it builds inherits the result.',
    whyNot: {
      'T1105': 'Ingress Tool Transfer is an attacker bringing tools onto a host they control. A file is being downloaded here, which is the resemblance, but it is a build dependency fetched from Kestrel\'s own repository by the pipeline that is meant to fetch it.',
      'T1027': 'Obfuscated Files or Information is hiding content by encoding, packing or encrypting it so tools and analysts cannot read it. Nothing is hidden in this command. A SHA-256 hash is a fingerprint for checking integrity, not a disguise.',
      'T1140': 'Deobfuscate/Decode is the reverse step, such as base64 -d or certutil -decode turning hidden content back into something runnable. sha256sum does not decode anything: it reads bytes and prints a digest.',
    },
    trap: 'Trusting the alert title over the command. "Download piped to shell" primes you to see curl | sh, and at a glance "| sha" looks close enough. The opposite slip is closing it because "it is just Jenkins" without reading the pipe, which will hurt you the day a build job really is tampered with.',
    pivots: [
      'Jenkins build log and job definition for tools-image-build run 418: confirm the curl-to-sha256sum step is in the pipeline source under version control. A step that appears in the log but not in the repository would mean the job was altered.',
      'EDR process children of the same sh on den-bld01 at 15:37:02, to confirm independently that only curl and sha256sum ran and that curl connected only to swrepo.kestrel.local.',
      'Rule hit history for the last 30 days, split by what follows the pipe. A count of sha256sum, sha1sum and similar matches is the evidence for adding a word boundary, and any hit that really ends in sh or bash deserves its own look.',
    ],
    habit: 'Before trusting a pattern match, find the exact characters it matched and check the child processes for what really ran.',
  },

  'td-37': {
    frame: 'This EDR rule watches a short list of files that hold browser secrets and fires when anything other than the owning browser opens them. Its usual noise is predictable: backup and sync agents, profile migration tools, a second browser importing settings. Those are all known, signed programs. So start with which process did the reading, then look at exactly which files it touched and what it did with the result.',
    ask: [
      'What is the reading process, where does it run from, and what launched it?',
      'Go through files_read one at a time. Which of those files belong together, and what does each one contain?',
      'What is CryptUnprotectData for, and why would a program call it on a value taken from Local State?',
      'The enrichment says which browser files were not opened. Why does that detail matter when you describe what was taken?',
    ],
    read: [
      ['process', 'An unsigned executable in a RarSFX0 folder under Temp, which is where a WinRAR self-extracting archive unpacks. It calls itself a font installer and was dropped by something calling itself an invoice viewer. Neither has any business near browser profiles, and neither is in the software inventory.'],
      ['files_read', 'Login Data is the SQLite database where Chrome and Edge keep saved usernames and encrypted passwords. Local State holds the key those passwords are encrypted with. logins.json and key4.db are the Firefox equivalents. Reading the database and its key, for three browsers in one pass, is the complete set needed to recover saved passwords.'],
      ['api_calls', 'CryptUnprotectData is the Windows DPAPI call that decrypts data protected for the current user. Chromium browsers protect their encryption key this way, so any program running as ahill can ask Windows to unwrap it. No admin rights and no exploit are needed, which is why this technique is so common.'],
      ['afterwards', 'A 212 KB zip written to Temp and then a 214 KB HTTPS POST to 192.0.2.150. The sizes match: the archive is what was sent. Collect, package, send, all within one process, is the full lifecycle of a credential stealer and tells you the data is already gone.'],
    ],
    verdictWhy: 'It is a true positive: an unknown unsigned program read the password stores of three browsers, unwrapped the keys and posted an archive of matching size to an outside address. The rule matched real behaviour, so it is not a false positive, and no approved software does this. The facts that would make it benign are a known, signed migration or backup tool from the inventory, with no upload to an unknown host.',
    severityWhy: 'High because credentials have left the building: every password ahill saved in a browser must be assumed stolen, and work accounts among them give an attacker a way in. It is held below critical because it is one standard user on one laptop and no use of the stolen passwords has been seen. Sign-ins from new locations on ahill\'s accounts, or saved credentials for an admin or VPN account, would raise it. A blocked upload would have made it medium.',
    whyNot: {
      'T1539': 'Steal Web Session Cookie is taking the Cookies database or session tokens so the attacker can ride an already-authenticated session and skip the password and MFA. The enrichment states that no Cookies databases or token files were opened. Many stealers take both, so always check which.',
      'T1552.001': 'Credentials In Files covers passwords left lying in ordinary files: scripts, config files, a passwords spreadsheet. A browser\'s password store is a purpose-built, encrypted vault, and stealing from it has its own technique.',
      'T1003.001': 'LSASS Memory dumping pulls Windows logon credentials out of the lsass.exe process and needs administrator rights. Nothing touched lsass here. This theft worked entirely inside the user\'s own profile with ordinary rights.',
    },
    trap: 'Treating the laptop as the whole incident: contain it, reimage it, close the ticket. The malware is the smaller problem. The passwords were uploaded in the first seconds and work from anywhere, so a response that stops at the endpoint leaves the attacker holding every credential. The resets and session sign-outs are the real containment.',
    pivots: [
      'Identity provider sign-in logs for ahill from 12:51 onward: any sign-in from an unfamiliar address or device, or new MFA registrations, means a stolen password is already in use and the scope is now the account, not the laptop.',
      'Proxy and firewall logs for 192.0.2.150 across the fleet for the last 30 days. Another host posting to it has run the same stealer.',
      'Browser download history and email on DEN-LT-1029 for where Invoice_Viewer_Setup.exe came from. An email attachment or link means other recipients may have it. Search the fleet for both file hashes.',
      'Ask ahill, or check the browser profile, for which sites had saved passwords: VPN, admin consoles, shared team accounts and personal banking each need a different owner notified.',
    ],
    habit: 'With credential theft, scope the response by what was stolen and where it works, not by the machine it was stolen from.',
  },

  'td-38': {
    frame: 'This rule reads auth.log and fires when someone uses sudo to open a full root shell rather than run a single command. On servers run by a small admin team it fires every working day. The log line proves the shell was opened. It cannot tell you whether the person holding that account is the person it belongs to, or whether the work they did was expected. Those are the two things to check.',
    ask: [
      'Read the sudo line field by field: who ran it, from what kind of terminal, as which user, and what command?',
      'Look at the session field: how did this person authenticate to the server, and from which address?',
      'A root shell hides later commands from sudo\'s own log. Which field in this alert shows what was actually done as root, and how is it still tied to the person?',
      'What is in the enrichment that you could compare the commands, the account and the time against?',
    ],
    read: [
      ['message', 'The sudo log format is: invoking user, terminal, working directory, target user, command. TTY=pts/1 is a pseudo-terminal, meaning an interactive session such as SSH, not a cron job. COMMAND=/bin/bash is the reason the rule fired: instead of one logged command, the user now has a root shell and sudo records nothing further.'],
      ['session', 'Accepted publickey means the login used an SSH key, not a password, 46 seconds before the sudo. The source 10.10.20.21 is something you can look up in the asset inventory. Here it resolves to the admin\'s own laptop, which is where you would expect their key to be used from.'],
      ['commands (auditd, auid=mreyes)', 'auid is the audit login ID. It is set when a user logs in and stays the same through sudo and su, so auditd can attribute root\'s commands to the person who became root. This is how you see inside a root shell: a package upgrade for one exporter and a restart of that one service.'],
      ['sudoers', 'Membership of linux-admins with ALL=(ALL) ALL means policy allows this account to run anything as root. So the escalation is by design, not a misconfiguration or an exploit. It tells you the account is permitted. It does not tell you this particular session was the account\'s owner.'],
    ],
    verdictWhy: 'The rule looks for sudo to a root shell and that is what happened, so it is not a false positive. It is benign because each independent check agrees: a Linux admin by policy, a key login from that admin\'s own laptop, inside the 18:00 to 19:00 window of CHG-2433, running exactly the upgrade the change describes. The fact that would turn it into a true positive is a mismatch in any of those: the same sudo line from an unknown source address, or root commands that have nothing to do with node_exporter.',
    severityWhy: 'Approved work by the named owner, in the window, doing what the change says, carries no risk to rate, so it is informational. If the commands matched but there were no change record it would be low and worth a question to the admin. An unexpected source address or unrelated root commands would make it high, because that is a stolen admin key on a server.',
    whyNot: {
      'T1548.002': 'Bypass User Account Control is the Windows counterpart: getting an elevated token without the consent prompt. This is a Linux host and the mechanism is sudo. Same parent technique, different operating system.',
      'T1078.003': 'Valid Accounts: Local Accounts would describe an attacker logging in with a legitimate account they had obtained. It is the right thought to hold while you check the source and the key, but the rule fired on the sudo elevation, not on the logon, and the logon checks out.',
      'T1059.004': 'A Unix shell was started, so this is literally true, and that is why it tempts. But bash is what you get after the elevation. The detection is about the jump from mreyes to root through sudo, not about a shell existing.',
    },
    trap: 'Closing on the sudoers line alone: "mreyes is an admin, admins sudo." Being permitted is not the same as being the person. An attacker with a stolen admin key produces this identical log line. What separates them is the source address, the timing and the commands recorded under the auid, so read those every time.',
    pivots: [
      'auditd records on den-mon01 with auid=mreyes for the whole session from 18:05:58 to logout. Everything should relate to node_exporter. New users, edits to authorized_keys or sudoers, or downloads from outside would mean the session was not what the change describes.',
      'sshd logs across the Linux estate for publickey logins as mreyes today. They should all come from 10.10.20.21. The same key accepted from any other address means the key has been copied.',
      'Change CHG-2433: confirm den-mon01 is on the list of monitoring hosts and that the other hosts on the list show the same upgrade commands this evening. A host touched that is not on the change needs a question.',
    ],
    habit: 'Check an admin action three ways: is the account allowed, is the source theirs, and do the commands match the approved work.',
  },

  'td-39': {
    frame: 'This is an auditd file watch on SSH key files. A watch like this is quiet and worth having: key files change when an admin onboards someone or a configuration tool rotates keys, and almost never otherwise. When it fires you want three things: which process wrote to the file, whether a person was logged in behind that process, and whether the key has been used since.',
    ask: [
      'Whose authorized_keys file is this, and what does nametype=CREATE tell you about its history?',
      'In the ids field the auid is unset. What does that say about how the process that wrote the file came to exist?',
      'Read the process tree: what is the parent of the shell, and is writing SSH keys something you would expect from that program?',
      'What happened six minutes later, from where, and how does the enrichment describe that source and this account\'s normal behaviour?',
    ],
    read: [
      ['path', 'authorized_keys lists the public keys allowed to log in as that account with no password. This one belongs to jenkins, a service account. nametype=CREATE means the file did not exist before: the account had no SSH keys at all until this moment, so this is not a rotation.'],
      ['ids', 'auid is the audit login ID, stamped at login and inherited by everything the user starts. The value 4294967295 means unset: this process does not descend from any interactive or SSH login. It was started by a daemon. So no admin sat at a terminal and did this.'],
      ['process_tree', 'The Jenkins controller, a Java web application, spawned a shell that made the .ssh directory and appended a key. Jenkins can run shell commands for anyone with the right access to its web interface. The key comment, op@node7, matches no naming you have been given for Kestrel.'],
      ['sshd (+6 min)', 'An ED25519 public key login as jenkins, six minutes after an ED25519 key was planted. Compare the fingerprint with the planted key to prove they are the same. The source is 10.10.20.88, and a successful login means whoever is there now has an interactive shell on the build server.'],
    ],
    verdictWhy: 'It is a true positive: a key was written into a service account\'s authorized_keys through the Jenkins application with no login session behind it, and then used from a Marketing laptop to log in as an account that has never used SSH. The file change is real, so it is not a false positive, and nothing in the record authorises it. The benign version of this event looks different in every field: a configuration management tool or a named admin with a real auid, a change record, and a key belonging to a known system.',
    severityWhy: 'High because the persistence is in place and has already been used: someone has a working shell on the build server, got there through an admin session on Jenkins, and is operating from a laptop inside the network. It is held below critical because the alert does not yet show build jobs, secrets or other hosts being touched. Evidence of tampered builds, credentials read from Jenkins, or SSH from den-bld01 onward would raise it.',
    whyNot: {
      'T1053.003': 'Cron is the other popular Linux persistence trick: a scheduled entry that re-runs a command. No crontab was touched here. The foothold is a login credential, which gives the attacker a way in on demand instead of code that runs on a timer.',
      'T1543.002': 'A systemd service would be persistence through a unit file that starts a program at boot. That needs a file under the systemd directories and usually root. This is a key in a user\'s home directory, and it starts nothing by itself.',
      'T1021.004': 'The SSH login six minutes later is lateral movement over SSH, and it is real and belongs in your notes. But it is a second event. The auditd watch fired on the key being added to the file, which is the persistence step that made the login possible.',
    },
    trap: 'Seeing uid=jenkins and a Java parent and reading it as "Jenkins doing Jenkins things on a build server". Build servers are noisy and service accounts do run odd shell commands. The tells are the ones a quick look skips: the file was created, not edited, no login sits behind it, and the account has never used SSH.',
    pivots: [
      'Jenkins audit log and access log for the admin session from 10.10.20.88 around 02:12: which Jenkins account it was, how it authenticated, and what else it ran in the Script Console. Other scripts mean other changes to find.',
      'auditd and EDR on den-bld01 for everything the jenkins user did in the SSH session that started six minutes after 02:13:27: reads of credential stores, changes to job definitions or outbound connections decide how far the incident goes.',
      'EDR timeline on DEN-LT-1088 for the hours before 02:12. A Marketing laptop driving Jenkins at two in the morning is probably compromised itself, so find what is running on it and who was logged on.',
      'Search every Linux host for the planted public key string in any authorized_keys file, and sshd logs for its fingerprint. The same key on another server widens the scope immediately.',
    ],
    habit: 'On any Linux audit event, read the auid: it tells you whether a logged-in person or a background service was behind the action.',
  },

  'td-40': {
    frame: 'BITS is the Windows background transfer service that Windows Update relies on, and bitsadmin is the old command-line tool for creating its jobs. Modern software rarely calls bitsadmin directly, so this rule mostly catches IT scripts written years ago and, now and then, an intruder who likes that BITS traffic blends in. The command line tells you what was fetched and where it was put. The parent tells you who asked.',
    ask: [
      'Break down CommandLine: what is the job called, where is it downloading from, and where is the file being saved?',
      'Read ParentCommandLine in full: what launched bitsadmin, where is that script stored, and what execution policy does it run under?',
      'The process runs as SYSTEM. What kinds of things on a Windows workstation start a script as SYSTEM with no user involved?',
      'What does the enrichment give you to check the script, the source and the downloaded file against?',
    ],
    read: [
      ['CommandLine', 'bitsadmin /transfer creates a job, downloads and completes it in one step. Read the two paths: the source is the internal repository over HTTPS, and the destination is a folder under Windows Temp. A job you should worry about has an outside address or a bare IP as the source, or extra switches such as /SetNotifyCmdLine that make BITS run a program.'],
      ['ParentCommandLine', 'PowerShell running a script from SYSVOL, the domain share that holds Group Policy scripts. Only domain administrators can write there, so a script in that location was put there by IT, or by someone who already owns the domain. AllSigned means PowerShell will refuse the script unless it carries a trusted signature.'],
      ['script_signer', 'The script is signed with Kestrel\'s IT code-signing certificate. Combined with AllSigned, that tells you the script has not been edited since IT signed it. A modified copy would fail to run. This is the strongest single piece of provenance in the alert.'],
      ['User', 'SYSTEM with a SYSVOL script as the parent is the signature of a Group Policy startup script, which runs at boot before anyone logs on. That fits the enrichment. SYSTEM running bitsadmin from an unknown parent would be a very different picture.'],
    ],
    verdictWhy: 'A BITS download job was created, which is exactly what the rule watches, so it is not a false positive. It is benign because the provenance is complete: a signed IT script in SYSVOL, delivered by a named GPO to the right OU, inside the window of CHG-2419, fetching from the internal repository a file whose hash matches the source. The fact that would flip it is the source or the parent: an outside URL, or bitsadmin started by an unsigned script or an Office process, would be a true positive.',
    severityWhy: 'Approved, signed, internal and hash-verified leaves no risk to rate, so it is informational. If the change record were missing but everything else held, it would be low and worth a note to Desktop Engineering. An unsigned parent or an outside source would make it high, because BITS running as SYSTEM is a capable download and persistence channel.',
    whyNot: {
      'T1105': 'Ingress Tool Transfer is the general idea of bringing a file onto a host, and a file was indeed downloaded. But the rule is specifically about the BITS mechanism, which has its own technique because jobs can persist, retry across reboots and trigger commands.',
      'T1053.005': 'A scheduled task is one way to run something at startup, and a startup script feels similar. No task was created, though: the trigger is Group Policy, and the thing the detection observed is bitsadmin creating a transfer job.',
      'T1218': 'System Binary Proxy Execution is using a signed Windows binary to run attacker code, such as mshta or rundll32. bitsadmin is a signed system binary, hence the pull, but here it executes nothing. It transfers a .cab file.',
    },
    trap: 'Deciding on the word SYSTEM. One analyst sees SYSTEM and assumes the operating system did it, so it must be fine. Another sees SYSTEM plus bitsadmin and assumes the worst. SYSTEM tells you the privilege level and nothing about who is responsible. The parent script, its signature and its storage location carry the decision.',
    pivots: [
      'Sysmon event 1 for bitsadmin.exe across the Engineering Workstations OU between 20 and 27 October: the same command line from the same signed parent on many hosts confirms a GPO rollout. A host with a different URL or parent stands out at once.',
      'Check the signature and last-modified time of Update-DriverPack.ps1 in SYSVOL, and who last changed the GPO "WS - Driver pack refresh". A change outside Desktop Engineering or after CHG-2419 was approved would need explaining.',
      'List BITS jobs on DEN-WS-2031 and look for any job with a notify command line or a source outside swrepo.kestrel.local. That is where persistent or hostile jobs would show.',
    ],
    habit: 'For any download by a built-in tool, check source, destination and parent before reacting to the tool name.',
  },

  'td-41': {
    frame: 'This auditd watch fires when a file in the cron spool changes, which means someone installed or edited a user crontab. On servers that is usually an admin or a deployment tool, so the rule is low volume. Read which account the crontab belongs to, whether a person was behind the change, and exactly what the new entry will run. Then look at what the host is for, because that decides how hard you push.',
    ask: [
      'Whose crontab changed, and is that an account you would expect to schedule jobs at all?',
      'The auid in the ids field is unset. What does that tell you about how the crontab command came to run?',
      'Read new_entry from left to right: how often does it run, what does it fetch, and what happens to what it fetches?',
      'What do the followed_by field and the enrichment tell you about what this host is, how it was reachable, and what is on it?',
    ],
    read: [
      ['ids', 'uid=grafana means the change was made as the Grafana service account. auid unset (4294967295) means no login session is behind it: the crontab command was started by the Grafana daemon itself. A service starting a shell command for someone means the application was the way in.'],
      ['syscall', 'crontab writes the new table to a temporary file and renames it into the spool, so a successful rename by /usr/bin/crontab is what a normal install looks like. The attacker used the standard tool, which is why you look at who ran it and what was installed rather than at how.'],
      ['new_entry', 'The five fields */10 * * * * mean every ten minutes. curl -fsSL fetches quietly from a bare IP over plain HTTP, from a hidden directory, and pipes the result into sh. Output is thrown away so nothing shows up in mail or logs. Whatever k.sh contains is re-downloaded and re-run six times an hour.'],
      ['followed_by', 'kswapd0 is the name of a kernel thread, and real kernel threads have no executable file on disk. A binary with that name inside a hidden folder under /tmp is an impostor. Close to four cores of CPU and a connection to port 3333, a port commonly used by mining pools, says what it is doing.'],
      ['host', 'A lab VLAN address on a developer sandbox. Where an event happened is half of its severity, so note it before you rate anything. The enrichment adds that there is no production data on it.'],
    ],
    verdictWhy: 'It is a true positive: an outsider used an exposed Grafana with a default password to install a cron job that pulls and runs a remote script, and a disguised miner is now running. The crontab change is real, so it is not a false positive, and nobody authorised it. The label "sandbox" lowers the severity but cannot make the activity benign. Only a known owner saying they added a scheduled job, with an entry that matched their explanation, would do that.',
    severityWhy: 'Medium: the compromise is confirmed and code is running, which keeps it above low. What holds it down is that the host is a sandbox VM on the lab VLAN with no production data, and the goal is commodity mining rather than theft. Evidence that the VM can reach production networks, held real credentials, or was used to scan other hosts would make it high.',
    whyNot: {
      'T1543.002': 'A systemd service is persistence through a unit file that starts a program at boot, and it usually needs root. The attacker here only had the grafana account, and what changed is a crontab in the cron spool. No unit file was created.',
      'T1098.004': 'SSH Authorized Keys is persistence by planting a login key so the attacker can come back in by SSH. No authorized_keys file was touched. The way back in here is a timer that re-runs a download.',
      'T1105': 'The cron entry does download a script every ten minutes, so tool transfer is part of what follows. But the detection fired on the crontab being changed, which is the scheduling mechanism. The download is what the schedule does once it exists.',
    },
    trap: 'Two ways to get this wrong. One is "it is only a sandbox, it is only a miner", then killing the process and closing the ticket, after which cron restarts it ten minutes later. The other is treating it like a production breach and rating it high or critical on the technique alone, when the asset and the data at risk say otherwise.',
    pivots: [
      'Grafana access and login logs on den-dev03 before 22:40 for the admin login through the port-forward: the source address, and what was done in the session, confirm the entry point and show whether anything else was configured.',
      'Firewall logs for traffic from 10.30.5.23 to anything outside the lab VLAN since 22:40. Connections to internal production ranges would mean the sandbox is not as isolated as its label says, and that changes the severity.',
      'Proxy, DNS and firewall logs across the estate for 198.51.100.120 and 198.51.100.121. Another host fetching k.sh or talking to port 3333 has the same problem.',
      'On den-dev03 before rebuild: list every user crontab, the system cron directories and any authorized_keys files for other persistence, and check whether the VM held API keys or credentials that now need rotating.',
    ],
    habit: 'Rate the asset as well as the technique: the same compromise is a different severity on a sandbox than on a production server.',
  },

  'td-42': {
    frame: 'This is a heuristic, not a signature: the EDR saw one process read a very large number of files and then write data that looks random. It is built to catch file encryption early, and it has well-known look-alikes, because compression and legitimate encryption produce the same kind of output. With a heuristic you check what the files on disk look like afterwards. The question: what happened to the files that were read?',
    ask: [
      'What is the process, who signed it, and what would you expect that product to do at this hour?',
      'Compare files_read with files_written: how many of each, and where do the written files live?',
      'What does the source_files_modified / renamed field say about the state of the original files?',
      'The rule has presumably been in place for a while. What does the enrichment say changed yesterday that could explain why it fired tonight?',
    ],
    read: [
      ['process', 'A backup agent with a valid vendor signature, running from its install folder under Program Files as SYSTEM. A valid signature tells you the file is the vendor\'s unmodified binary. It does not prove the activity is fine, so treat it as a good start and keep reading.'],
      ['files_read', '48,210 files opened with read-only handles. A read-only handle cannot change a file. A program that intends to encrypt files in place has to open them for writing, so the type of handle already tells you a lot about intent.'],
      ['files_written', 'Three files, all in a dated repository folder on the backup server\'s own D: drive: an archive, its index and a job log. Real ransomware writes thousands of files, spread across the victim\'s own folders. Three outputs in the tool\'s own storage is a product writing its result.'],
      ['write_entropy', '7.98 bits per byte means the output is statistically random. Encrypted data looks like that, and so does well-compressed data. Entropy tells you what the bytes look like, never whose they are or why. Backup policy here requires AES-256, so a backup archive should look exactly like this.'],
      ['source_files_modified / renamed', 'Zero and zero. This is the deciding field. Encryption for impact means the victim\'s files are altered so they cannot be used. Here every original is byte-for-byte as it was. Whatever was encrypted, it was not the data on the share.'],
    ],
    verdictWhy: 'It is a false positive because the harmful behaviour the heuristic stands for, making the victim\'s files unusable, never happened: no source file was modified or renamed, and the only encrypted output is the backup\'s own archive. That is also why it is not a benign true positive: there is no authorised file encryption attack to excuse, only a look-alike signal from a different activity. If even some source files on the share had been rewritten, it would be a true positive however well signed the process was.',
    severityWhy: 'The originals are intact, the output is the scheduled nightly job\'s archive in its own repository, and the reason for the alert is a stale exclusion, so there is no risk to rate and it is informational. Any non-zero count of modified source files, or archive output going somewhere other than the repository, would lift it straight to high or beyond.',
    whyNot: {
      'T1485': 'Data Destruction is wiping or overwriting data so it cannot be recovered. Nothing on the share was overwritten or deleted. The same zero-modified count that rules out encryption rules this out too.',
      'T1490': 'Inhibit System Recovery is deleting backups and shadow copies so the victim cannot restore. This process is doing the opposite: creating the backup that recovery depends on. Nothing was removed.',
      'T1560.001': 'Archive via Utility is an attacker packing up collected data, often with encryption, before taking it out. Mechanically that is what a backup does, which is why it tempts. But the rule is a ransomware heuristic, and the archive stays in the backup repository under a scheduled job.',
    },
    trap: 'Going either way on one field. Entropy of 7.98 next to the word "ransomware" pushes people to isolate the backup server in the middle of the nightly job. The valid signature pushes others to close without reading further. Neither field decides it. The count of modified source files does, and it is right there.',
    pivots: [
      'Spot-check a sample of files under the Engineering share on DEN-FS01: last-modified times should predate 01:00 and no new extensions or note files should exist. Any file changed during the job window reverses the call.',
      'Backup console history for job FS01-Nightly: tonight\'s start time, file count and archive size should be in line with previous nights. A job that the console does not know about, or a count far off the norm, needs explaining.',
      'EDR exclusion list for Halyard and the agent hash before and after CHG-2441. Confirming the old hash in the exclusion and the new hash on disk proves why it fired tonight and gives the endpoint team what they need to re-key it.',
    ],
    habit: 'With a behavioural heuristic, check the outcome it stands for: here, whether the original files were changed.',
  },

  'td-43': {
    frame: 'tscon is a built-in Windows tool that attaches a Remote Desktop session to a different connection. Admins use it very rarely, mostly to reconnect their own session, and in most environments it does not appear from one month to the next. So a process-create event for it is worth reading slowly. Work out which session was moved, to whom, and what it took to make that possible.',
    ask: [
      'In CommandLine, what is the number after tscon, and what is the name after /dest? Which is the source and which is the target?',
      'Use the query session output in the enrichment: who owns each of those two sessions, and what state was each in?',
      'tscon ran as SYSTEM. Follow ParentParent and the related 7045: how did it come to run as SYSTEM, and who set that up?',
      'What did session 2 do in the two minutes afterwards, and whose privileges did those actions run with?',
    ],
    read: [
      ['CommandLine', 'The syntax is tscon <session ID> /dest:<session name>. It takes session 2 and attaches it to the connection called rdp-tcp#14. Whoever is sitting on rdp-tcp#14 now sees and controls session 2\'s desktop, with every program and credential that session has open.'],
      ['User', 'Run as an ordinary user or admin, tscon asks for the password of the session\'s owner before connecting to someone else\'s session. Run as SYSTEM it does not ask. That is the whole reason to go to the trouble of running it as SYSTEM, and no routine admin task needs it.'],
      ['ParentParent', 'services.exe is the service control manager. A cmd.exe whose parent is services.exe was started as a service, and services run as SYSTEM by default. Creating a service is the simplest way for a local admin to get a command executed as SYSTEM.'],
      ['Related 7045', '7045 is the service install in the System log and 4697 is the matching Security log event, which names who installed it: nbarnes. The ImagePath is not a service program at all, it is cmd.exe running the tscon command. Installed eleven seconds before tscon ran, under a name made to sound like Terminal Services. This is a one-shot launcher.'],
    ],
    verdictWhy: 'It is a true positive: a help desk technician built a throwaway SYSTEM service to attach a disconnected Domain Admin\'s session to their own connection without that admin\'s password, and the session then started looking at Active Directory and the Domain Admins group. The behaviour is real, so not a false positive, and there is no approved procedure that takes over another person\'s session this way. If session 2 had belonged to nbarnes, it would be an odd way to reconnect to your own desktop and a benign call.',
    severityWhy: 'High because Domain Admin privileges are now being exercised by someone who was never granted them, on a jump server, and the first actions were looking at the most privileged group. It is held below critical only because the alert shows looking, not changing. A group membership change, a new account, or the session reaching a domain controller would make it critical, and you should escalate as if that is minutes away.',
    whyNot: {
      'T1021.001': 'Remote Desktop Protocol as a technique is logging on to a host over RDP with credentials the attacker holds. nbarnes did log on to the jump server with their own account, which is normal access. No new logon was made as mreyes: an existing session was taken over, which is a different technique.',
      'T1543.003': 'A Windows service was created, so this is technically present. But that technique is about a service as persistence, something that keeps running or comes back at boot. This service exists only to run one command as SYSTEM. It is the tool, not the goal.',
      'T1134.001': 'Token Impersonation/Theft is duplicating another process\'s access token so your own code runs with it. The effect, acting as mreyes, is similar, which is why it tempts. But no token was duplicated: the whole desktop session was reattached through Remote Desktop Services.',
    },
    trap: 'Reading the pieces separately. tscon is a signed Windows binary, nbarnes has legitimate local admin on the jump server and is allowed to RDP to it, and the alert title sounds like housekeeping. Each piece passes. The meaning only appears when you look up who owns session 2 and ask why anyone needs SYSTEM to reach it.',
    pivots: [
      'Domain controller Security logs for every action by mreyes after 22:41:09: group membership changes (4728, 4732, 4756), new accounts (4720), password resets (4724) and logons to other servers. Any of those raises this to critical and defines the cleanup.',
      'EDR timeline of session 2 on DEN-JMP01 after 22:41: every process started under mreyes shows what the hijacker did and whether credentials were dumped or tools were brought in.',
      'Logon history for nbarnes from 10.10.20.93 and the EDR on that workstation. You need to know whether nbarnes did this in person or whether their account is being used by someone else, because the response differs.',
      'System log 7045 on DEN-JMP01 and other servers for services whose ImagePath is cmd.exe or contains tscon. Earlier hits would show this was not the first attempt.',
    ],
    habit: 'When a command acts on a session ID or process ID, look up who owns that ID before you judge the command.',
  },

  'td-44': {
    frame: 'This detection fires on a sequence of Active Directory enumeration commands, and one of the tools involved, AdFind, shows up in a great many intrusion reports. It is also a tool directory engineers have used for years, and nltest ships with Windows. The commands are identical whoever types them. So this alert is decided by who ran them, on what machine, with what approval, and where the output went.',
    ask: [
      'What are these three commands actually asking Active Directory for? Is it users, computers, groups, or something else?',
      'Look at host and user together: what kind of machine is this, what kind of account, and how does the enrichment say that account is normally used?',
      'In command_3, where is the output being written, and what does that location tell you?',
      'What would you need to see before accepting that someone was asked to do this work, and what one check would confirm it was really them at the keyboard?',
    ],
    read: [
      ['command_1', 'nltest /domain_trusts lists the domains this domain has trust relationships with, and /all_trusts widens that to every trust type. Trusts are the bridges between domains and forests. An attacker asks this to learn where they can go next. An engineer asks it to plan a migration.'],
      ['command_3', 'AdFind with -sc trustdmp is its built-in shortcut for dumping trust objects, and -gcb points the query at the global catalog. The part to read closely is the redirect: output goes to the IT migration share, in a folder named for the project, with a dated file name. Intruders write to Temp or ProgramData and then take the file out.'],
      ['host', 'DEN-PAW02 is a privileged access workstation, a locked-down machine that exists so admin work is done away from email and web browsing. Admin tooling belongs on a PAW. The same commands on a user laptop or a member server would have no such explanation.'],
      ['user', 'The -adm suffix marks a separate admin account, kept apart from the person\'s everyday account. The enrichment says it only ever logs on to the PAWs. An admin account used where it is always used fits its pattern. That account on any other host would be a finding in itself.'],
      ['parent', 'cmd.exe in an interactive console session, logon type 2, means someone physically logged on at the machine and typed. Compare with type 3 (network) or type 10 (remote desktop), or a parent like a script host or a remote management process, which is how these commands usually arrive in an intrusion.'],
    ],
    verdictWhy: 'The commands are real trust enumeration, so the rule is right and it is not a false positive. It is benign because the authorisation is specific: CHG-2377 approves a trust and object inventory in these dates with T. Chavez as owner, the account is their admin identity on a PAW where it always works, the AdFind binary matches the approved register, and the output lands in the project\'s own share. Change the host to a user laptop, or remove the change record, and the same three commands are a true positive that needs immediate escalation.',
    severityWhy: 'Approved work by the named owner, from the right workstation with the registered tool, carries no risk to rate, so it is informational. With no change record it would be at least medium until tchavez confirmed it. From a non-PAW host or with output staged in a temp folder it would be high, because trust mapping is what precedes movement across domains.',
    whyNot: {
      'T1087.002': 'Domain Account discovery is listing user accounts, for example net user /domain or an AdFind query for person objects. These commands ask about trust relationships between domains, not about accounts. Read the switches: /domain_trusts and trustdmp.',
      'T1018': 'Remote System Discovery is finding other computers to target, such as listing computer objects or sweeping the network. AdFind can do that with a different query, and it often appears alongside this one in real intrusions, but it is not what was run here.',
      'T1069.002': 'Domain Groups discovery is listing groups and who is in them, like net group "Domain Admins" /domain. Nothing here queried a group. With multi-purpose tools the technique is set by the query, not by the tool name.',
    },
    trap: 'Reacting to the tool name. AdFind appears in so many ransomware write-ups that analysts escalate the moment they see it, and wake up an identity engineer doing a planned migration. The reverse slip is as bad: seeing an -adm account and assuming admins are entitled, without checking the change or the host. Check the context every time, in both directions.',
    pivots: [
      'Ask tchavez directly, by phone or chat on their normal account, whether the 10:15 run on DEN-PAW02 was theirs. A change record says the work is approved. Only the person can confirm they were the one doing it.',
      'Logon events for tchavez-adm across the domain for the change window: every logon should be type 2 on DEN-PAW01 or DEN-PAW02. A network or remote logon anywhere else means the account is in use beyond its owner.',
      'EDR search for AdFind execution or nltest /domain_trusts on any host that is not a PAW in the last 30 days. Those are the hits this rule exists for, and they confirm it should stay active.',
      'File access on the Wichita migration folder on DEN-FS01 for trusts_1029.txt: only identity engineering accounts should read it. A copy or read by an unrelated account would be worth a question.',
    ],
    habit: 'When admins and attackers share a tool, decide on host, account, approval and where the output goes, never on the tool name.',
  },

  'td-45': {
    frame: 'Sysmon event 7 logs every DLL a process loads. It is far too noisy to read raw, so rules filter for odd combinations, here a signed program loading an unsigned library from the folder it sits in. That happens innocently with small vendors who sign their main program and forget the rest. So you need to know what the library is supposed to be, where the real one lives, and how these two files arrived on the laptop.',
    ask: [
      'Where is the executable running from, and who is able to write files into that folder?',
      'VERSION.dll is the name of a standard Windows library. Where does the genuine one live, and why would a program load a copy from its own folder instead?',
      'Compare the file name in ImageLoaded with OriginalFileName. What does it mean when those two disagree?',
      'What does the enrichment say about how both files got here and what the program did right after loading the library?',
    ],
    read: [
      ['Image', 'A validly signed executable from a real vendor, but running from a folder under the user\'s AppData Local, which the user and anything running as the user can write to. The signature tells you the .exe has not been altered. It says nothing about the files placed next to it.'],
      ['ImageLoaded', 'When a program asks for a DLL by name, Windows looks in the program\'s own folder before System32, unless the DLL is on the protected KnownDLLs list. VERSION.dll is not on that list. So a file with that name placed beside any program that imports it gets loaded instead of the real one, and its code runs inside the signed process.'],
      ['Signed', 'False. The genuine VERSION.dll is signed by Microsoft. A Windows system library that carries no signature is not a Windows system library, whatever it is called. Check this field on every module-load alert before anything else.'],
      ['OriginalFileName', 'This comes from the version information compiled into the file, and it does not change when the file is renamed on disk. A file called VERSION.dll that was built as stub64.dll was renamed to borrow the system name. A mismatch like this is one of the most reliable signs of a planted library.'],
    ],
    verdictWhy: 'It is a true positive: an unsigned DLL using a system library\'s name, built under a different name, was delivered together with a signed executable inside an ISO, loaded by that executable, and followed thirty seconds later by a connection to an outside address. The load is real, so it is not a false positive, and the software is not in Kestrel\'s inventory, so nothing makes it expected. An approved, inventoried application that ships its own unsigned helper DLL, with no beacon, is what the benign version looks like.',
    severityWhy: 'High because attacker code is executing inside a trusted process and has already connected out, which means a working foothold on the laptop. It is held below critical because it is one standard user\'s laptop and nothing in the alert shows credential theft or spread. Had the EDR blocked the load, or had there been no network connection, medium would be fair. A second host with the same DLL hash would raise it.',
    whyNot: {
      'T1574.008': 'Path Interception by Search Order Hijacking is the same idea applied to executables: placing a program where Windows will find it before the intended one when a command is run without a full path. What was hijacked here is a DLL load, which is the sub-technique for libraries.',
      'T1036.005': 'Matching a legitimate name is certainly part of this: the DLL is called VERSION.dll to pass as the system file. But the name is the disguise. What the detection observed is the signed program loading it, which is the execution mechanism. Note the masquerade in the case as a secondary technique.',
      'T1218.011': 'Rundll32 proxy execution is running a DLL by handing it to rundll32.exe on the command line. Rundll32 is not involved here. The DLL was loaded automatically by FabSync.exe through the normal Windows loader.',
    },
    trap: 'Trusting the signature. The Image field says Signed: true, Valid, with a real vendor name, and it is the first field most people read. That is the entire point of the technique: the attacker borrows a clean, signed program so that the process looks trustworthy. On a module-load alert, judge the module, not the host process.',
    pivots: [
      'Fleet search in the EDR for the hash of this VERSION.dll, and for any VERSION.dll loaded from outside System32 and SysWOW64. Other hosts with it received the same delivery.',
      'Proxy and firewall logs for 192.0.2.88 from any Kestrel host, and the full connection history from DEN-LT-1052 after 09:58:41: volume, frequency and any second destination show whether this is a beacon and whether more was downloaded.',
      'Trace Shipping_Docs.iso back from the Downloads folder on DEN-LT-1052: browser download history or the email gateway will give the sender or URL, and the list of other recipients to check.',
      'EDR timeline for FabSync.exe after the load: child processes, files written, and any persistence such as a Run key or scheduled task pointing back at the FabrikamSync folder.',
    ],
    habit: 'On a module-load alert, judge the DLL by its own signature, path and original name, not by the process that loaded it.',
  },

  'td-46': {
    frame: 'Event 4104 records the text of PowerShell code as it is compiled, and this rule searches that text for strings associated with switching off script scanning. Keyword rules on script content are among the noisiest detections you will work, because the same words appear in attack code, in security tooling, in training material and in the rules themselves. The question is always the same: what does the code do with those words?',
    ask: [
      'Look at Path first: where on disk did this script block come from, and who can write to that location?',
      'In the excerpt, the flagged words sit inside quotation marks in a list. What is the difference between code that names something in a string and code that calls it?',
      'Read the function in the second excerpt: what does it take as input, what does it search, and what does it return?',
      'What does the enrichment say about what scanning did later in the same session, and why is that a useful test?',
    ],
    read: [
      ['Path', 'When 4104 has a Path, the code was loaded from a file rather than typed or passed on the command line. This one is a module under Program Files, which needs administrator rights to write to. Attack code typically has an empty Path, or one in Temp, Downloads or a user profile.'],
      ['ScriptBlockText (excerpt)', 'The three flagged strings, plus a tool name, are elements of an array assigned to a variable called SuspiciousPatterns. They are quoted text. A working bypass has to reach into the PowerShell runtime through reflection, with calls such as GetType, GetField and SetValue. None of that is here: the strings are stored, not used.'],
      ['ScriptBlockText (cont.)', 'The function reads 4104 events from the PowerShell operational log since a given time and returns those whose message matches one of the patterns. The patterns are passed through a regex escape and used with -match. This is a detection query written in PowerShell, doing roughly what your SIEM rule does.'],
      ['rule_logic', 'The rule is a plain substring match on the script text. It cannot tell a call from a quoted string from a comment. Any script that so much as mentions these words will fire it, including the SOC\'s own hunting code. That is a known limit of keyword rules, not a flaw in this host.'],
    ],
    verdictWhy: 'It is a false positive because the behaviour the rule hunts, tampering with script scanning, did not happen: the keywords are data in a search list, no reflection calls exist anywhere in the block, and Defender went on logging scans of later blocks in the same session, which a working bypass would have stopped. It is not a benign true positive, since that would mean scanning really was bypassed with permission. If the block had fetched the AmsiUtils type and set amsiInitFailed, it would be a true positive, signed module or not.',
    severityWhy: 'Nothing was disabled, the code is the SOC\'s own signed module run by a security analyst, and scanning demonstrably kept working, so there is nothing to rate above informational. The same strings in a block with no Path, on a non-SOC user\'s machine, alongside reflection calls, would be high.',
    whyNot: {
      'T1027': 'Obfuscated Files or Information is hiding what code does through encoding, string splitting or encryption. This script is the opposite of hidden: plain, readable text with the keywords spelled out in full. Real bypass code often does obfuscate these words, precisely to dodge rules like this one.',
      'T1140': 'Deobfuscate/Decode is turning hidden content back into usable form at run time, such as base64-decoding a payload. Nothing is decoded here. The regex escape call only makes the patterns safe to use in a match.',
      'T1059.001': 'PowerShell did execute, so this is true of every 4104 event ever written, and that is exactly why it is the wrong answer. Map to what the rule is hunting for. This rule exists for defence tampering, and that is the behaviour you are confirming or ruling out.',
    },
    trap: 'Matching on vocabulary. Words like AmsiScanBuffer and Invoke-Mimikatz are burned into every analyst\'s memory as bad, and the Warning level on the event adds to it. PowerShell assigns that level automatically to blocks containing certain terms. The opposite slip is closing it only because agrant is in Security. The reason it is safe is in the code, so read the code.',
    pivots: [
      'Other 4104 events from the same PowerShell session on DEN-LT-1024 around 08:47:15: search for GetField, SetValue, NonPublic or VirtualProtect. Those are what an actual bypass needs, and finding them would reverse the call.',
      'Defender operational log on DEN-LT-1024 for script scan activity after 08:47:15 in that session. Continued scans show the scanner was still attached, which the enrichment already indicates.',
      'Compare the signature and hash of Kestrel.Hunting.psm1 on disk with version 1.4 in the SOC Git repository. A mismatch would mean the module was altered after signing and the trust placed in its path is misplaced.',
    ],
    habit: 'When a rule matches a keyword in a script, check whether the code uses the word or only mentions it.',
  },

  'td-47': {
    frame: 'On macOS, a property list file dropped into a LaunchAgents folder tells the system to start a program automatically. Plenty of ordinary software does this for updaters and menu-bar helpers, so this EDR rule fires often and most hits are known vendors. For each one you want to know what the agent runs, what created it, and how that installer got past the operating system\'s own checks. Then size the impact by what the program is seen doing.',
    ask: [
      'Which LaunchAgents folder is this file in, and what does that tell you about whose rights the program will run with?',
      'Look at ProgramArguments: where does the helper live, and what do you notice about that folder name?',
      'What do RunAtLoad and StartInterval mean for when and how often this runs?',
      'Read created_by and the enrichment: how was the installer signed, what did the user have to do to run it, and what has the software been observed doing since?',
    ],
    read: [
      ['file', 'The path is under the user\'s own Library, so this is a per-user LaunchAgent: it loads when bking logs in and runs with bking\'s rights. The system-wide equivalents live under /Library and LaunchDaemons there run as root. The reverse-domain file name mimics how real vendors name theirs and proves nothing.'],
      ['ProgramArguments', 'This is the command the agent starts. The helper sits in Application Support inside a folder whose name begins with a dot, which hides it from Finder. Legitimate apps keep helpers inside their application bundle or a visibly named folder. Hiding the folder is a choice.'],
      ['RunAtLoad / StartInterval', 'RunAtLoad true starts the program as soon as the agent loads, in practice at every login. StartInterval 3600 runs it again every 3600 seconds. So deleting the helper\'s effects is not enough: within the hour it is back, until the plist itself is unloaded and removed.'],
      ['created_by', 'The installer ran from a mounted disk image. Ad-hoc signed means it has no Apple Developer ID and was not notarised, so Gatekeeper blocked it. "Open Anyway" is the user overriding that block by hand in System Settings. The control worked and was bypassed by a person.'],
      ['reputation', 'PUA stands for potentially unwanted application. It is the vendor\'s category for adware and bundled junk, as distinct from trojans, stealers or ransomware. It is a classification of the family in general. You still check what this copy actually did, which the enrichment covers.'],
    ],
    verdictWhy: 'It is a true positive because unauthorised software really did install persistence, by a user overriding Gatekeeper, and it changed browser settings without consent. The rule matched real behaviour, so it is not a false positive, and "only adware" does not make it benign: that label needs authorisation, and nobody approved this. A LaunchAgent created by an IT-deployed application with a proper Developer ID signature would be the benign version of this alert.',
    severityWhy: 'Low because everything observed is nuisance-level: search settings hijacked and HTTPS to the adware\'s own search host, with no credential file access, no other processes and no other persistence. It is not informational because it is a real, unapproved compromise that needs cleanup. Any sign of credential access, a second payload, or the same installer on several Macs would make it medium.',
    whyNot: {
      'T1543.004': 'A Launch Daemon is the system-level sibling: a plist under /Library/LaunchDaemons that runs as root at boot with nobody logged in. Installing one needs administrator rights. This plist is in the user\'s Library and runs as the user, which is the Launch Agent sub-technique.',
      'T1176.001': 'Browser Extensions is persistence through an add-on installed inside the browser. The search engine setting was changed, which makes this tempting, but no extension is reported. The thing that persists is a helper program started by launchd.',
      'T1053.003': 'Cron is time-based scheduling through a crontab, and StartInterval does look like a schedule. But the mechanism is launchd reading a LaunchAgent plist, not cron, and no crontab was touched. Name the mechanism you can see.',
    },
    trap: 'Dismissing it because it is "just adware", or because the user volunteered an innocent reason. The reason explains how it happened, not whether it is authorised. The other direction is also common: seeing the word Persistence and a Gatekeeper override and rating it high, when the observed behaviour supports low.',
    pivots: [
      'EDR timeline on DEN-LT-1093 from 15:26:52 onward for everything the Install process and SearchGenieHelper wrote or launched: other plists in LaunchAgents or LaunchDaemons, browser extensions or configuration profiles would mean the cleanup list is longer and the rating should go up.',
      'Fleet search across Kestrel Macs for com.searchgenie.updater.plist, a .searchgenie folder, or connections to search.searchgenie.example.com. More than one machine suggests a shared download source worth blocking.',
      'Browser download history on DEN-LT-1093 for where the VideoPlayerPro disk image came from, so the site can be blocked and you know whether it was a search ad or a link someone sent.',
    ],
    habit: 'Set the verdict by whether it was authorised and the severity by what it was seen doing, and keep the two questions apart.',
  },
};
