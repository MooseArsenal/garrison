import type { Coach } from '../coach';

// Senior-analyst coaching notes for the core alerts, keyed by alert id.
export const COACH_CORE: Record<string, Coach> = {
  'td-01': {
    frame: 'Process-creation rules that watch what Office applications launch are some of the most useful detections a SOC owns, and they still fire on add-ins and odd business macros now and then. The process names alone will not settle it. Read the chain from the document to the child process, then work out what the child was actually told to do, including the part somebody took the trouble to encode.',
    ask: [
      'Start with ParentImage and ParentCommandLine: what was opened, where did it come from, and should that program ever start a shell?',
      'What do the switches in CommandLine before the long blob each do, and why would somebody want all three together?',
      'The blob after -enc is not encrypted, only encoded. What does it say once you decode it?',
      'What does the enrichment tell you happened two seconds after this process started?',
    ],
    read: [
      ['ParentImage', 'WINWORD.EXE is a document editor. Its normal children are things like splwow64 for printing or another Office process. A script interpreter as a direct child of Word means code inside a document started it.'],
      ['ParentCommandLine', 'This gives you the document for free: a .docm, which is the macro-enabled Word format, opened from Downloads. Downloads means it arrived from a browser or a mail client, so there is a delivery trail to follow backwards.'],
      ['CommandLine', '-nop skips the user profile, -w hidden hides the window, -enc takes a Base64 string of UTF-16LE text. Each has legitimate uses; together they mean the author did not want the user or a casual log reader to see the command. Decoded, this one downloads a script from 203.0.113.80 and runs it in memory with IEX, so nothing is written to disk for antivirus to scan.'],
      ['IntegrityLevel', 'Medium is a standard, non-elevated user token. The code is running as jmorales with her access to mail, shares and saved sessions, but it does not have administrator rights on the laptop yet.'],
    ],
    verdictWhy: 'The rule looks for Office spawning PowerShell and that is exactly what happened, with a hidden, encoded download cradle pointed at a raw IP. Nobody authorised that, so it is a true positive and not a benign one. It would only be a false positive if the rule had matched something that was not really Word launching PowerShell. Had the child been a signed internal add-in calling a known internal host with a readable command line, you would be checking for an owner and a benign true positive instead.',
    severityWhy: 'High because the code ran and the Sysmon network event shows the connection to 203.0.113.80 was made, so assume the second stage arrived. It stays below critical because it is one user laptop at medium integrity with no sign yet of credential theft or movement to other hosts. Evidence of either, or the same thing on a server or an admin workstation, takes it to critical. A blocked connection with nothing downloaded would bring it down to medium.',
    whyNot: {
      'T1218.011': 'Rundll32 is about proxying execution through rundll32.exe loading a DLL. There is no rundll32 in this chain: the interpreter that ran the attacker\'s code is powershell.exe, and you map to the binary you see.',
      'T1053.005': 'A scheduled task is a persistence and execution mechanism created through Task Scheduler. Nothing here creates a task. The downloaded script may well do that next, but you map what the event shows, not what you expect to follow.',
      'T1547.001': 'Run keys and the Startup folder are logon persistence. This event is a one-off process launch from a macro with no registry write and no file dropped into Startup. Persistence may come later in the chain; it is not what fired.',
    },
    trap: 'Treating the Base64 as unreadable and judging the alert on "PowerShell ran" alone, or the opposite, spending ten minutes decoding while the host stays online. Decoding takes seconds and gives you the IP to block, but Word spawning hidden encoded PowerShell is already enough to contain first.',
    pivots: [
      'EDR process tree on DEN-LT-1041 after 08:41:07: children of this powershell.exe, new files, and any further connections. A second-stage process or a new persistence entry changes the scope from one execution to an established foothold.',
      'Proxy and firewall logs for any other internal host talking to 203.0.113.80. Another source means another person opened the document.',
      'Email gateway search for Remittance_0915.docm by name and hash: who else received it, and who sent it. Every other recipient is a host to check.',
    ],
    habit: 'Never leave an encoded command undecoded: the blob is the attacker telling you exactly what they did.',
  },

  'td-02': {
    frame: 'Process-access alerts on LSASS are noisy by nature, because security products, management agents and parts of Windows itself open handles to that process all day. A good rule filters the known callers, and your job is to check what is left. Three things decide it: who is asking, what rights they asked for, and where the calling code lives.',
    ask: [
      'Read SourceImage one character at a time, then look at its folder: is that the program it appears to be?',
      'GrantedAccess is a bitmask of rights. What do the bits in this value allow the caller to do to the target process?',
      'What does an UNKNOWN entry at the end of a CallTrace tell you about where the calling code is running from?',
      'How long has this file been on the host according to the enrichment, and does anyone vouch for it?',
    ],
    read: [
      ['SourceImage', 'The real binary is svchost.exe in System32. This is svch0st.exe with a zero, sitting in C:\\Users\\Public, a folder any user can write to. A system-sounding name in a user-writable path is a disguise, not a system file.'],
      ['TargetImage', 'lsass.exe holds the credential material for everyone logged on to the machine: NTLM hashes, Kerberos tickets and sometimes more. That is why access to it gets its own detection.'],
      ['GrantedAccess', '0x1010 is PROCESS_VM_READ (0x0010) plus PROCESS_QUERY_LIMITED_INFORMATION (0x1000): permission to read the memory of the target. Reading LSASS memory is the whole point of a credential dumper, and this exact mask is the one Mimikatz-style tools are known for requesting.'],
      ['CallTrace', 'The trace lists the modules the call passed through. ntdll and KERNELBASE are normal. UNKNOWN means the originating code is in memory that is not backed by any file on disk, which is what injected or reflectively loaded code looks like.'],
      ['Signed', 'Unsigned alone proves little, plenty of in-house tools are unsigned. Combined with the name and path it removes the last innocent explanation: Microsoft signs every real svchost.'],
    ],
    verdictWhy: 'An unsigned impostor binary, twenty minutes old, asked for memory-read access to LSASS. That is the behaviour the rule exists to catch and nobody authorised it: true positive. The nearest wrong call is a false positive on the grounds that "lots of things touch LSASS". That is true of signed security agents in Program Files, and if SourceImage had been the EDR sensor or a known backup agent with a matching hash you would be closing it. Nothing here is on that list.',
    severityWhy: 'Critical because the read is not an attempt, the access was granted, so every credential cached on DEN-LT-1060 has to be treated as stolen and usable elsewhere right now. Credential theft is the step before lateral movement, which makes the blast radius the whole domain and not one laptop. It would only come down to high if the EDR showed the handle was denied or the process was killed before it could read.',
    whyNot: {
      'T1055': 'Process injection means writing code into another process and making it run, which needs write and thread-creation rights on the target. The mask here is read-only. The UNKNOWN frame hints that the dumper itself may have been loaded oddly, but what the alert observed is a read of LSASS.',
      'T1036.005': 'The fake svchost name is real masquerading and belongs in your notes as a supporting technique. It is not what the detection fired on: this rule triggers on the handle to LSASS, and would have fired whatever the file was called.',
      'T1555': 'Credentials from Password Stores covers things like browser password databases, Windows Credential Manager and keychains. LSASS process memory is operating-system credential material and has its own technique.',
    },
    trap: 'Looking at the SourceUser, seeing an ordinary employee and scoping the incident to that one account. The account that ran the dumper tells you whose session was hijacked. The accounts at risk are everyone who has logged on to that laptop, including any helpdesk or admin account that ever connected to it.',
    pivots: [
      'On DEN-LT-1060, list every account with a logon session or cached credential (4624 history for the host). Any privileged account in that list needs a reset before anything else.',
      'Search authentication logs for those accounts logging on to other hosts after 02:17:44, especially type 3 and type 10 logons from DEN-LT-1060. A hit means lateral movement has started.',
      'EDR file and process history for C:\\Users\\Public\\svch0st.exe from 01:58: what wrote it and what launched it. That gives you the initial access path and the hash to hunt for on every other host.',
    ],
    habit: 'On any process-access alert read three things in order: who asked, what rights were granted, and whether the calling code is backed by a file.',
  },

  'td-03': {
    frame: 'Shadow copy deletion is a short list problem: backup software, disk clean-up scripts and a few administrators do it on purpose, and so does one very unwelcome category of software. The command line will look identical in every case. What you have to settle is what started it, and whether anyone who owns backups for this server expected it.',
    ask: [
      'Follow parent and grandparent upwards: what program is at the top of this chain, and where does it live on disk?',
      'Look at also_seen. What do those other commands have in common with the first one?',
      'Which account ran this, and what does that account normally do on this server?',
      'What do the change calendar and the backup job enrichment say about whether this was expected tonight?',
    ],
    read: [
      ['command_line', 'vssadmin delete shadows /all /quiet removes every Volume Shadow Copy on the machine without prompting. Shadow copies are what "Previous Versions" and many quick restores rely on. /all plus /quiet means nobody was meant to be asked.'],
      ['parent', 'cmd.exe /c wrapping a program called update.exe with a -run switch. Backup products call VSS through their own signed agents and services, they do not shell out from a generically named binary.'],
      ['grandparent', 'C:\\ProgramData is writable without much privilege and is a favourite staging folder. A folder called upd holding update.exe is a name chosen to be ignored. This is the thing to collect and hash.'],
      ['also_seen', 'wmic shadowcopy delete does the same job a second way, in case the first was blocked. bcdedit with recoveryenabled No turns off the Windows recovery environment at boot. Three different recovery mechanisms attacked in a row is a checklist, not housekeeping.'],
      ['user', 'svc_backup has rights over backups by design, which is exactly why it is valuable to steal. A privileged service account running from an unknown binary means the account is compromised, not that the activity is sanctioned.'],
    ],
    verdictWhy: 'Recovery was deliberately disabled three ways by an unknown binary, with no change scheduled, and the backup platform confirms its own job finished at 01:00 without touching VSS. That is a true positive. The tempting alternative is a benign true positive because the account is the backup account. It would only be that if the parent were the backup agent itself or there were a change record for storage clean-up on DEN-FS01.',
    severityWhy: 'Critical: this is the main file server, the account is privileged, and removing recovery options is what immediately precedes encryption, so the clock is in minutes. Nothing was blocked. The same commands on a single user workstation with no service account involved would be high, because the blast radius would be one machine.',
    whyNot: {
      'T1486': 'Data Encrypted for Impact is the encryption itself. It is very likely the next step and you should go and look for it, but this detection observed recovery being disabled, not files being encrypted.',
      'T1485': 'Data Destruction is wiping or overwriting the organisation\'s data to make it unavailable. Shadow copies are a recovery mechanism, and deleting them to prevent a restore has its own, more precise technique.',
      'T1685': 'Disable or Modify Tools is about impairing defensive tooling such as antivirus, EDR or logging. Shadow copies and boot recovery are not security tools, they are recovery features, so the impact technique fits and this one does not.',
    },
    trap: 'Reading "svc_backup" and "shadow copies" together and concluding that backups are doing backup things. The account name is the reason attackers chose it. Check the process chain and the backup job record before you let the user field reassure you.',
    pivots: [
      'File activity on DEN-FS01 shares from 03:02 onwards: mass renames, new extensions, or ransom note files. Any of those means encryption has started and the incident scope is every mapped share.',
      'Authentication logs for svc_backup in the last 24 hours across all hosts: where did it log on from before DEN-FS01, and where else has it been used. Each extra host is another machine to contain.',
      'EDR search across the estate for C:\\ProgramData\\upd\\update.exe by path and hash. Finding it staged on other servers tells you how wide the deployment is before it detonates.',
    ],
    habit: 'When a privileged account does something destructive, ask what launched it before you ask who it was.',
  },

  'td-04': {
    frame: 'Task-creation events are high volume: installers, updaters and management agents register tasks constantly, and most rules on this event need heavy filtering. Triage comes down to three reads. Who created the task, what it will run, and whether the name and location are honest about what it is.',
    ask: [
      'Who is SubjectUserName, and is creating tasks under the Microsoft folder part of that person\'s job?',
      'Read Arguments in full: what will this task do each time it fires, and where does the code come from?',
      'Look at Triggers: how often will this run, and what would it take to stop it coming back?',
      'What does the enrichment say about whether a task with this name belongs on a Windows machine?',
    ],
    read: [
      ['SubjectUserName', 'This is the account that registered the task. sturner is an HR Business Partner. Whatever created the task was running in her session, which usually means something she ran or something running as her, not a deliberate act by her.'],
      ['TaskName', 'The \\Microsoft\\Windows\\ folder holds hundreds of real built-in tasks, so one more is easy to miss in the Task Scheduler tree. Placing a task there under a bland name is camouflage, and the enrichment confirms Microsoft ships nothing called SyncCheck.'],
      ['Triggers', 'A logon trigger for any user plus a repeat every 15 minutes (PT15M is an ISO 8601 duration). That is persistence with a retry loop: reboot the machine or kill the process and it is back within a quarter of an hour.'],
      ['RunLevel', 'HighestAvailable asks for the most privileged token the user can have. For a standard user that changes nothing; if the user is a local administrator the task runs elevated without a UAC prompt. Check which she is, because it decides how deep the cleanup goes.'],
      ['Arguments', 'irm is Invoke-RestMethod and iex is Invoke-Expression: fetch whatever text the URL returns and execute it, in a hidden window. The payload lives on the server, so the attacker can change what runs at any time and nothing useful is stored on disk.'],
    ],
    verdictWhy: 'A task disguised as a Windows component, created from an HR user\'s session, that pulls and runs remote code every 15 minutes from a domain with no relationship to Kestrel. The rule hunts for exactly this, and no one authorised it: true positive. A benign true positive would need an owner, for example an IT deployment account as the creator and an internal script path. A real Microsoft task with a readable local action would have made it a false positive.',
    severityWhy: 'High because persistence is in place and, with a 15 minute repeat, you should assume remote code has already run at least once. It is held below critical by scope: one HR laptop, no evidence yet of privilege or spread. If the task is running elevated, or the same task name appears on other hosts, it goes up. If the domain had been blocked from the start so no payload was ever fetched, medium would be fair.',
    whyNot: {
      'T1547.001': 'Run keys and the Startup folder are also logon persistence, which is why this is tempting. The mechanism matters: this is a Task Scheduler object reported by Event 4698, not a registry value or a file in Startup, and you clean it up differently.',
      'T1543.003': 'A Windows service is created through the Service Control Manager and shows up as a service-install event with an image path and a service account. Nothing here touches services.',
      'T1136.001': 'Create Account: Local Account means a new local user was added to the machine. No account was created here; an existing user context registered a task.',
    },
    trap: 'Deleting the task and closing the ticket. The task is the footprint, not the intruder: something ran in sturner\'s session at 10:22 to create it, and until you find that process the same thing can simply create the task again.',
    pivots: [
      'Process creation on DEN-LT-1050 in the minutes before 10:22:51: look for schtasks.exe, PowerShell Register-ScheduledTask or a script host, and what its parent was. That is the initial execution you are missing.',
      'Proxy and DNS logs for cdn-sync.example.net from any host. DEN-LT-1050 hits every 15 minutes confirm the task is live; a second host means the same lure worked elsewhere.',
      'Search 4698 events fleet-wide for the task name SyncCheck or the same Arguments string. More than one host turns a single infection into a campaign.',
    ],
    habit: 'For any persistence alert, find the process that planted it: removing the persistence without the planter fixes nothing.',
  },

  'td-05': {
    frame: 'Service-install alerts for remote administration tools are a daily event anywhere administrators manage servers by hand, and the same tool is a standard way for an intruder to move between machines. The log looks the same either way. The question is not what happened, it is whether you can prove who did it and that they were supposed to.',
    ask: [
      'What does a service called PSEXESVC appearing on a server tell you about what just happened to it from the network?',
      'Look at the Related 4624: which account, which logon type, and which machine did it come from?',
      'What exactly does the change record in the enrichment cover: which server, which hours, which person?',
      'Do all of those line up with the event time, or are you filling a gap with an assumption?',
    ],
    read: [
      ['ServiceName', 'PSEXESVC is the default name of the helper service PsExec installs on the target. It is a default, not a guarantee: the tool lets the caller rename it, so the absence of this name elsewhere never proves PsExec was not used.'],
      ['ImagePath', 'PsExec copies its service binary to the ADMIN$ share, which is the Windows directory, and starts it from there. That path is normal for the tool. It also tells you the caller had administrative rights on the server over SMB.'],
      ['AccountName', 'LocalSystem is how the PsExec service always runs, so this is not an escalation finding in itself. It does mean whoever drove it could run anything on the server with full rights.'],
      ['StartType', 'Demand start means the service is started when asked and does not come back at boot. PsExec removes it when the session ends. A service like this set to auto start would be a different conversation about persistence.'],
      ['Related 4624', 'Logon Type 3 is a network logon, the kind SMB produces, and it names both the account and the source. KESTREL\\mreyes from DEN-LT-1021 is the pair you have to match against the change record. An admin account from an unexpected workstation would be the red flag.'],
    ],
    verdictWhy: 'PsExec really installed a service and ran commands remotely, so the rule was right and this is not a false positive. It is benign because you can prove authorisation: approved change CHG-2318 names this server, a 19:00 to 21:00 window and M. Reyes, and the event at 19:06 comes from mreyes on the expected laptop. Take away any one of those, a different source host, a time outside the window, or no ticket, and the same event is a true positive for lateral movement.',
    severityWhy: 'Informational: authorised maintenance inside its window, by the named owner, with nothing odd around the logon. The asset is an important file server, which is why you verify carefully, but asset value does not raise the severity of approved work. If the ticket could not be confirmed the starting point would be high, because of that same asset value.',
    whyNot: {
      'T1053.005': 'A scheduled task is another way to run something remotely, but it would show as a task-creation event from Task Scheduler. What you have is a service installed through the Service Control Manager.',
      'T1547.001': 'Run keys and the Startup folder give persistence at logon. This is a demand-start service that exists only for the length of the remote session, and nothing was written to a Run key.',
      'T1047': 'WMI is a different remote-execution route. It leaves no installed service: you would see the WMI provider host starting the command on the target. The PSEXESVC service is the signature of PsExec specifically.',
    },
    trap: 'Closing it because "mreyes is a sysadmin, that is what sysadmins do". Admin accounts are what intruders steal, so the job title proves nothing. The other half of the trap is escalating a ticketed change at 19:06 and teaching the server team to ignore the SOC. Match the ticket, then close.',
    pivots: [
      'Open CHG-2318 itself and confirm the server, window and owner, then confirm with the change owner if anything is vague. A ticket for a different server or a window that ended earlier flips the verdict.',
      'Process creation on DEN-FS01 between 19:00 and 21:00 under the mreyes logon session: patching commands fit the change, while account creation, credential tools or archive utilities do not.',
      'Logon history on DEN-LT-1021 around 19:00: an interactive session by mreyes on his own laptop is expected. A remote logon into that laptop just beforehand would suggest someone else is driving his account.',
    ],
    habit: 'Authorisation is something you look up, not something you infer from a job title.',
  },

  'td-06': {
    frame: 'Custom detections built on a tool name and a switch are cheap to write and fire far more often than the thing they were written for. Diagnostic tools in particular are used by administrators and intruders with identical command lines. Before you judge the activity, work out what the rule was trying to catch, then check whether this event is actually an instance of it.',
    ask: [
      'What does the alert title say this detection is meant to find, in one sentence?',
      'Now read rule_logic: does the rule actually test for that, or for something broader?',
      'Which process did this command act on, according to command_line and target_pid?',
      'What does the ticket in the enrichment ask for, and does the output file name match it?',
    ],
    read: [
      ['process', 'ProcDump is a Sysinternals diagnostic tool for capturing process memory, run here from an admin tools folder. It is dual use: the same binary that helps a vendor debug a hang can write LSASS memory to disk. The tool never tells you which.'],
      ['command_line', '-ma asks for a full dump of all process memory. The next argument is the target, PID 4128, and the last is the output file. Always read the target argument; it is the difference between debugging and credential theft.'],
      ['target_pid', 'PID 4128 is w3wp.exe, the IIS worker process, for the KestrelERP application pool. That is the web application the ticket says is hanging. It is not lsass.exe, so no operating-system credentials were dumped.'],
      ['rule_logic', 'The rule checks the process name and the presence of -ma and nothing else. It never looks at the target process, so it will fire on every full dump of anything. That gap, not the admin, is what needs fixing.'],
    ],
    verdictWhy: 'The detection exists to catch LSASS being dumped. LSASS was never touched: the target was the ERP worker process. The behaviour the rule hunts for did not happen, which makes it a false positive. The near miss is benign true positive, because there is a ticket and an admin. That label would be right only if mreyes had dumped LSASS itself with documented approval. Here the ticket explains the activity, but the reason for the verdict is the target.',
    severityWhy: 'Informational, because there is no security event at all: a vendor-requested dump of an application process by the engineer assigned to the incident. Nothing raises it unless the target changes. The same command against the LSASS PID would start at high even with an admin account, and critical without an explanation.',
    whyNot: {
      'T1055': 'Process injection writes code into another process and runs it there. ProcDump only reads the memory of the target and writes a file. Nothing was inserted into w3wp.exe.',
      'T1505.003': 'A web shell is a script planted on a web server, and it typically appears as w3wp.exe spawning shells or other tools. Here w3wp.exe is the thing being examined, not the parent of anything, so the IIS connection is a coincidence.',
      'T1555': 'Credentials from Password Stores is about browsers, credential managers and similar vaults. The rule is not looking for that, and a dump of an IIS worker process is not a password store.',
    },
    trap: 'Reading the title, seeing "credential dumping" and "procdump" and escalating without checking the PID. The second version of the trap is calling it a benign true positive because a ticket exists. The label decides the fix: this one goes to detection engineering as a rule logic change, not onto an exception list for mreyes.',
    pivots: [
      'EDR process list on DEN-APP01 to confirm that PID 4128 was w3wp.exe at 14:35:20 and that the lsass.exe PID is different. If 4128 were LSASS, everything above is void and this is an incident.',
      'Search DEN-APP01 for any other procdump64.exe runs today by any user. A second run against a different PID, outside what INC-77120 asks for, would need its own answer.',
      'Check where D:\\dumps\\w3wp_erp_hang.dmp goes next. A full dump of an ERP worker can contain business data held in memory, so it should travel to the vendor by the approved transfer route.',
    ],
    habit: 'Read the target of the action, not the name of the tool, and check the rule logic against the rule title.',
  },

  'td-07': {
    frame: 'Registry autostart alerts are busy: every updater, chat client and sync tool writes itself into a Run key at some point. The key itself is rarely the story. What you want to know is which process wrote the value, what the value points to, and whether the name on it matches the thing behind it.',
    ask: [
      'Which program wrote this registry value, and is that a program you expect to be installing software?',
      'Read the file name in ProcessCommandLine all the way to the final extension: what kind of file is it really?',
      'TargetObject gives the value a familiar name. Does the path in Details look like where that product actually lives?',
      'What does the enrichment say about the file the value points to?',
    ],
    read: [
      ['Image', 'wscript.exe is the Windows Script Host, which runs .js and .vbs files with the full rights of the user when they are double-clicked. Real installers do not use wscript from a Downloads folder to register themselves.'],
      ['ProcessCommandLine', 'Invoice_8812.pdf.js is a JScript file. Windows hides known extensions by default, so the user saw "Invoice_8812.pdf" and double-clicked it. The path under Downloads tells you it came in through the browser or mail.'],
      ['TargetObject', 'HKCU\\...\\CurrentVersion\\Run runs each value when this user logs on. It is under HKCU, so no administrator rights were needed to write it and it only fires for jwebb. The value name OneDriveUpdate is chosen to be skimmed past.'],
      ['Details', 'This is what will actually run: odupd.exe in a folder called odu under AppData\\Roaming. OneDrive runs from its own install folder with signed Microsoft binaries. A two-minute-old unsigned executable in a made-up folder is the payload.'],
    ],
    verdictWhy: 'A script disguised as a PDF wrote a logon autostart pointing at an unsigned binary it had just dropped, under a name borrowed from OneDrive. That is unauthorised persistence, so a true positive. A false positive would need the rule to have misread the event. A benign true positive would need the writer to be a signed installer for software the user is allowed to have, with the value pointing into that product\'s real folder.',
    severityWhy: 'High: the script already ran, the payload is on disk and it will start at every logon, so this is an established foothold and not an attempt. It is one user laptop with user-level rights and no evidence yet of spread, which keeps it from critical. Confirmed command-and-control traffic plus credential access would raise it. If the EDR had quarantined odupd.exe on write, medium.',
    whyNot: {
      'T1053.005': 'Scheduled tasks are another common way to persist, but they are created through Task Scheduler and logged as task creation. This event is a registry value being set under a Run key.',
      'T1546.003': 'WMI event subscription persistence registers a filter and a consumer inside the WMI repository and needs administrator rights. A plain HKCU Run value is much simpler and is what you see here.',
      'T1543.003': 'A Windows service lives under HKLM\\SYSTEM\\CurrentControlSet\\Services and needs administrator rights to create. This value is in the user hive and starts at logon, not at boot.',
    },
    trap: 'Being reassured by the value name. "OneDriveUpdate" sounds like something that should be in a Run key, and a tired analyst reads TargetObject and stops. The name is free text chosen by whoever wrote it. The Details field and the writing process are the evidence.',
    pivots: [
      'EDR process tree on DEN-LT-1070 from 11:47: did wscript.exe or anything else already start odupd.exe, and what did it connect to. An outbound connection means the implant is live now, not waiting for the next logon.',
      'Hash odupd.exe and Invoice_8812.pdf.js and search every host and mailbox for them. A second copy means the same lure reached other people.',
      'Browser download history and mail on DEN-LT-1070 just before 11:47 to find how the .js file arrived. A mail attachment or link gives you a sender and a recipient list to chase.',
    ],
    habit: 'In an autostart alert, trust the path in the data and the process that wrote it, never the value name.',
  },

  'td-08': {
    frame: 'PowerShell download rules are among the loudest detections you will own, because software deployment, monitoring agents and attackers all fetch files the same way. The script content will not separate them. Read the surroundings instead: what launched it, who signed it, where it reached, and whether anyone scheduled it.',
    ask: [
      'What is the parent process, and what is that program\'s job on a managed Windows machine?',
      'Compare this command_line with one you would worry about: what is being run, from where, and under which execution policy?',
      'Where does the URL in script_block point, and who controls that server?',
      'Does the enrichment show a planned activity that would produce exactly this event on exactly this host?',
    ],
    read: [
      ['parent', 'CcmExec.exe is the Configuration Manager client service. It is the agent IT uses to install software, and it runs deployment scripts as children. Compare that with Word or a browser as the parent of the same script.'],
      ['user', 'SYSTEM looks alarming, but management agents run as SYSTEM so they can install software for any user. It fits the parent. SYSTEM with an Office parent or an unknown binary would be very different.'],
      ['command_line', 'A script file run by path with -ExecutionPolicy AllSigned, from ccmcache, the folder where the Configuration Manager client stores downloaded deployment content. Nothing hidden, nothing encoded. AllSigned means PowerShell refuses any script without a trusted signature.'],
      ['script_block', 'DownloadFile over HTTPS from swrepo.kestrel.local, an internal host, saving an MSI. It is the same .NET class an attacker would use, which is why the rule fired, but the destination is the company\'s own software repository.'],
      ['script_signer', 'Signed by the Kestrel IT code-signing certificate. A signature ties the script to whoever holds that key and proves it has not been altered since. It is strong evidence here because it agrees with the parent and the deployment record.'],
    ],
    verdictWhy: 'The rule looks for PowerShell using Net.WebClient to download, and that happened, so it is not a false positive. It is benign because every piece of context is accounted for: launched by the management agent, signed by IT, fetching from the internal repository, during a scheduled deployment to a collection this host belongs to. Change one of them, an external URL, a missing signature, or a parent that is not the management agent, and you would be treating it as a true positive.',
    severityWhy: 'Informational: scheduled, signed software deployment with nothing left unexplained. Running as SYSTEM does not raise it, because that is how the deployment agent always works. There is no in-between here: if the deployment record did not exist, a SYSTEM-level download cradle would start at high.',
    whyNot: {
      'T1105': 'Ingress Tool Transfer is an adversary bringing tools into the environment from a system they control. A file is being downloaded here, which is why it tempts, but the rule is written on the PowerShell behaviour and the source is the internal repository.',
      'T1027': 'Obfuscation means hiding the content: encoding, packing, string tricks. This is a readable script run by path with a plain-text script block and a signature. Nothing is concealed.',
      'T1218.010': 'Regsvr32 proxy execution needs regsvr32.exe loading a scriptlet or DLL. That binary does not appear anywhere in this event.',
    },
    trap: 'Pattern-matching on "download cradle as SYSTEM" and escalating, because it looks like the macro dropper from another alert. The opposite trap is just as real: closing on one comforting detail such as the ccmcache path. A path is something an intruder can copy. Parent, signer, destination and schedule agreeing with each other is what earns the close.',
    pivots: [
      'Configuration Manager console or its logs for the deployment "SOLIDWORKS plugin 2.4": confirm DEN-WS-2011 received it in the 06:00 window. No matching deployment record would reopen the whole question.',
      'Search the same rule for other hosts between 06:00 and 07:00. The rest of the CAD Users collection firing with the same script and signer confirms a deployment; one lone host would not.',
      'Verify the signature on Install-CADPlugin.ps1 validates and chains to the Kestrel IT code-signing certificate. An invalid or different signer means the script is not what the deployment shipped.',
    ],
    habit: 'When the behaviour is ambiguous, check parent, signer, destination and schedule, and close only when all four agree.',
  },

  'td-09': {
    frame: 'Windows ships with plenty of built-in tools that can fetch a file from the network, and rules watching for that are worth having because legitimate use of this particular one is rare. They still trip on the occasional admin script. Read the switches to see what the tool was asked to do, then look at what started it and what landed on disk.',
    ask: [
      'What is certutil.exe for, and does anything in this CommandLine have to do with certificates?',
      'Compare the file name in the URL with the file name it is saved as: what changed, and why would someone do that?',
      'What launched this command, and where was that script sitting?',
      'What does the file-creation enrichment tell you about what actually arrived?',
    ],
    read: [
      ['Image', 'certutil.exe is the Windows certificate services utility. It is signed by Microsoft and present on every machine, which is exactly why it gets borrowed: it can also fetch URLs and decode files, and it rarely stands out in a process list.'],
      ['CommandLine', '-urlcache with -f and a URL makes certutil download that URL to the file named at the end. So this fetches p.txt from 198.51.100.17 over plain HTTP and writes it as p.exe in C:\\ProgramData. The rename from .txt to .exe is there to get past filters that block executable downloads by extension.'],
      ['ParentCommandLine', 'cmd.exe running x7.bat out of the user\'s Temp folder. Admin scripts live in managed locations with meaningful names. A random-named batch file in Temp is a stage dropped by something earlier, so this event is the middle of a chain.'],
      ['User', 'mjohnson is a regular user on a plant-floor workstation, not an administrator building certificates. There is no role-based reason for this account to run certutil at all.'],
    ],
    verdictWhy: 'A certificate tool was used to pull an executable from a raw IP, renamed on arrival, by a batch file in Temp. Sysmon confirms an unsigned Windows executable landed. That is the behaviour the rule exists for and nobody sanctioned it: true positive. For a benign true positive you would need an owner, say an IT script fetching from an internal server under a change. A false positive would be certutil doing real certificate work that happened to match the pattern.',
    severityWhy: 'High because the transfer succeeded: there is an attacker-supplied executable on disk and a script already running on the host to launch it. It sits below critical because this event shows no execution of p.exe yet and scope is one workstation. Evidence that p.exe ran, or that this plant workstation can reach production systems, pushes it up. A download blocked at the proxy with no file created would be medium.',
    whyNot: {
      'T1140': 'Deobfuscate/Decode is the other common certutil abuse: -decode on a Base64 file that is already on disk. The switches here are -urlcache -f with a URL, which is a download. Same binary, different technique, and the switches tell you which.',
      'T1218.010': 'Regsvr32 is a different signed binary used to proxy execution of scriptlets and DLLs. It does not appear in this event; certutil here is transferring a file, not executing one.',
      'T1027': 'Calling an executable p.txt on the server is a thin disguise, so obfuscation is a fair supporting note. It is not what the detection saw: the rule fired on a tool being brought onto the host.',
    },
    trap: 'Stopping at "certutil is a signed Microsoft binary" and treating the alert as low value, or mapping it by the tool name without reading the switches. Signed tells you who made the tool, not who is using it. And certutil maps to different techniques depending on the arguments.',
    pivots: [
      'Process creation on WIC-WS-3002 after 13:15:40 for C:\\ProgramData\\p.exe. If it ran, collect its children and network connections; you are now dealing with execution, not just delivery.',
      'File-creation and process history for x7.bat in mjohnson\'s Temp folder: what wrote it. A browser, a mail client, an Office document or removable media each point to a different entry route.',
      'Proxy and firewall logs for 198.51.100.17 from every host, plant network included. Any other client means the same first stage is running elsewhere.',
    ],
    habit: 'With a built-in tool, the switches are the evidence: read what it was asked to do, not what it is called.',
  },

  'td-10': {
    frame: 'An audit log being cleared is a single unambiguous event, and unlike most detections it has almost no routine cause on a production server. That does not finish the triage. The event tells you a log was wiped; you need to know whose session did it, how that session got onto the box, and what the wipe was meant to cover.',
    ask: [
      'Which account cleared the log, and what kind of account is it supposed to be?',
      'Look at the Preceding 4624: what does that logon type number mean, and is it one this account should ever produce?',
      'Where did that logon come from, and whose machine is that according to the enrichment?',
      'How much time passed between the logon and the clear, and where could you still find what happened in between?',
    ],
    read: [
      ['EventID', '1102 is written to the Security log itself at the moment it is cleared, so it survives as the first entry of the new log. It records who did it. It is logged no matter what the audit policy says, which makes it very reliable.'],
      ['SubjectUserName', 'svc_backup is a service account. Service accounts run scheduled jobs and services; they do not sit at desktops deciding to tidy up logs. A service account performing an interactive administrative action is a person using its password.'],
      ['SubjectLogonId', 'The Logon ID identifies one session. The same value appears in the 4624 that created the session and on everything done inside it, so it is how you tie this clear to the remote logon and how you pull the rest of the session from the SIEM.'],
      ['Preceding 4624', 'Logon Type 10 is RemoteInteractive: a Remote Desktop session with a full desktop. Type 3 would be a network logon and type 5 a service start, which are what a backup account normally produces. Type 10 from 10.10.20.42, an accountant\'s laptop, at 02:31 has no innocent reading.'],
    ],
    verdictWhy: 'A service account that has never used RDP opened a desktop session from a finance laptop in the middle of the night and wiped the Security log thirteen minutes later, with no ticket. That is a true positive. The only route to a benign true positive is a documented rebuild or decommission where clearing logs is a planned step by a named admin. A false positive is not really available: the event means the log was cleared.',
    severityWhy: 'High: you have a compromised privileged service account, a second compromised machine as the source, and deliberate anti-forensics on the ERP server. What holds it at high is that you do not yet know what was done in those thirteen minutes, and the SIEM still holds the forwarded events. Evidence of data theft, credential dumping or spread to more servers takes it to critical.',
    whyNot: {
      'T1685.001': 'Disable or Modify Windows Event Log is about stopping events being written in the first place: stopping the service or changing audit policy. Here logging kept working, the existing records were erased afterwards.',
      'T1685': 'The parent technique, Disable or Modify Tools, is not wrong in spirit but it is too broad. When a sub-technique describes exactly what you saw, map to the sub-technique.',
      'T1485': 'Data Destruction is an impact technique: destroying business data to hurt availability. Wiping a log to hide tracks is defence evasion. The ERP data itself was not touched by this event.',
    },
    trap: 'Thinking the evidence is gone, so there is nothing to investigate. The local log is gone. The events were forwarded to the SIEM as they were written, and the clear itself tells you which thirteen minutes to read. The second trap is investigating only the server and forgetting that the source laptop is compromised too.',
    pivots: [
      'SIEM search for DEN-APP01 between 02:31 and 02:44 filtered on Logon ID 0x3E8A21F: process creations, service installs, account changes. This is the activity the attacker tried to erase and it sets the real scope.',
      'Authentication logs for svc_backup everywhere in the last 7 days, especially any other type 10 logon. Each additional host is another server to treat as compromised.',
      'EDR and logon history on DEN-LT-1042 (10.10.20.42) before 02:31: who was logged on, and what process started the RDP client. That shows how the attacker reached the laptop.',
    ],
    habit: 'Learn the logon type numbers: the type tells you how an account arrived, and a service account arriving by desktop is never routine.',
  },

  'td-11': {
    frame: 'Volume and label-length analytics on DNS produce a steady trickle of hits, because some legitimate products really do use DNS lookups as a data transport, for example reputation checks by security software. So the statistical shape alone is not enough. Look at what the names contain, how many machines are involved, and who owns the domain on the receiving end.',
    ask: [
      'Compare the query count with unique_subdomains: what does it mean when almost no name is ever asked twice?',
      'Look at the leftmost label in sample_query. Which characters appear in it, and what does that alphabet suggest?',
      'Why would a client ask for TXT records thousands of times in half an hour?',
      'What does the enrichment say about the age of the domain and how many Kestrel hosts use it?',
    ],
    read: [
      ['query_type', 'Ordinary browsing is almost all A and AAAA lookups. TXT records hold free text and are fetched occasionally for things like mail authentication. Thousands of TXT queries from one workstation means something wants text back in the answers, which gives a two-way channel.'],
      ['unique_subdomains', '4,790 unique names out of 4,812 queries. Normal DNS repeats itself constantly because clients revisit the same sites. Near-total uniqueness means the name is the message: each query carries a different chunk of data.'],
      ['avg_label_length', 'A single DNS label can be at most 63 characters. Human-chosen hostnames are short. An average of 52 is someone packing as much as they can into each label.'],
      ['sample_query', 'The first label uses only lowercase letters and the digits 2 to 7, which is the Base32 alphabet. Base32 suits DNS because names are case-insensitive. The fixed part after it, t1.data-sync.example.net, is the zone whose name server receives everything.'],
      ['resolver', 'The workstation never talks to the outside directly. It asks the domain controller, which forwards to the authoritative server for the domain. That is why this works through a firewall that blocks the host from the internet, and why blocking has to happen at the resolver.'],
    ],
    verdictWhy: 'One workstation is sending thousands of encoded, never-repeated TXT lookups to a six-day-old domain that no other host uses. That is data moving over DNS, which is what the rule is for: true positive. The nearest alternative is a false positive caused by a product that legitimately encodes data in lookups. Those go to long-established vendor domains and you see them from many hosts at once. Either of those facts would have flipped it.',
    severityWhy: 'High: the channel is live and has been working for at least half an hour from an engineering workstation, so assume commands in or data out. It stops short of critical because it is one host and you do not yet know what was carried. Decoded content showing design data or credentials leaving, or a second host using the domain, raises it. Queries that were sinkholed from the first packet would lower it to medium.',
    whyNot: {
      'T1568.002': 'A domain generation algorithm produces many different registered-domain names so the malware can find its server, and most fail to resolve. Here the registered domain never changes; only the subdomain does, and the subdomain is carrying data.',
      'T1095': 'Non-Application Layer Protocol covers channels over things like ICMP or raw TCP and UDP sockets. DNS is an application-layer protocol and these are well-formed DNS queries passing through the normal resolver.',
      'T1046': 'Network Service Discovery is scanning for open ports and services. A burst of DNS queries can look like scanning in a volume chart, but nothing here probes hosts or ports. It is one client talking to one zone.',
    },
    trap: 'Blocking the domain and closing the alert. The DNS traffic is a symptom: a process on DEN-WS-2010 is generating it, and that process will switch to a fallback the moment the domain stops answering. The alert is network, the incident is on the endpoint.',
    pivots: [
      'EDR DNS telemetry on DEN-WS-2010 for the process issuing queries to data-sync.example.net. A script host or an unsigned binary gives you the implant to collect and hunt for elsewhere.',
      'DNS logs on DEN-DC01 for the first query ever made to data-sync.example.net and the total count since. The start time bounds the compromise; the volume bounds how much could have left.',
      'Decode a sample of the Base32 labels in order. Readable file content or host details tell you whether this is exfiltration or command traffic, and what was taken.',
    ],
    habit: 'In DNS alerts, separate the part of the name that changes from the part that stays fixed: it tells you which technique you are looking at.',
  },

  'td-12': {
    frame: 'Entropy models flag hostnames that look machine-generated, and they are some of the noisiest analytics in any SOC because a great deal of ordinary internet plumbing generates names by machine. A hit means "these names look random", nothing more. You need to decide whether the randomness is in the part of the name that matters, and whether the traffic behaves like one sick machine or like everybody.',
    ask: [
      'In sample_queries, which part of each name is random and which part stays the same every time?',
      'What does rcode tell you about whether these names exist, and what would you expect from names produced by guesswork?',
      'How many hosts are doing this, and which programs are making the requests?',
      'What does the enrichment say about who owns the parent domain?',
    ],
    read: [
      ['sample_queries', 'Read hostnames right to left. The registered domain is example.com, then cdn, and only the leftmost label is random-looking, with prefixes like img- and js-. Those are asset names with a content hash, which is how content networks do cache-busting.'],
      ['rcode', 'NOERROR on every query means every name exists. Algorithmically generated domains are mostly unregistered, so infected hosts produce long runs of NXDOMAIN with the odd success. One hundred percent success is the opposite pattern.'],
      ['src_hosts', '214 hosts in an hour. Malware outbreaks of that size are possible but they do not look this tidy. Hundreds of machines resolving the same content network is what a workforce opening the intranet looks like.'],
      ['parent_domain_age', 'Nine years. Attack infrastructure is usually days or weeks old because domains get burned and replaced. Age is not proof of innocence, but together with a known asset owner it is strong.'],
      ['requesting_process', 'Browsers only. Malware resolving generated names usually does so from its own process or an injected system process. When the requester is chrome.exe and msedge.exe across the fleet, a web page asked for these names.'],
    ],
    verdictWhy: 'The model flagged random-looking labels, but the behaviour it is hunting, malware cycling through generated domains to find its server, is not happening. These are hashed asset names under one established, company-owned content domain, all resolving, all requested by browsers. That is a false positive. It is not a benign true positive, because that would mean a real DGA was in use with permission. The flip would be random registered domains with heavy NXDOMAIN from a handful of hosts.',
    severityWhy: 'Informational: there is no security event, only a model limitation. The large host count does not push severity up here, it is evidence for the innocent explanation. Nothing in this alert has a route to a higher rating unless the parent domain turned out not to be the one the Web team owns.',
    whyNot: {
      'T1071.004': 'DNS as a command channel looks like one host sending many long unique subdomains to a single zone, often with TXT queries. Here the labels are short, the requesters are browsers on hundreds of hosts and the lookups are followed by ordinary web fetches.',
      'T1583.001': 'Acquire Infrastructure: Domains is the attacker registering domains before an operation. It happens outside your network and is not something a DNS analytic on your clients observes. The parent domain here is nine years old and belongs to the business.',
      'T1189': 'Drive-by Compromise is a user visiting a site that serves an exploit or lure. Browsers are involved, which makes it tempting, but nothing in the alert shows an exploit or a download. It shows page assets loading from the company\'s own content network.',
    },
    trap: 'Looking at the sample names, agreeing they look random, and escalating a 214-host outbreak. The scale should make you slow down, not speed up: when an alert implicates a fifth of the company, the first hypothesis to test is that the company is doing something normal.',
    pivots: [
      'Confirm with the Web team or the asset record that cdn.example.com is the content network behind the intranet and the WorkSuite portal. If nobody owns it, the alert is open again.',
      'Proxy logs for one or two of the sample hostnames: content type, referrer and response. Images and scripts referred from the intranet match the explanation; executables or no referrer would not.',
      'Check the same analytic for NXDOMAIN-heavy clusters from individual hosts in the same hour. That is what a real hit looks like, and it should not be lost in this noise.',
    ],
    habit: 'Read hostnames from right to left, and check response codes and host count before believing an entropy score.',
  },

  'td-13': {
    frame: 'Scan signatures on internal traffic fire on a schedule in most networks, because someone is paid to scan the estate. They also fire when an intruder maps the network from a foothold, and the packets look alike. The content will not separate the two. Identify what the source machine is, then check whether this scan, at this time, against these targets, is the one that was planned.',
    ask: [
      'What is the asset behind src_ip, and who owns it?',
      'What do the rate, the port list and the http_probes field tell you about the tool doing this?',
      'Does the event time fall inside a window that someone approved, and for which day of the week?',
      'Are the destination subnets the ones that tool is supposed to cover?',
    ],
    read: [
      ['src_ip', 'Always resolve the source to an asset before reading anything else. 10.10.10.70 is the scanner appliance on a server subnet, owned by the Security team. The identical alert sourced from a user laptop would be an intruder or an employee running tools they should not have.'],
      ['dest_ports', 'Ports 1 to 1024 plus 3389 (Remote Desktop), 5985 (WinRM) and 8080 is a broad service sweep, the kind a vulnerability scanner or a general port scanner performs. Someone hunting one weakness tends to sweep one or two ports across many hosts.'],
      ['flags', 'SYN only means the scanner sends the first packet of the TCP handshake and never completes the connection: a half-open scan. It is the standard fast discovery method for scanning tools, sanctioned or not, so it identifies scanning but not intent.'],
      ['rate', 'About 2,300 packets a second for 41 minutes is loud and unhidden. An intruder trying to stay unnoticed usually scans slowly. Loud does not prove authorised, but it fits an appliance doing its weekly job.'],
      ['http_probes', 'Nessus plugin markers in the HTTP requests identify the product. That matches the tool installed on the appliance, which ties the traffic to the scanner software and not merely to its IP address.'],
    ],
    verdictWhy: 'A port scan really happened, so the signature was right and this is not a false positive. It is benign because it is proven authorised: the source is the Security team\'s scanner, the probes carry that product\'s markers, and CHG-2291 approves a weekly scan on Tuesdays from 01:00 to 03:00, which covers 01:12. The same scan from a workstation, or from the scanner at a time with no change, would be a true positive.',
    severityWhy: 'Informational: planned security work, inside its window, against its normal scope. Reaching three subnets does not raise it because that is the job. A scan from the scanner outside any window would start at medium while you find out who launched it, since that appliance holds credentials for much of the estate.',
    whyNot: {
      'T1018': 'Remote System Discovery is finding out which hosts exist, with ping sweeps or directory queries. This traffic goes further and enumerates which ports and services are open on each address, which is service discovery.',
      'T1040': 'Network Sniffing is passively capturing traffic off the wire. It sends nothing and an IDS would not see it this way. This source is actively sending thousands of packets a second.',
      'T1133': 'External Remote Services is about getting in from outside through VPN, remote desktop gateways and similar. Ports like 3389 appear in the sweep, but both ends are internal and nothing logged on to anything.',
    },
    trap: 'Closing on the IP address alone, every time, forever. An authenticated scanner holds privileged credentials and is allowed to touch everything, which makes it a prime target. If it is ever compromised, a permanent "ignore 10.10.10.70" habit is the cover the intruder needs. Tie the close to the window, not just the source.',
    pivots: [
      'Scanner console job history for a scan starting about 01:00 on 2026-09-15 with these three subnets as targets. No matching job means someone or something else drove the appliance.',
      'IDS history for scan signatures from 10.10.10.70 outside Tuesday 01:00 to 03:00 in the last 30 days. Activity outside the window is not covered by CHG-2291.',
      'Logon events on the scanner appliance around 01:00 and use of svc_scanner from any other source. That account authenticating from a host that is not 10.10.10.70 would be a credential theft finding.',
    ],
    habit: 'Resolve the source IP to an asset and an owner first, then check the clock against the change window.',
  },

  'td-14': {
    frame: 'Exploit signatures on an internet-facing server fire all day, every day: the whole internet is probed continuously by automated tools. An analyst who escalates each one drowns, and one who ignores them all misses the one that worked. Triage has two separate questions here, and it helps to keep them apart: what was the sender trying to do, and what did the server do in reply.',
    ask: [
      'Decode the http_request in your head: what is %2e, and what file is the path trying to reach?',
      'What do http_status and response_bytes tell you about how the server answered?',
      'The signature names a specific product. What is DEN-WEB01 actually running, according to server_header and the enrichment?',
      'What else did this source request in the same few minutes, and what does that pattern say about how it chose its target?',
    ],
    read: [
      ['http_request', '%2e is a URL-encoded dot, so .%2e is ".." in disguise. The request tries to climb out of /cgi-bin/ up to the filesystem root and read /etc/passwd, the classic proof-of-read file on Linux. No browser or legitimate client ever sends this.'],
      ['http_status', '404 means the server found nothing at that path. A working traversal returns 200 with the file. Always read the status with the size: some applications return 200 with an error page, so the status alone can mislead in either direction.'],
      ['response_bytes', '162 bytes is the size of a stock error page. A real passwd file would be larger and would show up as a body with account lines. Small, fixed-size responses to attack requests mean the server shrugged.'],
      ['server_header', 'The CVE in the signature affects specific Apache HTTP Server versions. This server answers as nginx and the asset record says Apache is not installed, so the vulnerable code is not there to exploit.'],
      ['other_requests_same_src', '312 requests in six minutes for WordPress login, .env files and phpMyAdmin. The source has no idea what this server runs. It is working through a generic list, which is commodity scanning and not someone who studied Kestrel.'],
    ],
    verdictWhy: 'The signature looks for a path traversal exploit attempt, and a real one was sent with hostile intent. The detection was correct, so this is a true positive, even though the attack failed. A false positive would mean the rule matched something that was not an exploit attempt, such as a legitimate URL that happened to contain an encoded dot sequence. It is not a benign true positive either, unless the source had been your own penetration testers under an agreed scope.',
    severityWhy: 'Low: the target is not vulnerable, the reply was a 404 with a stock body, and the source is spraying everyone. Nothing was read and nothing changed. It is not informational because it is still hostile traffic worth a block and a check. A 200 response with file content would make it high at once; the same failed attempt as part of focused activity against Kestrel alone would be medium.',
    whyNot: {
      'T1189': 'Drive-by Compromise runs the other way: a user\'s browser visits a site and gets attacked by it. Here an outside client is attacking your server. Direction is the quickest way to tell these two apart.',
      'T1203': 'Exploitation for Client Execution is exploiting software on a user\'s machine, such as a browser or a document reader, to run code. The target here is a server-side web application, and the aim was a file read.',
      'T1505.003': 'A web shell is a script an attacker plants on a web server after getting write access, to keep control. Nothing was uploaded or written here; the single read attempt failed. Web shells come after a successful exploit.',
    },
    trap: 'Calling it a false positive because the attack did not work. False positive means the detection was wrong about what it saw. This detection was right. Mixing the two up matters: mark it as a false positive and someone may tune out a signature that would catch the same request against a server that is vulnerable.',
    pivots: [
      'Web server and WAF logs for every request from 192.0.2.211 with a 200 or 500 status or an unusual response size. Any non-error answer to one of the probe paths needs to be read by hand.',
      'Confirm from the asset inventory that nothing behind DEN-WEB01 or elsewhere in the DMZ runs Apache HTTP Server. A forgotten vulnerable host receiving the same request would be a different severity.',
      'IDS and firewall logs for 192.0.2.211 against any other Kestrel public address. Hits on other services show the breadth of the sweep and where else to check the responses.',
    ],
    habit: 'Decide the verdict from what the sender did and the severity from what the target did in reply.',
  },

  'td-15': {
    frame: 'Upload-volume alerts from the proxy fire on backups, video uploads and large file shares to customers, so most of them close quickly. What makes one matter is not the size by itself. It is the combination of what the data is, where it is going, what tool moved it, and what you know about the person. Read all four before forming a view, and think about who else needs to know before you touch anything.',
    ask: [
      'What does user_agent tell you about how this upload was performed, compared with someone dragging a file into a browser?',
      'What kind of data lives at the path in source_path_hint, and where is it being sent?',
      'Policy blocks this category of site. How did the traffic get through, according to the enrichment?',
      'What does the HR enrichment add, and how does it change who should handle the next step?',
    ],
    read: [
      ['user_agent', 'rclone is a command-line tool for syncing files to cloud storage. It has to be obtained, configured with a remote and run on purpose. That rules out an accidental drag-and-drop and tells you this was planned.'],
      ['bytes_out', '4.2 GB over 38 minutes is a bulk copy at a steady rate, not a few documents. Volume matters most when you can say what the bytes were, which is what the path hint gives you.'],
      ['source_path_hint', 'An Engineering\\Programs share on the main file server. For a manufacturer that is design and program data, the intellectual property. The destination and the data type together are what turn a volume alert into a data loss case.'],
      ['category', 'Personal Storage is a blocked category at Kestrel. The enrichment says this request went through on a subdomain the proxy had not categorised yet. So the control exists and was sidestepped, whether by luck or by looking for a gap.'],
      ['url', 'An upload API endpoint on files-share.example.org, a personal file-sharing service, not a sanctioned company tenant. Once data is in a personal account the company has no technical way to get it back.'],
    ],
    verdictWhy: 'Company engineering data left for a personal storage service against policy, moved with a purpose-built tool at night by someone who leaves in three days. That is unauthorised activity and the rule saw it correctly: true positive. The pull towards a benign true positive comes from "the user has legitimate access to those files". Access is not permission to take them out. It would be benign only with a documented, approved transfer to that destination.',
    severityWhy: 'High because the loss has already happened: the upload completed, the data is valuable, and it cannot be recalled. What keeps it at high is that it is one known user and one known destination, with no sign of a compromised system. Evidence that the data covers regulated or contract-controlled programs, or that this has been going on for weeks, would raise it. A blocked upload would have been medium.',
    whyNot: {
      'T1537': 'Transfer Data to Cloud Account is moving data from one cloud account to another inside a cloud provider, for example sharing a snapshot to an outside tenant. Here the data starts on an on-premises file server and goes out through the web proxy.',
      'T1041': 'Exfiltration Over C2 Channel means the data leaves through the same channel malware uses for command and control. There is no implant and no C2 in this alert: a sync tool posted straight to a storage service.',
      'T1048.003': 'That sub-technique is exfiltration over an unencrypted protocol that is not the command channel, such as FTP or plain HTTP. This is HTTPS to a web storage service, which has its own, more specific technique.',
    },
    trap: 'Messaging the user or their manager to ask what they were doing. It feels efficient and it can wreck the case: it tips off the subject and may break the process HR and Legal need to follow. The second trap is assuming it must be the employee. Until the endpoint confirms who launched rclone, a compromised account is still possible.',
    pivots: [
      'EDR process history on DEN-WS-2010 for rclone: when it was installed, who launched it at 22:47, interactive session or scheduled, and its configured remote. This ties the act to a person or reveals something else driving the account.',
      'File server audit logs for nfoster reading \\\\DEN-FS01\\Engineering\\Programs\\ in the last 30 days. The file list defines what was taken and whether it goes beyond her own projects.',
      'Proxy history for any files-share.example.org subdomain by nfoster and by anyone else since the resignation date. Earlier uploads extend the loss; other users expose a wider gap in the category block.',
    ],
    habit: 'On a data-loss alert, preserve evidence and bring in the insider-risk process before anyone talks to the user.',
  },

  'td-16': {
    frame: 'Beacon analytics score connections by how regular they are, and regular is common: software updaters, telemetry agents, monitoring tools and mail clients all phone home on timers. So a hit only says "something here is automated". You have to decide what the automation is, and the useful evidence is the rhythm, the size of each exchange, the identity the far end presents, and how many of your machines do the same thing.',
    ask: [
      'What do interval and the 18-hour duration tell you about whether a person is driving these connections?',
      'Look at bytes_per_session: what kind of conversation is that small and that consistent?',
      'Who vouches for the identity of the server, according to tls_cert, and how old is that identity?',
      'How many Kestrel hosts talk to this destination, and what would you expect if it were a real software update service?',
    ],
    read: [
      ['interval', '60 seconds with about 2 seconds of jitter, sustained for 18 hours including overnight. A person browsing produces bursts and gaps. A fixed timer with a little randomness added is software, and the randomness is often there specifically to look less mechanical.'],
      ['bytes_per_session', 'Roughly 540 bytes out and 220 back, every time. That is too small for content. It is the shape of a check-in: the client says "anything for me?" and the server says "no". Watch for the session where the inbound size jumps, because that is a task being delivered.'],
      ['tls_sni', 'The SNI is the hostname the client asks for in the TLS handshake, sent in clear. update.example.org is chosen to sound like routine maintenance. A name costs nothing, so it is a label to pivot on and never evidence of legitimacy.'],
      ['tls_cert', 'Self-signed means no certificate authority verified who runs this server; the operator vouched for themselves. Real vendor update services use publicly trusted certificates. Issued three days ago tells you the infrastructure is brand new.'],
      ['prevalence', 'One host out of 1,140. Legitimate software is installed on many machines, so its update endpoint is contacted by many machines. A destination only one laptop in the company has ever used is rare, and rarity is the strongest filter you have for beacon alerts.'],
    ],
    verdictWhy: 'A recruiter\'s laptop has checked in with a three-day-old, self-signed server every minute for 18 hours, with tiny uniform sessions, and no other host in the company knows that server. That is command-and-control behaviour and the analytic caught it: true positive. The nearest alternative is a false positive from a legitimate agent on a timer. A publicly trusted certificate for a known vendor and dozens of hosts doing the same would have flipped it.',
    severityWhy: 'High: an implant is running and has had a working channel for at least 18 hours, so the operator has had time to act. It is held at high by scope, one non-privileged user laptop, with no evidence in this alert of data leaving or movement to other hosts. A jump in session sizes, a second beaconing host, or credential-access alerts on DEN-LT-1051 would make it critical.',
    whyNot: {
      'T1571': 'Non-Standard Port is using a protocol on a port it does not normally use, such as HTTPS on 8443 or 4444. This is TLS on 443, the most standard port there is, which is the point: it blends in.',
      'T1102': 'Web Service means using a legitimate third-party service, like a cloud drive, a code-hosting site or a social platform, as the relay for commands. The destination here is a dedicated server with its own self-signed certificate, not a public service.',
      'T1008': 'Fallback Channels is about a second channel the malware switches to when the first fails. Only one channel is visible here and it is working. You map what you observe; a fallback may exist but nothing shows it.',
    },
    trap: 'Seeing port 443, TLS and a hostname that says "update" and filing it as normal encrypted web traffic that cannot be inspected anyway. You do not need the content. Timing, size, certificate and prevalence are all visible from outside the encryption, and they are what decide this.',
    pivots: [
      'EDR network telemetry on DEN-LT-1051 for the process connecting to 192.0.2.66:443, with its path, signer and parent. That identifies the implant and gives you a hash to sweep the fleet with.',
      'Find the first connection from DEN-LT-1051 to 192.0.2.66 or update.example.org, then review what dkim opened in the hour before it. That is the initial access and probably an email or download.',
      'Network logs for sessions to 192.0.2.66 where bytes in or out are far above the 540/220 baseline. Large inbound means tooling delivered; large outbound means data taken.',
    ],
    habit: 'For encrypted traffic, judge the metadata: rhythm, size, certificate and how many hosts share the destination.',
  },

  'td-17': {
    frame: 'Keyword-based web attack signatures match strings in a request, and strings turn up in ordinary use more often than you would think, especially on internal tools where technical staff search for technical things. A hit tells you certain words were present. You need to read the whole request and judge whether those words could work as an attack, and then see how the application responded.',
    ask: [
      'Read the full http_request: where in the request do the flagged words sit, and what is around them?',
      'What would a working injection string need to contain besides keywords?',
      'What do http_status and response_bytes suggest the application did with this request?',
      'Who sent it, from where, and what is the application on the receiving end?',
    ],
    read: [
      ['http_request', 'The q parameter decodes to "select from where example splunk query": six plain words separated by spaces. An injection has to break out of the query the application builds, which takes syntax such as a quote, a comment marker, a semicolon or UNION. Without any of that the database only ever sees a search phrase.'],
      ['http_status', '200 by itself proves nothing, since successful injections and normal pages both return 200. Read it together with the response size and compare with what the page normally returns.'],
      ['response_bytes', 'About 18 KB, noted as a normal search results page. Injection attempts tend to produce database error pages, empty results or responses of an unusual size. An ordinary page of results says the application treated the input as a search term.'],
      ['src_ip', 'An internal laptop, DEN-LT-1024, talking to the internal knowledge base. Internal sources are not automatically safe, a compromised laptop attacks from inside, but it removes the anonymous internet scanner from the picture.'],
      ['user', 'agrant is a Security Analyst. Someone whose work involves writing search queries looking up how to write one is the simplest reading of this search phrase. Role supports the conclusion here; the request content is what makes it.'],
    ],
    verdictWhy: 'The signature exists to catch SQL injection against a web application. No injection was attempted: the words have no syntax that could alter a query, and the application returned a normal results page. The behaviour did not happen, so it is a false positive. It is not a benign true positive, because that would mean a real injection was performed with permission, as in a scheduled penetration test. A quote, a comment sequence or UNION SELECT in the parameter would have made it a true positive regardless of who sent it.',
    severityWhy: 'Informational: nothing hostile occurred, so there is nothing to rate beyond recording a rule that needs tuning. Asset and user do not come into it. If the request had carried real injection syntax against this internal application, it would start at medium and rise with any sign that the database answered.',
    whyNot: {
      'T1059': 'Command and Scripting Interpreter is about running commands or scripts on a system through a shell or interpreter. SQL words typed into a search box are not executed by anything; they are matched against wiki pages.',
      'T1505.003': 'A web shell is a malicious script file placed on a web server to run commands on demand. This is one GET request to the site\'s own search page, with no upload and no unfamiliar script being called.',
      'T1189': 'Drive-by Compromise is a user\'s browser being attacked by a site they visit. The rule fired on a request going to the server, and nothing suggests the knowledge base served anything but its normal page.',
    },
    trap: 'Reading the signature name, seeing a 200 and concluding that an injection succeeded. A 200 only means the server returned a page. The opposite shortcut is just as wrong: closing because the sender is a security analyst. Decide it on the request content, and use the role only as supporting context.',
    pivots: [
      'Proxy or web logs for other requests from 10.10.20.124 to kb.kestrel.local around 10:03. A normal browsing session fits a person searching; a rapid series of varied payloads would be a tool and a different verdict.',
      'Search the same signature against kb.kestrel.local over 30 days. Repeated hits from ordinary searches show how much tuning is needed, and any hit with quotes or comment markers deserves its own look.',
      'Application error logs on kb.kestrel.local for database errors at 10:03:27. A SQL error tied to this request would mean the input reached the database unsafely and the application needs review.',
    ],
    habit: 'Read the matched text in context and ask whether it could function as an attack, not whether it contains the words.',
  },

  'td-18': {
    frame: 'Post-delivery phishing detections mean the message is already in inboxes, so the question shifts from "is this bad mail" to "what have people done with it". Gateways flag a lot of marketing mail and odd-but-harmless senders as phish, so confirm the message first. Then spend most of your time on the enrichment, because the difference between a nuisance and an incident is in who clicked and what they did next.',
    ask: [
      'Compare the domain in from and url with the real sign-in address given in the enrichment: what is the relationship between them?',
      'Where would a reply to this message go, according to reply_to, and why set that separately?',
      'What exactly does each of the three results in auth_results prove, and about which domain?',
      'The proxy enrichment lists visits and one POST. What is the difference between those two for the people involved?',
    ],
    read: [
      ['from', 'The display name says "WorkSuite Security" but anyone can type a display name. The address is at worksuite-login.example.net, which is not the real provider domain. It is built to pass a glance by containing the brand name.'],
      ['reply_to', 'Replies go to a mailbox on a different domain again. Legitimate system notices rarely do that. It lets the attacker keep talking to anyone who writes back with a question, even after the sending domain is blocked.'],
      ['url', 'Same look-alike domain, with the recipient\'s address passed in the u parameter so the fake page can greet each person by name and so the attacker can see exactly who opened it. The real sign-in is login.worksuite-mail.net.'],
      ['auth_results', 'SPF pass means the sending server is allowed to send for example.net, the attacker\'s own domain. That is all. DKIM none and DMARC none mean nothing was signed and no policy was checked. Authentication tells you the mail came from the domain it claims, never that the domain is trustworthy.'],
      ['delivered', '37 of 37 reached inboxes. That sets the cleanup size, and it means the count of clicks can keep rising until the message is pulled, so removal is urgent and not a tidy-up step.'],
    ],
    verdictWhy: 'A look-alike of the mail provider sent a password-expiry lure with a link to a fake sign-in page, and users followed it. The detection is right and nobody authorised it: true positive. It is not a benign true positive because nothing ties it to a sanctioned exercise, no campaign header, no vendor range, no calendar entry. It would be a false positive only if the URL had turned out to be the genuine provider sign-in.',
    severityWhy: 'High because of the POST: cflores submitted the form, so treat a working password as being in the attacker\'s hands, with two more users who loaded the page. Delivered with no clicks would be medium. It moves to critical if sign-in logs show the stolen password being used successfully, or if one of the clickers holds administrative access.',
    whyNot: {
      'T1566.001': 'Spearphishing Attachment needs a file attached to the message that the user opens. This message carries no attachment; the whole attack is a link to a credential page.',
      'T1534': 'Internal Spearphishing is sent from an account inside the organisation that the attacker already controls. The sender here is an outside domain. If cflores\'s mailbox starts sending the same lure to colleagues, that later stage would be this technique.',
      'T1189': 'Drive-by Compromise is a site attacking the visitor\'s browser without them choosing to hand anything over. Here the page asked for a password and the user typed it. The delivery was an emailed link, which is what the detection saw.',
    },
    trap: 'Reading spf=pass as "authenticated, therefore legitimate" and downgrading. The second mistake is treating all three clickers the same. A GET means the page was viewed; a POST means data was submitted. cflores needs a reset and session revocation now, and the other two need their sign-ins checked.',
    pivots: [
      'Sign-in logs for cflores from 08:12 onwards: any success from a new IP or device, new MFA enrolment or new mailbox rule. A foreign sign-in means the password is already in use and the scope is an account takeover.',
      'Proxy logs for worksuite-login.example.net from every host, including after the purge. New visitors or further POSTs add names to the reset list.',
      'Mail gateway search for the sender domain, the reply_to address and the URL in other messages over the last 14 days. Earlier or parallel waves mean more than 37 recipients.',
    ],
    habit: 'On a delivered phish, sort users into received, clicked and submitted: each group needs a different response.',
  },

  'td-19': {
    frame: 'A sandbox verdict on an attachment is one of the more trustworthy signals you get, because it comes from watching the file run. The uncertainty is elsewhere. This alert is about a message, and the message has a location: blocked, quarantined, or sitting in an inbox. Your triage is to work out how far along the path from "sent" to "executed" this has travelled.',
    ask: [
      'Why would a sender put the archive password in the body of the same email as the archive?',
      'Read archive_contents to the very last extension: what type of file is inside?',
      'What did the sandbox observe the file do when it was opened?',
      'Put delivery and the EDR enrichment side by side: where is the file now, and what has not happened yet?',
    ],
    read: [
      ['from', 'A first-time sender using "RE:" on the subject to fake an ongoing conversation about an overdue invoice. Real replies have a thread behind them. A reply from someone who has never written before is manufactured urgency aimed at whoever pays invoices.'],
      ['attachment', 'An encrypted zip with the password in the body. Encryption stops the gateway reading the contents inline; the password in the same message shows it was never about confidentiality. The recipient can open it, the scanner cannot.'],
      ['archive_contents', 'Invoice_44812.pdf.lnk is a Windows shortcut. Windows never shows the .lnk extension in Explorer, even when extensions are turned on, so the user sees "Invoice_44812.pdf" with whatever icon the attacker picked. A shortcut can hold a full command line.'],
      ['sandbox', 'Detonation shows the shortcut starting cmd, which starts hidden PowerShell, which contacts 203.0.113.140. That is observed behaviour, not a reputation guess, and it hands you an indicator to block and to search for.'],
      ['delivery', 'Delivered to the inbox, because the inline scan could not see inside the encrypted archive. The sandbox verdict came afterwards. So the control did not prevent anything; it told you after the fact, and the message is still there to be opened.'],
    ],
    verdictWhy: 'The sandbox watched the attachment launch hidden PowerShell and call out, and it arrived by a first-time sender with a pretext built for Accounts Payable. That is a real phishing attachment: true positive. It cannot be a false positive when the behaviour was observed directly, and nothing suggests a sanctioned test. If detonation had shown an ordinary PDF opening and no network activity, you would be looking at a false positive on the archive heuristics.',
    severityWhy: 'Medium: the weapon is in the inbox and one double-click from running, which is worse than a blocked message, but the EDR shows no execution on DEN-LT-1041 so nothing is compromised yet. Evidence the shortcut ran makes it high straight away. A message quarantined before delivery would be low.',
    whyNot: {
      'T1566.002': 'Spearphishing Link is when the message leads the user to a URL. There is no link in play here. The payload is a file attached to the email, and the attachment is what the sandbox judged.',
      'T1204.002': 'User Execution: Malicious File is the moment the user opens the file. The EDR says that has not happened. It is the next technique in the chain if you do not remove the message in time, not the one observed.',
      'T1036.007': 'The double extension is real and worth recording as a supporting technique. It describes how the file is disguised. The detection is about a hostile attachment being delivered by email.',
    },
    trap: 'Seeing "sandbox verdict: malicious" from the gateway and assuming the gateway therefore stopped it. Read the delivery field. Post-delivery verdicts are common with encrypted archives, and an analyst who closes this as handled leaves a live shortcut in an inbox.',
    pivots: [
      'EDR on DEN-LT-1041 for Invoice_44812.zip being written to disk or extracted, and any cmd or powershell child of explorer.exe since 11:27:40. Extraction alone raises urgency; a process launch changes the severity.',
      'Mail gateway search for the sender address, the subject and the archive hash across all mailboxes. Other recipients each need the same EDR check.',
      'Proxy and firewall logs for 203.0.113.140 from any internal host. A connection from anywhere means someone, somewhere, ran it.',
    ],
    habit: 'For every email alert, establish where on the path of delivered, opened, executed the message actually is.',
  },

  'td-20': {
    frame: 'Credential-phish heuristics score a message on lure wording, link structure and sender reputation, and they are right often enough to take seriously. They also cannot tell why a lure was sent. Before deciding what to do with a wave of messages like this, look at everything in the headers and enrichment that says who is behind it, and ask how you would confirm that claim independently.',
    ask: [
      'Look at the header field: what is it claiming, and how easy would that claim be to forge?',
      'What do the sending_ip enrichment and the calendar tell you that the header alone cannot?',
      'What does "batch 2 of 4" in recipients imply about how this is being sent?',
      'Who could confirm the origin of this message for certain, and what would go wrong if you acted before asking?',
    ],
    read: [
      ['from', 'A display name of "Kestrel Payroll" on an address at phish-sim.example.com. It is an outside domain imitating an internal team, which is exactly what a real payroll lure does, so the gateway was right to flag the pattern.'],
      ['header', 'X-Awareness-Campaign: KD-Q3-2026 is a custom header added by the sending platform. Any sender can add any X- header, so by itself this is a claim. It becomes evidence only when independent facts agree with it.'],
      ['sending_ip', '198.51.100.73 sits in the allowlisted range of the awareness-training vendor. An attacker can copy a header but cannot easily send from the vendor\'s address space. This is the independent fact that backs the header.'],
      ['recipients', '180 recipients as batch 2 of 4 across All Staff. Sanctioned simulations are staged in batches so the helpdesk is not flooded. It matches a planned campaign, and it tells you more batches are coming that will trip the same rule.'],
      ['url', 'A link on the same simulation domain with a per-recipient token. The token is how the platform records who clicked. A real phish does the same to track victims, so structure alone would not separate them.'],
    ],
    verdictWhy: 'The message is a phishing lure by design, so the gateway detected the right thing and this is not a false positive. It is benign because it is authorised: the campaign header, the vendor sending range and the awareness calendar entry for 15 to 17 September all agree, with a named owner to confirm. If the sending IP were outside the vendor range, or the calendar had no campaign, the same header would be worth nothing and this would be a true positive.',
    severityWhy: 'Informational: a planned exercise with no hostile party involved. The count of 180 recipients does not raise it. The only thing that would is a failed confirmation with the campaign owner, and then it would be treated like any live credential phish, starting at medium on delivery and going up with clicks.',
    whyNot: {
      'T1566.001': 'Spearphishing Attachment needs a file attached to the message. This lure is a link to a login page and carries no attachment at all.',
      'T1534': 'Internal Spearphishing is sent from a real internal account that has been taken over. This comes from an external platform with a payroll-themed display name; no Kestrel mailbox sent it.',
      'T1204.002': 'User Execution: Malicious File is a user opening a harmful file. There is no file here, and the gateway fired on the message arriving, before any user did anything.',
    },
    trap: 'Two opposite mistakes. One is purging 180 messages to be safe, which destroys the exercise and the metrics the awareness team needs. The other is trusting the campaign header alone and closing without confirmation. Attackers read headers too, and a real phish timed to hide inside a simulation week is a known trick.',
    pivots: [
      'Ask the campaign owner, Aisha Grant, to confirm template, sender address and URL for batch 2. A mismatch in any of the three means a real lure is riding along with the exercise.',
      'Compare this message\'s sending IP, domain and header with batch 1 from earlier in the campaign. Identical infrastructure supports the simulation; a different domain or IP does not.',
      'Search the gateway for payroll-themed messages this week that lack the campaign header or come from outside the vendor range. Those are not covered by this close.',
    ],
    habit: 'A header is a claim: accept it only when something the sender cannot fake agrees with it.',
  },

  'td-21': {
    frame: 'User reports are a detection source with a person as the sensor. People report what feels wrong, which includes real phish, awkward marketing, and legitimate system mail they were not expecting. Volume is high and most are harmless, but the ones that are real are often things no tool caught. Treat it like any alert: check who sent it, where the link goes, and whether something explains its arrival.',
    ask: [
      'Is the domain in from one of Kestrel\'s own, and what does auth_results say about whether it really came from there?',
      'Read the hostname in url from right to left: which organisation controls that address?',
      'A password reset email is a response to something. What does the portal audit log say triggered this one, and when?',
      'How does the received time compare with the time in the audit log?',
    ],
    read: [
      ['from', 'hr-noreply at kestreldynamics.com, the company\'s own domain. A display name can be anything, so the address and the authentication results are what count. An internal-looking sender is also what makes a forged one dangerous, so do not stop here.'],
      ['auth_results', 'SPF pass, DKIM pass for kestreldynamics.com and DMARC pass. DMARC passing means the visible From domain matches a domain that passed SPF or DKIM. In plain terms the message really was sent by a system allowed to send as Kestrel. Compare that with a pass for some unrelated domain.'],
      ['url', 'The host is kestrel.paystream.example.com: Kestrel\'s tenant on the payroll provider, which the enrichment confirms is sanctioned and allowlisted. No misspelling, no extra words tacked on to the brand. The token parameter is a normal one-time reset link.'],
      ['received', '16:18:02. The portal audit log shows a reset requested for hsato at 16:17:55, seven seconds earlier, from the account\'s usual IP. An email that arrives seconds after the matching request is the system answering that request.'],
      ['reported_by', 'hsato reported a reset email for her own account. That is good instinct whether or not she remembers asking for it. It also gives you someone to ask the one question the logs cannot answer: did you request this.'],
    ],
    verdictWhy: 'The report says "this is phishing". It is not: the message is authenticated mail from Kestrel\'s own domain, linking to the sanctioned payroll portal, sent seconds after a reset was requested on her account from its usual IP. The thing reported did not happen, so it is a false positive. It is not a benign true positive, since that would be a real lure sent with permission, like an awareness test. A reset request from an unfamiliar IP, or no request at all in the audit log, would have changed everything.',
    severityWhy: 'Informational: no hostile activity and nothing to contain. The one fact that would raise it is the origin of the reset request. Had it come from an IP that is not hers, someone else would be trying to take over a payroll account, and that would be medium or higher even though the email itself is genuine.',
    whyNot: {
      'T1566.001': 'Spearphishing Attachment needs a file attached for the user to open. The reported message has a link and no attachment, and it is not hostile in any case.',
      'T1534': 'Internal Spearphishing is the tempting one because the sender is an internal address. It means an attacker using a compromised internal account to phish colleagues. This is an automated system mailbox sending the reset its portal was asked for.',
      'T1189': 'Drive-by Compromise is a website attacking the browser of someone who visits it. The link here leads to the company\'s sanctioned payroll provider and nothing suggests that site is serving anything hostile.',
    },
    trap: 'Closing it with a curt "not phishing" or with no reply at all. The technical call is easy; the part juniors skip is the response to the reporter. A user who gets silence or a brush-off stops pressing the button, and the next thing they do not report may be the real one.',
    pivots: [
      'Ask hsato whether she requested a PayStream reset at about 16:17. If she did not, the request from her usual IP needs explaining, and her workstation and session become the investigation.',
      'PayStream audit log for hsato over the last 7 days: other reset requests, failed sign-ins, or changes to bank details. Repeated resets she did not ask for would point to someone probing the account.',
      'Check the phish-report queue for other users reporting PayStream reset emails today. Several people receiving resets they did not request would be a pattern worth escalating.',
    ],
    habit: 'For an unexpected system email, find the event that triggered it before judging the message.',
  },

  'td-22': {
    frame: 'Failed-logon analytics on an internet-facing identity provider are busy, because people mistype passwords, phones retry stale ones and scripts get misconfigured. The aggregate shape is what separates those from an attack: how many accounts, how many tries per account, from how many places, with what client. Read the shape, then answer the question that actually sets the response, which is whether anything got in.',
    ask: [
      'Put distinct_users next to attempts_per_user: what would a confused employee look like in those two numbers, and what does this look like?',
      'Why would someone choosing this approach stop at that number of attempts per account?',
      'What does user_agent tell you about what is on the other end of these requests?',
      'successes_from_ip answers one question. What nearby question does it leave open?',
    ],
    read: [
      ['event', 'user.session.start with FAILURE and INVALID_CREDENTIALS is a failed primary sign-in to Okta: the username and password pair was rejected. The password step failed, so MFA was never reached for any of these attempts.'],
      ['distinct_users', '46 different accounts from a single address in 11 minutes. A person who forgot a password hits one account. A broken service hits one account many times. Nothing legitimate walks through 46 identities from one hosting address.'],
      ['attempts_per_user', 'Exactly one try per account. Lockout policies count failures per account, so a single guess each never trips them. Keeping to one is deliberate: it trades depth for staying under the threshold.'],
      ['user_agent', 'python-requests is an HTTP library for scripts, not a browser and not the Okta mobile app. Real users do not sign in with it. It can be changed trivially, so it is useful as a pivot but its absence would prove nothing.'],
      ['successes_from_ip', 'Zero successes from this address. That is good news and it is narrow: it covers this IP only. Sprays are often spread across many addresses, so a success for one of these 46 accounts from somewhere else in the same window is still possible.'],
    ],
    verdictWhy: 'One scripted client on a hosting provider tried a single password against 46 accounts in 11 minutes. That is a real attack and the rule describes it accurately: true positive. A false positive would be something like a shared office address where many staff mistyped after a forced password change, which would come from a known network with browser user agents. A benign true positive would need a scheduled test by your own red team from that address.',
    severityWhy: 'Medium: hostile and deliberate, but every attempt failed and there is no confirmed access. The identity provider is a high-value target, which is why it is not low. A single success for any of the 46 accounts, from this or any other new address, makes it high at once, and higher still if that account lacks MFA or has admin rights.',
    whyNot: {
      'T1110.001': 'Password Guessing is many passwords tried against one account, or a few. The shape here is inverted: many accounts, one try each. The ratio of users to attempts is how you tell the two apart.',
      'T1078.004': 'Valid Accounts: Cloud Accounts is an adversary signing in with working cloud credentials. That is the goal of a spray, but every attempt here failed. It becomes the right technique for the follow-on activity only if one succeeds.',
      'T1621': 'MFA Request Generation is flooding a user with push prompts, which requires already having the correct password. These attempts were rejected at the password step, so no MFA prompt was ever sent.',
    },
    trap: 'Reading successes_from_ip = 0, blocking the address and closing. The field answers "did this IP get in", not "did the attacker get in". Check the 46 accounts for successes from anywhere unfamiliar, because a second address is the cheapest thing an attacker can buy.',
    pivots: [
      'Okta System Log for the 46 targeted accounts from 05:30 to the present: any successful session start from an IP or device not seen before for that user. One hit changes this from an attempt to a compromise.',
      'Search Okta for the same user agent or the same one-attempt-per-user pattern from other IPs in the last 7 days. More sources mean a distributed spray and a longer list of accounts to check.',
      'MFA enrolment status for the 46 accounts. Any account with a password as its only factor is one lucky guess from access and should be fixed regardless of this alert.',
    ],
    habit: 'In authentication alerts, count users against attempts per user: the ratio names the attack.',
  },

  'td-23': {
    frame: 'Push-denial patterns are a fairly clean signal, since users rarely decline their own prompts over and over. The noise comes from people fumbling a new phone or an app that re-prompts. What you have to establish is the full sequence: what the person at the keyboard already knew, how the run of prompts ended, and what the session did in its first minutes.',
    ask: [
      'What does password_step tell you about what the person signing in already had before any prompt was sent?',
      'Read events in order: what was the user doing for nine minutes, and what changed at the end?',
      'Compare client_ip and device with what the enrichment says is normal for this user. What matches?',
      'What did the session open first according to after_approval, and what would someone want with those two?',
    ],
    read: [
      ['password_step', 'Correct on every attempt. Nobody was guessing. The password was already known, most often from an earlier phish or a reused password in a breach. MFA was the last control standing, and the password needs resetting whatever else you find.'],
      ['events', 'Fourteen denied pushes in nine minutes means the real user was awake, saw prompts he had not caused, and said no fourteen times. Then one ALLOW. That is someone worn down or tapping the wrong button near midnight. The denials are the user telling you it was not him.'],
      ['client_ip', '203.0.113.77 geolocates outside the US. His last normal sign-in was at 17:02 from his usual home address in Phoenix. Geolocation can be wrong, but it does not need to be precise here: it only has to be "not his", and it agrees with everything else.'],
      ['device', 'New and unmanaged: a device the company has never enrolled and cannot inspect or wipe. A real employee on a replacement laptop is possible in general, but not together with a foreign address and fourteen refusals.'],
      ['after_approval', 'A successful session straight into WorkSuite Mail and PayStream. Mail gives the intruder password resets, contacts and invoice threads; payroll gives them bank details. Going to those two first is someone with a purpose, not a user checking the weather.'],
    ],
    verdictWhy: 'Someone holding the right password sent prompts until the user gave in, then signed in from a new unmanaged device abroad and opened mail and payroll. The rule describes exactly this and it was not sanctioned: true positive. A false positive would be the user himself struggling with a new phone, which would show his usual IP and device and no foreign address. The final ALLOW does not make it legitimate; it is the moment the attack succeeded.',
    severityWhy: 'High: this is a completed account takeover with an active session inside mail and payroll, so harm can be happening now. It is one standard user account, which keeps it from critical. Evidence of changed bank details, a new mailbox forwarding rule, or the same thing on an administrator account would raise it. Fourteen denials with no approval would have been medium.',
    whyNot: {
      'T1110.001': 'Password Guessing is trying passwords until one works. The password was right on the first and every attempt, so there was nothing to guess. The pressure was applied to the second factor, not the first.',
      'T1111': 'MFA Interception is capturing the factor itself, for example stealing a one-time code in transit or from the device. Nothing was intercepted here. The user was pestered into approving a genuine prompt.',
      'T1556.006': 'Modify Authentication Process: MFA is changing how MFA works, such as disabling it or altering its configuration. The MFA system worked as designed. Check afterwards whether the intruder enrolled a factor of their own, which would be a further finding.',
    },
    trap: 'Seeing "MFA approved, session success" and reading it as the user finally getting in. An approval after a string of denials is the red flag, not the resolution. The other common miss is resetting the password and stopping there, leaving the live session and any newly enrolled factor in place.',
    pivots: [
      'Okta System Log for cflores after 23:58: factor enrolment, device registration or profile changes from 203.0.113.77. A new factor means a password reset alone will not remove the intruder.',
      'WorkSuite Mail audit for cflores since 23:58: new inbox rules, forwarding, sent items and searches. PayStream audit for bank-detail or contact changes. Either one extends the incident beyond the account.',
      'Mail gateway and proxy history for cflores over the past few weeks for a credential phish he may have submitted to. Finding it explains the correct password and identifies other users who got the same lure.',
    ],
    habit: 'Read authentication events as a sequence: a run of denials followed by one approval is the user saying no until they slipped.',
  },

  'td-24': {
    frame: 'New inbox rules are created constantly by ordinary people sorting newsletters, so an audit rule on that operation is high volume and mostly dull. The rule definition is what you read. Look at what it selects, where it sends the mail, and what it does to the original, then look at the session that created it. A mailbox rule is only as trustworthy as the sign-in behind it.',
    ask: [
      'What does rule_name tell you about whether a person made this to organise their own mail?',
      'Read conditions: which messages will this rule catch, and what do those words have in common?',
      'actions has three parts. What does each one do, and what is the effect of all three together on what the mailbox owner sees?',
      'Where was the session that created the rule started from, and how does that compare with this user\'s normal sign-ins?',
    ],
    read: [
      ['rule_name', 'Two dots. People name rules after what they do, like "Newsletters". A name made of punctuation is picked to be nearly invisible in the rules list, by someone who does not want the rule found.'],
      ['conditions', 'Invoice, payment, wire, remittance in the subject or body. That is a filter for money conversations. No one sorting their own inbox needs those four words diverted; someone planning payment fraud needs exactly those threads.'],
      ['actions', 'ForwardTo sends a copy to an address outside the company. MarkAsRead stops the unread count changing. MoveToFolder puts the original in RSS Subscriptions, a default folder almost nobody opens. Together: the attacker reads every payment email and the owner never sees one arrive.'],
      ['client_ip', '192.0.2.140 is not the internal Denver address this user normally works from. The rule was created from wherever that session lives, so the rule is the attacker\'s action, not the user\'s.'],
      ['session', 'The session began at 09:12 with the correct password and an approved MFA prompt, and the rule followed 19 minutes later. MFA being satisfied does not clear it. It means the attacker got past MFA, through a prompt the user approved or a session captured by a phishing proxy.'],
    ],
    verdictWhy: 'A hidden rule sends every payment-related email to an outside mailbox and conceals the originals, created from an unfamiliar address in a fresh session, against a policy that forbids external auto-forwarding. That is a true positive. A benign true positive would be the user knowingly forwarding to, say, an approved external bookkeeper with an exception on file, and it would not come with hiding actions. A false positive would be a rule that never forwarded outside at all.',
    severityWhy: 'High: the mailbox is under someone else\'s control and it belongs to a person who handles remittances, so the setup for payment fraud is complete. It is not critical yet because no fraudulent payment or wider access is shown. A sent email asking a customer or Finance to change bank details, or the same rule on other mailboxes, raises it. A rule blocked by the tenant\'s forwarding controls before any mail left would be medium.',
    whyNot: {
      'T1098.002': 'Additional Email Delegate Permissions is granting another account rights over the mailbox, such as full access or send-as. No permission was changed here. A rule was added that processes messages as they arrive.',
      'T1530': 'Data from Cloud Storage is pulling objects out of storage services like buckets or blob containers. This is a mailbox and the mechanism is a mail rule, which has its own collection technique.',
      'T1020': 'Automated Exfiltration is a broad exfiltration technique for data sent out by automated processing. A forwarding rule is automatic, which makes this tempting, but ATT&CK has a specific technique for exactly this rule type and you map to the most specific one that fits.',
    },
    trap: 'Deleting the rule and closing the alert. The rule is a symptom of a signed-in attacker. With the session still valid they will simply make another, or they already have what they need to send a fake bank-change request. Kill the session and reset credentials and MFA first, then remove the rule.',
    pivots: [
      'WorkSuite Mail audit for jmorales from 09:12 for everything done from 192.0.2.140: other rules, sent and deleted items, mailbox searches. A sent message about changed bank details means fraud is already in motion.',
      'Message trace for mail forwarded to ap-archive@mailbox.example.net since 09:31. The list of forwarded threads tells Finance which suppliers and customers to warn.',
      'Tenant-wide search for inbox rules that forward to mailbox.example.net or move mail to RSS Subscriptions, and for sign-ins from 192.0.2.140 to any account. More mailboxes means a wider compromise.',
    ],
    habit: 'When you find attacker-made configuration, ask what session made it and end that session before you clean up.',
  },

  'td-25': {
    frame: 'Velocity rules compare the geolocation of two sign-ins and do the arithmetic on distance and time. They are famously noisy, because the location belongs to an IP address and not to a person, and corporate networks move traffic around. The question to settle is whether these two sign-ins are two different people in two places, or one person whose traffic left the network through two different exits.',
    ask: [
      'What does device_id tell you about the hardware behind each of the two sign-ins?',
      'Look at mfa: what kind of check was passed, and on which of the two sign-ins?',
      'Who operates the network that the second IP belongs to, according to asn_2 and the enrichment?',
      'Given that, what does "geo Amsterdam" actually describe: where the user is, or something else?',
    ],
    read: [
      ['signin_1', 'An internal address reaching Okta through the company VPN gateway, geolocated to Denver. The geo describes the gateway\'s public address. This is the baseline sign-in and nothing about it is unusual.'],
      ['signin_2', 'Twelve minutes later from 198.51.100.200, geolocated to Amsterdam. Geolocation maps an IP to where its owner registered or routes it. It says where the traffic came out, not where the laptop is.'],
      ['device_id', 'The same managed device, DEN-LT-1050, on both sign-ins. A managed-device identifier comes from the company\'s enrolment on that laptop. An intruder with a stolen password or cookie would normally show up as a different, unmanaged device.'],
      ['mfa', 'Okta Verify with number matching on both. Number matching makes the user type a number shown on the sign-in screen into the app, so she had to be looking at the session that was signing in. That is much stronger than a tapped push approval.'],
      ['asn_2', 'The second address belongs to Kestrel\'s secure web gateway provider and is listed in the "Corp SWG egress" network zone. The provider sometimes routes sessions through EU nodes. So the "trip" is a load balancer choosing a different exit.'],
    ],
    verdictWhy: 'The rule is hunting for a stolen account used from somewhere the user is not. That did not happen: same managed laptop, strong MFA both times, and the foreign address is the company\'s own gateway egress. The behaviour is absent, so it is a false positive. It is not a benign true positive, because that would mean the account really was used from two places with a good reason, such as genuine travel. A different or unmanaged device on the second sign-in, or an IP outside the corporate zones, would have flipped it.',
    severityWhy: 'Informational: no account misuse occurred and the only follow-up is a tuning request. Nothing pushes it up, since every identity signal matches the legitimate user. Had the device been unknown, it would be high straight away, because a successful MFA-satisfied sign-in from an attacker is a live account takeover.',
    whyNot: {
      'T1133': 'External Remote Services is an adversary coming in through VPN, remote desktop gateways or similar. A VPN gateway appears in the first sign-in, but it is the user\'s own normal connection, and the alert is about sign-in locations to a cloud identity provider.',
      'T1110.003': 'Password Spraying is one password tried across many accounts and shows up as a spread of failures. There are two successful sign-ins by one user here and no failures at all.',
      'T1550.004': 'Web Session Cookie is replaying a stolen session cookie from another machine, which skips the password and MFA. It is the thoughtful wrong answer for a velocity alert, but here both sign-ins completed fresh MFA on the same managed device.',
    },
    trap: 'Either trusting the map and escalating an account takeover, or learning that these alerts are "always the VPN" and closing them on sight. Both skip the check. The location is the weakest field on the page; device and MFA are the strong ones, and they take seconds to read. The day the device does not match, the same alert is real.',
    pivots: [
      'Okta System Log for sturner around 14:43: confirm the device identifier and its managed status on the second sign-in are identical to the first. Any difference reopens the alert as a possible takeover.',
      'Verify 198.51.100.200 against the current published egress ranges of the SWG provider, not only the Okta zone entry. A zone that is stale or too wide would hide real foreign sign-ins.',
      'Count velocity alerts over the last 30 days where the second IP is in "Corp SWG egress". A large number is the evidence detection engineering needs to exclude that zone.',
    ],
    habit: 'On impossible-travel alerts, check the device and the MFA method before the map: location belongs to the IP, not the person.',
  },
};
