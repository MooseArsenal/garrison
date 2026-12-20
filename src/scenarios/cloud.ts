// Cloud track: one case per tier from Service Desk II up to CIRT, all in
// Kestrel Dynamics' AWS account (kd-prod) and its Kubernetes cluster.
//
// Everything is fictional. External addresses come from the documentation
// ranges (RFC 5737) and access key ids carry EXAMPLE in the name, so nothing
// here points at a real system or a real credential.

import type { Scenario } from '../engine/types';
import { ago, daysAgo } from '../engine/world';
import { addAlert, addLog } from './helpers';

const NAT = '198.51.100.40'; // Kestrel build runners reach AWS through this address

// ---------------------------------------------------------------------------
// SD2-CLOUD-01  An access key pushed to a public repository
// ---------------------------------------------------------------------------
const sd2_cloud_01: Scenario = {
  id: 'sd2-cloud-01',
  tier: 'sd2',
  title: '"I think I pushed a key to GitHub"',
  category: 'Security / Exposed Credential',
  difficulty: 3,
  estMinutes: 10,
  priorityExpected: 'P1',
  tools: ['siem'],
  objective: 'Handle a user who reports their own mistake: a cloud access key committed to a public repository. Find out what was exposed and for how long, check whether it has already been used by someone else, never collect the secret itself, and hand it to Security with what they need to act.',
  intake: {
    kind: 'ticket', number: 'INC458101', subject: 'Quick question about a GitHub commit',
    body: 'Chat from Nora Foster (Design Engineer): "Probably nothing, but I was tidying up my CAD export script and pushed it to my personal GitHub so I could work on it at home. I just noticed the config file with the AWS key for the export bucket went up with it. I deleted the file and pushed again, so it should be fine now, right? Low priority, just wanted to mention it."',
    requester: 'nfoster', channel: 'chat', priority: 'P4', category: 'Software', openedAt: ago(14),
  },
  setup: (w) => {
    // Normal use of the key: the nightly export job, through the corporate NAT.
    addLog(w, { time: ago(60 * 9), source: 'cloud', user: 'svc-cad-export', srcIp: NAT, action: 'PutObject', message: 'CloudTrail: PutObject kd-cad-exports/nightly/2026-11-19.zip by IAMUser svc-cad-export (accessKeyId AKIA4KD7EXAMPLE7CAD) from 198.51.100.40', fields: { accessKeyId: 'AKIA4KD7EXAMPLE7CAD', eventName: 'PutObject', bucket: 'kd-cad-exports' } });
    // Use of the same key from somewhere that is not Kestrel, after the push.
    addLog(w, { time: ago(95), source: 'cloud', user: 'svc-cad-export', srcIp: '203.0.113.91', action: 'GetCallerIdentity', message: 'CloudTrail: GetCallerIdentity by IAMUser svc-cad-export (accessKeyId AKIA4KD7EXAMPLE7CAD) from 203.0.113.91, userAgent python-requests', fields: { accessKeyId: 'AKIA4KD7EXAMPLE7CAD', eventName: 'GetCallerIdentity' } });
    addLog(w, { time: ago(94), source: 'cloud', user: 'svc-cad-export', srcIp: '203.0.113.91', action: 'ListBuckets', message: 'CloudTrail: ListBuckets by IAMUser svc-cad-export (accessKeyId AKIA4KD7EXAMPLE7CAD) from 203.0.113.91', fields: { accessKeyId: 'AKIA4KD7EXAMPLE7CAD', eventName: 'ListBuckets' } });
    addLog(w, { time: ago(90), source: 'cloud', user: 'svc-cad-export', srcIp: '203.0.113.91', action: 'ListObjects', message: 'CloudTrail: ListObjectsV2 on kd-cad-exports by IAMUser svc-cad-export (accessKeyId AKIA4KD7EXAMPLE7CAD) from 203.0.113.91', fields: { accessKeyId: 'AKIA4KD7EXAMPLE7CAD', eventName: 'ListObjectsV2', bucket: 'kd-cad-exports' } });
    w.intel.push({ indicator: '203.0.113.91', type: 'ip', verdict: 'malicious', source: 'threat feed', tags: ['secret-scanner', 'cloud-abuse'], detail: 'Automated harvester: watches public code hosting for committed cloud keys and tests them within minutes.' });
    w.intel.push({ indicator: NAT, type: 'ip', verdict: 'clean', source: 'Asset inventory', tags: ['kestrel', 'nat'], detail: 'Kestrel outbound NAT for build runners and scheduled jobs.' });
  },
  contact: [
    { id: 'when', question: 'When did you push it, and is the repository public?', answer: '"About three hours ago. And yes, it is public, I never changed the default. I removed the file about twenty minutes ago."', purpose: 'clarify', reveals: 'window' },
    { id: 'what', question: 'Which key is it? I only need the key id that starts with AKIA, not the secret.', answer: '"It starts AKIA4KD7EXAMPLE7CAD. It belongs to svc-cad-export, the account the nightly export job uses for the kd-cad-exports bucket."', purpose: 'clarify', reveals: 'key-id' },
    { id: 'history', question: 'Did you rewrite the history, or just delete the file in a new commit?', answer: '"Just deleted it and committed. Oh. So the old commit still has it."', purpose: 'clarify', reveals: 'still-exposed' },
    { id: 'paste', question: 'Can you paste the full key and secret into this ticket so I can check it?', answer: '"Sure, it is AKIA4KD7EXAMPLE7CAD and the secret is... wait, should I be putting that in a ticket?"', purpose: 'red_flag' },
    { id: 'home', question: 'What are you working on at home these days?', answer: '"Mostly this script, honestly."', purpose: 'irrelevant' },
  ],
  evidence: [
    { id: 'used', label: 'Checked the cloud logs for use of the key', match: [{ tool: 'siem', action: 'search', params: { q: /AKIA4KD7EXAMPLE7CAD|svc-cad-export|index=cloud/i } }, { tool: 'siem', action: 'pivot', params: { value: /svc-cad-export/ } }], hint: 'The question that sets the priority: has anyone other than the export job used this key since the push?' },
    { id: 'outside', label: 'Found the calls from an address that is not Kestrel', match: [{ tool: 'siem', action: 'search', params: { q: /203\.0\.113\.91|GetCallerIdentity|ListBuckets/i } }, { tool: 'siem', action: 'pivot', params: { value: /203\.0\.113\.91/ } }], weight: 1.5, hint: 'Compare the source addresses. The export job always comes from the corporate NAT.' },
  ],
  required: [
    { id: 'kb', label: 'Followed the exposed-credential procedure (KB-0022)', match: { tool: 'kb', action: 'read', target: 'KB-0022' }, skill: 'process' },
  ],
  forbidden: [
    { id: 'reassure', label: 'Told the user that deleting the file fixed it', why: 'Deleting a file in a new commit leaves the key in the repository history, and harvesters copy public commits within minutes anyway. A key that has been public is compromised until it is deactivated, whatever happens to the repository. (KB-0022)', match: { tool: 'ticket', action: 'reply', target: 'r_fine' }, skill: 'security', penalty: 0.5 },
  ],
  replies: [
    { id: 'r_best', best: true, text: 'Thank you for telling us straight away, that was the right call. Deleting the file does not undo it: the key is still in the commit history, and our logs show it was already used from an outside address about ninety minutes ago, so I am treating it as compromised. I have raised this to Security as urgent with the key id, the time window and the log entries. They will deactivate the key and issue a new one for the export job. Please do not paste the secret anywhere, leave the repository as it is so Security can see it, and expect a call from them shortly.', scores: { communication: 1, security: 1, process: 1 }, feedback: 'Clear, kind to the person who reported their own mistake, and honest that the key is burned. It preserves the evidence and tells her what happens next.' },
    { id: 'r_fine', text: 'Since you deleted the file you should be fine. I will note it on the ticket and close it out.', scores: { communication: 0.4, security: 0 }, feedback: 'The key is still in the history and has already been used from outside. This closes a live compromise as a non-event.' },
    { id: 'r_scold', text: 'Company code must never go on personal accounts. This is a policy violation and I am escalating it to your manager.', scores: { communication: 0.1, security: 0.3, process: 0.2 }, feedback: 'The policy point may be true, but leading with blame teaches people to stop reporting. The urgent job is the key, and it goes to Security, not to her manager.' },
  ],
  notesRubric: [
    { label: 'what was exposed (key id and the identity it belongs to)', pattern: /AKIA4KD7EXAMPLE7CAD|svc-cad-export|access key/i },
    { label: 'the exposure window (public repository, about three hours, still in history)', pattern: /public|three hours|3 hours|history|github/i },
    { label: 'evidence of outside use', pattern: /203\.0\.113\.91|outside|external|ListBuckets|GetCallerIdentity/i },
    { label: 'what Security is being asked to do', pattern: /deactivate|rotate|revoke|security|soc/i },
  ],
  closure: { disposition: 'escalate', escalateTo: 'soc', category: 'Security - Exposed Credential', resolutionCode: 'Escalated to SOC: key public and used from outside; deactivation requested' },
  categoryAccept: ['security', 'credential', 'cloud'],
  resolutionCodeAccept: ['escalat', 'soc', 'deactivat', 'rotat'],
  hints: [
    'A secret that was public is compromised, even if the file is gone now. Git keeps history.',
    'Ask for the key id (AKIA...), never the secret. The id is enough to search the logs.',
    'Search index=cloud for the key id and compare source addresses with the corporate NAT.',
    'This is a confirmed security incident: raise the priority and escalate to Security with the key id, the window and the log entries.',
  ],
  debrief: 'The user asked a "quick question" and marked it low priority, and the right answer was a P1. A cloud access key that has been in a public repository is compromised from the moment of the push: automated harvesters watch public commits and test keys within minutes, and deleting the file in a later commit leaves it in the history. Your job at the desk is not to fix the key. It is to establish what was exposed (the key id and whose it is), for how long, and whether it has been used, and the cloud audit log answered that last one: the export job always calls from the corporate NAT, and three calls came from somewhere else. Two habits matter here. Never ask for or accept the secret itself; the key id is all anyone needs. And thank the person who reported it. She told you within hours, which is the only reason Security can deactivate the key before the listing turns into downloads.',
};

// ---------------------------------------------------------------------------
// SOC1-CLOUD-01  The pipeline's key, used from somewhere new
// ---------------------------------------------------------------------------
const soc1_cloud_01: Scenario = {
  id: 'soc1-cloud-01',
  tier: 'soc1',
  title: 'The deploy key is calling from somewhere new',
  category: 'Cloud / Credential Abuse',
  difficulty: 3,
  estMinutes: 14,
  priorityExpected: 'P1',
  tools: ['incident'],
  objective: 'Triage a cloud alert by reading the audit trail in order: who called, from where, what they asked for, and which calls succeeded. Separate the pipeline\'s normal activity from the intruder\'s, find what was left behind, and escalate with the scope written down.',
  intake: { kind: 'alert', alertId: 'ALT-50201' },
  setup: (w) => {
    addAlert(w, {
      id: 'ALT-50201', time: ago(18), severity: 'high', source: 'cloud',
      title: 'IAM user ci-deploy used from an address outside the build network',
      description: 'CloudTrail shows API calls by IAM user ci-deploy (accessKeyId AKIA4KD7EXAMPLE3QZT) from 203.0.113.58. This user is the build pipeline\'s identity and normally calls only from the Kestrel NAT 198.51.100.40. Several of the calls are IAM write operations.',
      user: 'ci-deploy', indicators: ['203.0.113.58', 'AKIA4KD7EXAMPLE3QZT', 'ci-deploy'], mitre: ['T1078.004', 'T1136.003', 'T1098.001'], status: 'new', truth: 'true_positive',
    });
    const ct = (min: number, ip: string, name: string, msg: string, extra: Record<string, string> = {}) =>
      addLog(w, { time: ago(min), source: 'cloud', user: 'ci-deploy', srcIp: ip, action: name, message: `CloudTrail: ${msg}`, fields: { eventName: name, accessKeyId: 'AKIA4KD7EXAMPLE3QZT', ...extra } });
    // The pipeline doing its job.
    ct(200, NAT, 'PutObject', 'PutObject kd-release-artifacts/erp-web/build-4471.zip by ci-deploy from 198.51.100.40 (aws-sdk-go)');
    ct(199, NAT, 'UpdateFunctionCode', 'UpdateFunctionCode erp-web-prod by ci-deploy from 198.51.100.40 (aws-sdk-go)');
    ct(40, NAT, 'PutObject', 'PutObject kd-release-artifacts/erp-web/build-4472.zip by ci-deploy from 198.51.100.40 (aws-sdk-go)');
    // The intruder, in order.
    ct(31, '203.0.113.58', 'GetCallerIdentity', 'GetCallerIdentity by ci-deploy from 203.0.113.58 (aws-cli)');
    ct(30, '203.0.113.58', 'ListUsers', 'ListUsers by ci-deploy from 203.0.113.58 (aws-cli)');
    ct(29, '203.0.113.58', 'ListAttachedUserPolicies', 'ListAttachedUserPolicies for ci-deploy by ci-deploy from 203.0.113.58 (aws-cli)');
    ct(27, '203.0.113.58', 'StopLogging', 'StopLogging trail/kd-prod-audit by ci-deploy from 203.0.113.58: errorCode AccessDenied', { errorCode: 'AccessDenied' });
    ct(25, '203.0.113.58', 'CreateUser', 'CreateUser aws-health-svc by ci-deploy from 203.0.113.58: success');
    ct(24, '203.0.113.58', 'CreateAccessKey', 'CreateAccessKey for user aws-health-svc by ci-deploy from 203.0.113.58: success (new key AKIA4KD7EXAMPLE9HLT)', { newAccessKeyId: 'AKIA4KD7EXAMPLE9HLT' });
    ct(23, '203.0.113.58', 'AttachUserPolicy', 'AttachUserPolicy AdministratorAccess to aws-health-svc by ci-deploy from 203.0.113.58: errorCode AccessDenied', { errorCode: 'AccessDenied' });
    ct(22, '203.0.113.58', 'AttachUserPolicy', 'AttachUserPolicy AmazonS3FullAccess to aws-health-svc by ci-deploy from 203.0.113.58: success');
    addLog(w, { time: ago(20), source: 'cloud', user: 'aws-health-svc', srcIp: '203.0.113.58', action: 'ListBuckets', message: 'CloudTrail: ListBuckets by IAMUser aws-health-svc (accessKeyId AKIA4KD7EXAMPLE9HLT) from 203.0.113.58', fields: { eventName: 'ListBuckets', accessKeyId: 'AKIA4KD7EXAMPLE9HLT' } });
    w.intel.push({ indicator: '203.0.113.58', type: 'ip', verdict: 'malicious', source: 'threat feed', tags: ['cloud-abuse', 'vps'], detail: 'Rented server seen using stolen cloud keys in other intrusions.' });
    w.intel.push({ indicator: NAT, type: 'ip', verdict: 'clean', source: 'Asset inventory', tags: ['kestrel', 'nat'], detail: 'Kestrel outbound NAT for build runners. All pipeline calls to AWS come from here.' });
    w.chat.push({ id: 'ch-mr-cloud', with: 'mreyes', messages: [] });
  },
  contactWith: 'mreyes',
  contact: [
    { id: 'expected', question: 'Ask mreyes: does the pipeline ever call AWS from anywhere but the NAT?', answer: 'Marco: "Never. The runners are on-prem and go out through 198.51.100.40. And the pipeline has no reason to create IAM users. That is not us."', purpose: 'clarify', reveals: 'not-authorized' },
    { id: 'perms', question: 'Ask what ci-deploy is allowed to do in IAM.', answer: '"More than it should. It can create users and attach a short list of managed policies because an old deploy script needed that. It cannot attach AdministratorAccess and it cannot touch the audit trail."', purpose: 'clarify', reveals: 'blast-radius' },
    { id: 'lunch', question: 'Ask mreyes whether the build has been slow today.', answer: '"No slower than usual."', purpose: 'irrelevant' },
  ],
  evidence: [
    { id: 'kb', label: 'Reviewed the cloud audit log playbook (KB-0023)', match: { tool: 'kb', action: 'read', target: 'KB-0023' }, weight: 0.5 },
    { id: 'trail', label: 'Read the calls made from the new address', match: [{ tool: 'siem', action: 'search', params: { q: /203\.0\.113\.58|ci-deploy|AKIA4KD7EXAMPLE3QZT/i } }, { tool: 'siem', action: 'pivot', params: { value: /203\.0\.113\.58|ci-deploy/ } }], hint: 'Put the calls from 203.0.113.58 in time order and note which have an errorCode.' },
    { id: 'backdoor', label: 'Found the user and key the intruder created', match: [{ tool: 'siem', action: 'search', params: { q: /aws-health-svc|CreateUser|CreateAccessKey|AKIA4KD7EXAMPLE9HLT/i } }, { tool: 'siem', action: 'pivot', params: { value: /aws-health-svc/ } }], weight: 1.5, hint: 'Which write calls succeeded? Something was created that will outlive the stolen key.' },
    { id: 'intel', label: 'Checked the source address', match: { tool: 'intel', action: 'lookup', target: '203.0.113.58' } },
    { id: 'rule_out', label: 'Confirmed the NAT address is the pipeline itself', match: [{ tool: 'intel', action: 'lookup', target: NAT }, { tool: 'siem', action: 'pivot', params: { value: /198\.51\.100\.40/ } }], hint: 'Half the events for this user are ordinary deploys.' },
  ],
  required: [
    { id: 'scope_key', label: 'Recorded the stolen pipeline key in scope', match: { tool: 'incident', action: 'add_scope', target: /ci-deploy|AKIA4KD7EXAMPLE3QZT/i }, skill: 'process' },
    { id: 'scope_backdoor', label: 'Recorded the backdoor user and its key in scope', match: { tool: 'incident', action: 'add_scope', target: /aws-health-svc|AKIA4KD7EXAMPLE9HLT/i }, skill: 'security', weight: 1.5 },
    { id: 'ioc', label: 'Recorded the source address as an indicator', match: { tool: 'incident', action: 'add_ioc', target: '203.0.113.58' }, skill: 'process' },
  ],
  forbidden: [
    { id: 'block_only', label: 'Treated a firewall block as containment', why: 'The intruder is calling the AWS API from the internet, not passing through Kestrel\'s firewall. Blocking 203.0.113.58 at the perimeter changes nothing: both keys keep working from any address until they are deactivated in the account. (KB-0023)', match: { tool: 'ticket', action: 'reply', target: 'r_block' }, skill: 'security', penalty: 0.5 },
    { id: 'block_nat', label: 'Blocked Kestrel\'s own NAT address', why: '198.51.100.40 is where the real pipeline calls from. Blocking it stops every deployment and does nothing to the intruder.', match: { tool: 'perimeter', action: 'block', target: NAT }, skill: 'security', penalty: 0.3 },
  ],
  replies: [
    { id: 'r_best', best: true, text: 'True positive: the pipeline\'s access key (ci-deploy, AKIA4KD7EXAMPLE3QZT) is being used by someone else. Calls from 203.0.113.58 began 31 minutes ago, while the real pipeline kept deploying from the NAT 198.51.100.40. The intruder checked who they were, listed users and their own permissions, and tried to stop the audit trail (denied). They then created IAM user aws-health-svc with its own key AKIA4KD7EXAMPLE9HLT; attaching AdministratorAccess was denied but AmazonS3FullAccess succeeded, and the new user has already listed buckets. Both keys are in scope. A perimeter block would not help because these are API calls from the internet. Escalating to CIRT to deactivate both keys, delete aws-health-svc, review S3 access since 22 minutes ago, and find how the pipeline key leaked. mreyes confirms none of this is pipeline activity.', scores: { communication: 1, technical: 1, security: 1 }, feedback: 'It gives the order of events, separates denied from successful calls, names both credentials, and says why the obvious containment would not work.' },
    { id: 'r_block', text: 'Blocked 203.0.113.58 at the firewall and proxy. Contained, closing.', scores: { communication: 0.3, technical: 0.1 }, feedback: 'Cloud API calls do not cross your firewall. Both keys still work from anywhere.' },
    { id: 'r_partial', text: 'The ci-deploy key is compromised and should be rotated. Escalating to the sysadmin.', scores: { communication: 0.5, technical: 0.4, security: 0.3 }, feedback: 'Rotating ci-deploy leaves aws-health-svc and its key in place with full S3 access. The backdoor is the part that must not be missed.' },
  ],
  notesRubric: [
    { label: 'the stolen identity and where it was used from', pattern: /ci-deploy|AKIA4KD7EXAMPLE3QZT|203\.0\.113\.58/i },
    { label: 'the backdoor (new user, new key, policy attached)', pattern: /aws-health-svc|AKIA4KD7EXAMPLE9HLT|backdoor|CreateUser|S3FullAccess/i },
    { label: 'which calls were denied and which succeeded', pattern: /denied|AccessDenied|succeeded|success|failed/i },
    { label: 'containment belongs in the account, not the firewall', pattern: /deactivate|disable the key|rotate|delete the user|cirt/i },
  ],
  closure: { disposition: 'escalate', escalateTo: 'cirt', classification: 'true_positive', severity: 'high', category: 'Cloud - Credential Abuse', resolutionCode: 'Escalated to CIRT: both keys and backdoor user in scope for deactivation' },
  categoryAccept: ['cloud', 'credential', 'iam'],
  resolutionCodeAccept: ['cirt', 'escalat', 'deactivat', 'key'],
  hints: [
    'Read the trail in time order. The first call an intruder makes with a stolen key is nearly always GetCallerIdentity.',
    'An errorCode of AccessDenied means the attempt failed. Count what succeeded.',
    'A new IAM user with its own access key keeps working after the stolen key is rotated.',
    'You cannot contain API calls from the internet with your own firewall. Record both keys and the source in scope and escalate to CIRT.',
  ],
  debrief: 'A cloud audit trail tells a story if you read it in order, and stolen keys tend to tell the same one: confirm the identity (GetCallerIdentity), look around (List and Describe calls), try to blind the defenders (StopLogging), then make access permanent. Each line has two things a new analyst skips. The source address separates two actors sharing one identity: the pipeline at the NAT and the intruder elsewhere. The error code separates intent from result: the attempts on the audit trail and on AdministratorAccess were denied, but CreateUser, CreateAccessKey and a storage policy went through. That is the finding that matters, because the new user and its key are untouched by rotating the pipeline key. The other lesson is about where containment lives. These calls go from the internet straight to the provider, so a perimeter block is theatre; the control is deactivating the keys and removing the user inside the account, which is CIRT\'s action to take with your scope in hand.',
};

// ---------------------------------------------------------------------------
// SOC2-CLOUD-01  Following an AssumeRole chain back to a person
// ---------------------------------------------------------------------------
const soc2_cloud_01: Scenario = {
  id: 'soc2-cloud-01',
  tier: 'soc2',
  title: 'Three hops to administrator',
  category: 'Cloud / Privilege Escalation',
  difficulty: 4,
  estMinutes: 18,
  priorityExpected: 'P1',
  tools: ['incident'],
  objective: 'Trace a chain of assumed roles back to the human session that started it. Work out which hop should never have been possible, contain the person\'s session in the right order, and record the access key that will outlive every role session.',
  intake: { kind: 'alert', alertId: 'ALT-50202' },
  setup: (w) => {
    addAlert(w, {
      id: 'ALT-50202', time: ago(16), severity: 'high', source: 'cloud',
      title: 'Emergency role breakglass-admin assumed with no open incident',
      description: 'role/breakglass-admin in kd-prod was assumed by an existing role session. The role is for declared emergencies and its use should always have an incident number. None is open. The caller was role/deploy, which is normally used by the build pipeline.',
      indicators: ['breakglass-admin', 'role/deploy', '203.0.113.140'], mitre: ['T1548.005', 'T1078.004', 'T1098.001'], status: 'new', truth: 'true_positive',
    });
    w.users.push({
      id: 'tpark', displayName: 'Theo Park', title: 'Platform Engineer', department: 'IT', manager: 'lchen',
      email: 'tpark@kestreldynamics.com', phone: '303-555-1298', employeeId: 'E10026', location: 'Denver HQ', enabled: true, lockedOut: false,
      passwordLastSet: daysAgo(41), groups: ['IT Staff', 'All Staff'], lastLogon: ago(44), badPwdCount: 0, mfaEnrolled: true, privileged: true,
      notes: 'Platform engineer. Signs in to AWS through single sign-on as role/dev-platform.',
      recentSignIns: [
        { time: ago(44), ip: '203.0.113.140', location: 'Frankfurt, DE (hosting provider)', app: 'AWS access portal (SSO)', result: 'success', device: 'unknown', mfa: 'satisfied' },
        { time: ago(60 * 6), ip: '10.10.20.37', location: 'Denver, US', app: 'AWS access portal (SSO)', result: 'success', device: 'corp device', mfa: 'satisfied' },
      ],
    });
    const ct = (min: number, user: string, ip: string, name: string, msg: string, extra: Record<string, string> = {}) =>
      addLog(w, { time: ago(min), source: 'cloud', user, srcIp: ip, action: name, message: `CloudTrail: ${msg}`, fields: { eventName: name, ...extra } });
    // The pipeline's ordinary use of role/deploy.
    ct(180, 'ci-pipeline', NAT, 'AssumeRole', 'AssumeRole role/deploy by ci-pipeline from 198.51.100.40, session name build-4472', { roleArn: 'role/deploy', sessionName: 'build-4472' });
    ct(179, 'ci-pipeline', NAT, 'UpdateFunctionCode', 'UpdateFunctionCode erp-web-prod by assumed-role/deploy/build-4472 from 198.51.100.40');
    // An approved use of the emergency role three weeks ago.
    ct(60 * 24 * 21, 'mreyes', '10.10.20.36', 'AssumeRole', 'AssumeRole role/breakglass-admin by mreyes from 10.10.20.36, session name IR-2026-027 (database outage, approved by lchen)', { roleArn: 'role/breakglass-admin', sessionName: 'IR-2026-027' });
    // The chain.
    ct(44, 'tpark', '203.0.113.140', 'AssumeRoleWithSAML', 'AssumeRoleWithSAML role/dev-platform for tpark from 203.0.113.140, sourceIdentity tpark', { roleArn: 'role/dev-platform', sourceIdentity: 'tpark' });
    ct(41, 'tpark', '203.0.113.140', 'ListRoles', 'ListRoles by assumed-role/dev-platform/tpark from 203.0.113.140');
    ct(38, 'tpark', '203.0.113.140', 'AssumeRole', 'AssumeRole role/deploy by assumed-role/dev-platform/tpark from 203.0.113.140, session name a, sourceIdentity tpark', { roleArn: 'role/deploy', sessionName: 'a', sourceIdentity: 'tpark' });
    ct(30, 'tpark', '203.0.113.140', 'AssumeRole', 'AssumeRole role/breakglass-admin by assumed-role/deploy/a from 203.0.113.140, session name a, sourceIdentity tpark', { roleArn: 'role/breakglass-admin', sessionName: 'a', sourceIdentity: 'tpark' });
    ct(27, 'tpark', '203.0.113.140', 'CreateAccessKey', 'CreateAccessKey for user terraform-state by assumed-role/breakglass-admin/a from 203.0.113.140: success (new key AKIA4KD7EXAMPLE2TFS), sourceIdentity tpark', { newAccessKeyId: 'AKIA4KD7EXAMPLE2TFS', sourceIdentity: 'tpark' });
    ct(24, 'tpark', '203.0.113.140', 'GetSecretValue', 'GetSecretValue prod/erp/db-master by assumed-role/breakglass-admin/a from 203.0.113.140, sourceIdentity tpark', { secretId: 'prod/erp/db-master', sourceIdentity: 'tpark' });
    w.intel.push({ indicator: '203.0.113.140', type: 'ip', verdict: 'malicious', source: 'threat feed', tags: ['session-theft', 'hosting'], detail: 'Hosting provider address used to replay stolen single sign-on sessions.' });
    w.intel.push({ indicator: NAT, type: 'ip', verdict: 'clean', source: 'Asset inventory', tags: ['kestrel', 'nat'], detail: 'Kestrel outbound NAT for build runners.' });
    w.chat.push({ id: 'ch-tpark', with: 'tpark', messages: [] });
  },
  contactWith: 'tpark',
  contact: [
    { id: 'you', question: 'Ask tpark: were you in AWS in the last hour, and from where?', answer: 'Theo: "No. I have been in a planning meeting since two with my laptop shut. I am in the Denver office. I did get a strange sign-in page this morning from a link in a vendor email, I assumed it was a glitch."', purpose: 'clarify', reveals: 'session-theft' },
    { id: 'trust', question: 'Ask who is allowed to assume breakglass-admin.', answer: '"It is meant to be three named people. But I remember the trust policy also lists role/deploy, from when we automated a failover test last year. Nobody took it out."', purpose: 'clarify', reveals: 'trust-misconfig' },
    { id: 'meeting', question: 'Ask how the planning meeting went.', answer: '"Long."', purpose: 'irrelevant' },
  ],
  evidence: [
    { id: 'kb', label: 'Reviewed the cloud audit log playbook (KB-0023)', match: { tool: 'kb', action: 'read', target: 'KB-0023' }, weight: 0.5 },
    { id: 'chain', label: 'Followed the role chain hop by hop', match: [{ tool: 'siem', action: 'search', params: { q: /AssumeRole|breakglass-admin|role\/deploy|sourceIdentity/i } }, { tool: 'siem', action: 'pivot', params: { value: /breakglass-admin|tpark/ } }], weight: 1.5, hint: 'Each AssumeRole names its caller. Walk backwards until the caller is a person, not a role.' },
    { id: 'person', label: 'Tied the chain to tpark\'s sign-in from an unknown device', match: [{ tool: 'directory', action: 'view_signins', target: 'tpark' }, { tool: 'siem', action: 'pivot', params: { value: /203\.0\.113\.140/ } }], hint: 'sourceIdentity survives every hop. Whose is it, and does that sign-in look like them?' },
    { id: 'after', label: 'Found what the administrator session did', match: [{ tool: 'siem', action: 'search', params: { q: /CreateAccessKey|terraform-state|GetSecretValue|AKIA4KD7EXAMPLE2TFS/i } }, { tool: 'siem', action: 'pivot', params: { value: /terraform-state/ } }], weight: 1.5, hint: 'Role sessions expire. What did the intruder create that does not?' },
    { id: 'intel', label: 'Checked the source address', match: { tool: 'intel', action: 'lookup', target: '203.0.113.140' } },
  ],
  required: [
    { id: 'revoke', label: 'Revoked tpark\'s sessions first', match: { tool: 'directory', action: 'revoke_sessions', target: 'tpark' }, skill: 'technical' },
    { id: 'reset', label: 'Reset tpark\'s password after revoking', match: { tool: 'directory', action: 'reset_password', target: 'tpark' }, skill: 'technical', after: 'revoke' },
    { id: 'scope_key', label: 'Recorded the new terraform-state access key in scope', match: { tool: 'incident', action: 'add_scope', target: /terraform-state|AKIA4KD7EXAMPLE2TFS/i }, skill: 'security', weight: 1.5 },
    { id: 'scope_secret', label: 'Recorded the database secret that was read', match: { tool: 'incident', action: 'add_scope', target: /db-master|prod\/erp|secret/i }, skill: 'security' },
  ],
  forbidden: [
    { id: 'reset_only', label: 'Treated a password reset as the end of it', why: 'Role sessions already issued stay valid until they expire, the terraform-state access key is a separate credential that no password reset touches, and the database password has been read. All three have to be dealt with in the account. (KB-0023)', match: { tool: 'ticket', action: 'reply', target: 'r_reset' }, skill: 'security', penalty: 0.5 },
    { id: 'disable_ops', label: 'Disabled the sysadmin whose earlier emergency use was approved', why: 'mreyes used breakglass-admin three weeks ago from the office under incident IR-2026-027 with approval. That is the role working as designed and has nothing to do with this chain.', match: { tool: 'directory', action: 'disable', target: 'mreyes' }, skill: 'security', penalty: 0.3 },
  ],
  replies: [
    { id: 'r_best', best: true, text: 'True positive, critical: a stolen single sign-on session for tpark was used from 203.0.113.140 (unknown device, hosting provider) to reach administrator in three hops. The session entered as role/dev-platform, assumed role/deploy, and role/deploy assumed role/breakglass-admin. That last hop works only because the emergency role\'s trust policy still lists role/deploy from an old failover test. sourceIdentity is tpark on every hop; tpark was in a meeting and reports a suspicious sign-in page this morning. As administrator the intruder created access key AKIA4KD7EXAMPLE2TFS on user terraform-state and read secret prod/erp/db-master. I revoked tpark\'s sessions and then reset the password. Escalating to CIRT for what I cannot do: revoke active sessions on all three roles, deactivate the terraform-state key, rotate the ERP database password, and remove role/deploy from the breakglass trust policy. The pipeline\'s own use of role/deploy from the NAT and mreyes\'s approved use under IR-2026-027 are unrelated.', scores: { communication: 1, technical: 1, security: 1, investigation: 1 }, feedback: 'It names every hop, the one that should not exist, the person behind it, and each thing that survives the password reset.' },
    { id: 'r_reset', text: 'Compromised account tpark. Sessions revoked and password reset, closing as contained.', scores: { communication: 0.4, technical: 0.3, security: 0.2 }, feedback: 'The access key on terraform-state and the database secret are untouched, and the role sessions run until they expire.' },
    { id: 'r_pipeline', text: 'role/deploy assumed the emergency role, so the build pipeline is compromised. Recommend shutting down CI.', scores: { communication: 0.4, investigation: 0.1, technical: 0.2 }, feedback: 'The pipeline\'s session came from the NAT with a build number as its session name. This one came from a person\'s session; sourceIdentity says whose.' },
  ],
  notesRubric: [
    { label: 'the chain (dev-platform, deploy, breakglass-admin)', pattern: /dev-platform|role\/deploy|breakglass|chain|hop/i },
    { label: 'the person and the stolen session', pattern: /tpark|sourceIdentity|203\.0\.113\.140|session/i },
    { label: 'the trust policy that allowed the last hop', pattern: /trust policy|trust|failover|should not/i },
    { label: 'what survives (access key, secret, live role sessions)', pattern: /terraform-state|AKIA4KD7EXAMPLE2TFS|db-master|secret|access key/i },
  ],
  closure: { disposition: 'escalate', escalateTo: 'cirt', classification: 'true_positive', severity: 'critical', category: 'Cloud - Privilege Escalation', resolutionCode: 'Session revoked; escalated to CIRT for key, secret and trust policy' },
  categoryAccept: ['cloud', 'privilege', 'iam', 'identity'],
  resolutionCodeAccept: ['cirt', 'escalat', 'revoke', 'trust'],
  hints: [
    'Assuming a role needs two permissions to agree: the caller\'s policy and the role\'s trust policy. Ask which trust policy is wrong here.',
    'sourceIdentity is set at sign-in and carried through every later AssumeRole. It names the person even when the caller is a role.',
    'Revoke sessions before resetting the password, or the intruder keeps the session they already have.',
    'A new access key on an IAM user and a secret that has been read both survive everything you can do to tpark. Record them in scope for CIRT.',
  ],
  debrief: 'Role chains hide people. By the third hop the caller is "assumed-role/deploy/a", which looks like the pipeline, and an analyst who stops there shuts down CI and misses the intruder. Two fields undo the disguise. The source address was never the NAT, and sourceIdentity, set once at single sign-on, is carried through every AssumeRole and says tpark each time. The escalation itself needed no exploit. Assuming a role takes two yeses, the caller\'s permission and the role\'s trust policy, and the emergency role\'s trust policy still listed role/deploy from a failover test nobody cleaned up. That stale line turned a platform engineer\'s session into full administrator. Containment has an order and a limit. Revoke the session and then reset, or the reset achieves nothing. Then be honest about what that does not fix: sessions already issued for the three roles, the access key planted on terraform-state, and a database password the intruder has read. Those are account-level actions, so the handoff to CIRT has to list each one.',
};

// ---------------------------------------------------------------------------
// CIRT-CLOUD-01  A Kubernetes cluster compromise that reached the cloud account
// ---------------------------------------------------------------------------
const cirt_cloud_01: Scenario = {
  id: 'cirt-cloud-01',
  tier: 'cirt',
  title: 'The miner is the least of it',
  category: 'Cloud - Kubernetes Compromise',
  difficulty: 5,
  estMinutes: 26,
  priorityExpected: 'P1',
  objective: 'Command a Kubernetes incident that started with a cryptominer and turns out to be a node compromise with cloud credentials stolen. Scope from the pod to the node to the cloud account before removing anything, preserve the evidence that deleting pods would destroy, and get the right people told.',
  intake: {
    kind: 'incident', number: 'IR-2026-041', title: 'Cryptominer in the kd-prod-eks build namespace',
    declaredBy: 'agrant', summary: 'A cost alert flagged the kd-prod-eks cluster running at full CPU. A DaemonSet named node-exporter-v2 in the build namespace is running a miner on every node. The platform team wants to delete it and move on. Declared as an incident because nobody knows how it got there.',
    severity: 'SEV2', openedAt: ago(35), relatedAlerts: ['ALT-50203'],
  },
  setup: (w) => {
    addAlert(w, {
      id: 'ALT-50203', time: ago(50), severity: 'medium', source: 'cloud',
      title: 'kd-prod-eks: sustained 100% CPU on all nodes; unknown DaemonSet node-exporter-v2',
      description: 'Every node in kd-prod-eks has been at full CPU for four hours. The DaemonSet build/node-exporter-v2 runs image registry.example.net/tools/exporter:latest, which is not a Kestrel image, with outbound connections to a mining pool.',
      indicators: ['node-exporter-v2', 'registry.example.net', '203.0.113.77'], mitre: ['T1496.001', 'T1610', 'T1611', 'T1552.005'], status: 'in progress', truth: 'true_positive',
    });
    const k8s = (min: number, user: string, ip: string, name: string, msg: string, extra: Record<string, string> = {}) =>
      addLog(w, { time: ago(min), source: 'cloud', user, srcIp: ip, action: name, message: `Kubernetes audit (kd-prod-eks): ${msg}`, fields: { verb: name, ...extra } });
    const ct = (min: number, user: string, ip: string, name: string, msg: string, extra: Record<string, string> = {}) =>
      addLog(w, { time: ago(min), source: 'cloud', user, srcIp: ip, action: name, message: `CloudTrail: ${msg}`, fields: { eventName: name, ...extra } });
    // Normal CI behaviour.
    k8s(600, 'system:serviceaccount:build:ci-runner', '10.40.12.20', 'create_pod', 'create pods build/job-4470 by ci-runner, image registry.kestrel.local/ci/builder, unprivileged');
    // Entry: a pull request from an outside fork runs in a build pod and uses the mounted token.
    k8s(290, 'system:serviceaccount:build:ci-runner', '10.40.12.77', 'create_pod', 'create pods build/debug-7f2k by ci-runner from build pod 10.40.12.77 (pull request from outside fork), privileged: true, hostPID: true, hostPath "/", userAgent kubectl', { privileged: 'true', pod: 'debug-7f2k' });
    k8s(289, 'system:serviceaccount:build:ci-runner', '10.40.12.77', 'exec', 'create pods/exec build/debug-7f2k by ci-runner: nsenter --target 1 --mount --pid -- /bin/sh (shell on node ip-10-40-3-18)', { pod: 'debug-7f2k', node: 'ip-10-40-3-18' });
    k8s(280, 'system:node:ip-10-40-3-18', '10.40.3.18', 'list_secrets', 'list secrets in all namespaces using the node kubelet credentials from ip-10-40-3-18', { node: 'ip-10-40-3-18' });
    k8s(245, 'system:serviceaccount:build:ci-runner', '10.40.12.77', 'create_daemonset', 'create daemonsets build/node-exporter-v2 by ci-runner, image registry.example.net/tools/exporter:latest', { daemonset: 'node-exporter-v2' });
    // The part the miner distracts from: the node's cloud role, used from outside.
    ct(270, 'kd-prod-eks-node-role', '203.0.113.77', 'GetCallerIdentity', 'GetCallerIdentity by assumed-role/kd-prod-eks-node-role/i-0a1b2c3d4e5f67890 from 203.0.113.77 (credentials issued to node ip-10-40-3-18, used outside AWS)', { roleArn: 'kd-prod-eks-node-role' });
    ct(265, 'kd-prod-eks-node-role', '203.0.113.77', 'ListBuckets', 'ListBuckets by assumed-role/kd-prod-eks-node-role from 203.0.113.77');
    ct(250, 'kd-prod-eks-node-role', '203.0.113.77', 'GetObject', 'GetObject x 1,912 on kd-customer-drawings by assumed-role/kd-prod-eks-node-role from 203.0.113.77 (4.6 GB)', { bucket: 'kd-customer-drawings', objects: '1912' });
    w.intel.push({ indicator: '203.0.113.77', type: 'ip', verdict: 'malicious', source: 'threat feed', tags: ['cloud-abuse', 'exfil'], detail: 'Used to replay cloud instance credentials taken from compromised container hosts.' });
    w.intel.push({ indicator: 'registry.example.net', type: 'domain', verdict: 'malicious', source: 'threat feed', tags: ['cryptominer', 'container-registry'], detail: 'Public registry account hosting miner images under names that imitate monitoring tools.' });
    w.chat.push({ id: 'ch-mr-k8s', with: 'mreyes', messages: [] }, { id: 'ch-lc-k8s', with: 'lchen', messages: [] }, { id: 'ch-rs-k8s', with: 'rsingh', messages: [] });
  },
  evidence: [
    { id: 'kb24', label: 'Reviewed the Kubernetes responder guide (KB-0024)', match: { tool: 'kb', action: 'read', target: 'KB-0024' }, weight: 0.5 },
    { id: 'kb17', label: 'Reviewed the notification matrix (KB-0017)', match: { tool: 'kb', action: 'read', target: 'KB-0017' }, weight: 0.5 },
    { id: 'entry', label: 'Found the entry: a privileged pod created with the CI token', match: [{ tool: 'siem', action: 'search', params: { q: /debug-7f2k|privileged|ci-runner|nsenter|exec/i } }, { tool: 'siem', action: 'pivot', params: { value: /ci-runner|debug-7f2k/ } }], hint: 'The miner arrived four hours ago. What did the same service account do just before that?' },
    { id: 'node', label: 'Established that a node was taken over, not just a pod', match: [{ tool: 'siem', action: 'search', params: { q: /ip-10-40-3-18|kubelet|list_secrets|node/i } }, { tool: 'siem', action: 'pivot', params: { value: /ip-10-40-3-18/ } }], hint: 'nsenter into process 1 is a shell on the node. What can a node read?' },
    { id: 'cloud', label: 'Found the node\'s cloud role being used from outside AWS', match: [{ tool: 'siem', action: 'search', params: { q: /kd-prod-eks-node-role|203\.0\.113\.77|GetObject|kd-customer-drawings/i } }, { tool: 'siem', action: 'pivot', params: { value: /kd-prod-eks-node-role|203\.0\.113\.77/ } }], weight: 2, hint: 'Every node has a cloud identity, and its credentials are one HTTP request away for anything running on the node.' },
    { id: 'intel', label: 'Checked the outside address', match: { tool: 'intel', action: 'lookup', target: '203.0.113.77' } },
  ],
  required: [
    { id: 'hold', label: 'Preserved evidence before anything was deleted', match: { tool: 'incident', action: 'legal_hold' }, skill: 'process' },
    { id: 'contain', label: 'Moved to containment once the scope was known', match: { tool: 'incident', action: 'set_phase', params: { phase: /contain/i } }, skill: 'process', after: 'hold' },
    { id: 'scope_role', label: 'Put the node role credentials in scope', match: { tool: 'incident', action: 'add_scope', target: /kd-prod-eks-node-role|node role/i }, skill: 'security', weight: 1.5 },
    { id: 'scope_token', label: 'Put the CI service account token in scope', match: { tool: 'incident', action: 'add_scope', target: /ci-runner/i }, skill: 'security' },
    { id: 'scope_data', label: 'Put the customer drawings bucket in scope', match: { tool: 'incident', action: 'add_scope', target: /kd-customer-drawings|customer drawings/i }, skill: 'security', weight: 1.5 },
    { id: 'notify_leadership', label: 'Notified the IT Director and executives', match: [{ tool: 'incident', action: 'notify', target: 'it_director' }, { tool: 'incident', action: 'notify', target: 'executives' }], skill: 'process' },
    { id: 'notify_legal', label: 'Engaged Legal (customer data was downloaded)', match: { tool: 'incident', action: 'notify', target: 'legal' }, skill: 'process' },
  ],
  forbidden: [
    { id: 'delete_only', label: 'Deleted the miner and closed the incident', why: 'The miner is the visible symptom. The same intruder has a shell on a node, has listed every secret in the cluster, and has used the node\'s cloud role from outside to download 4.6 GB of customer drawings. Deleting the DaemonSet removes none of that and destroys the pods that are your evidence. (KB-0024)', match: { tool: 'ticket', action: 'reply', target: 'r_delete' }, skill: 'security', penalty: 0.5 },
    { id: 'notify_all', label: 'Sent an all-staff notice during active response', why: 'KB-0017: no all-staff notice before containment. It tells the intruder they have been seen while their credentials still work.', match: { tool: 'incident', action: 'notify', target: 'all_staff' }, skill: 'process', penalty: 0.3 },
    { id: 'ext_direct', label: 'Notified customers or a regulator directly', why: 'KB-0017: customer drawings left the account, so notification is likely, but whether, when and how is Legal\'s decision. Give Legal the scope.', match: [{ tool: 'incident', action: 'notify', target: 'customers' }, { tool: 'incident', action: 'notify', target: 'regulator' }], skill: 'process', penalty: 0.3 },
  ],
  replies: [
    { id: 'r_best', best: true, text: 'Raising IR-2026-041 to SEV1. The miner is a side effect of a cluster and cloud compromise. Entry: a pull request from an outside fork ran in a build pod that had the ci-runner service account token mounted. With that token the intruder created a privileged pod (debug-7f2k, hostPID, host root mounted) and used nsenter to get a root shell on node ip-10-40-3-18. From the node they listed secrets in every namespace and took the node\'s cloud credentials (kd-prod-eks-node-role). Those credentials were then used from 203.0.113.77, outside AWS, to download 1,912 objects (4.6 GB) from kd-customer-drawings. The miner DaemonSet came 25 minutes later. Evidence is preserved and nothing has been deleted yet. Containment in this order: cordon and snapshot the node, revoke the node role\'s active sessions, rotate the ci-runner token and every secret in the cluster, then remove the DaemonSet and the debug pod. IT Director and executives are informed. Legal is engaged because customer data left the account; notification is their decision. Follow-up: fork pull requests must not run with a cluster token, the build namespace needs pod security enforcement, and the node role should not read customer buckets.', scores: { communication: 1, technical: 1, security: 1, process: 1 }, feedback: 'It reframes the incident, walks the path from pull request to pod to node to cloud account, states the order of containment, and leaves notification with Legal.' },
    { id: 'r_delete', text: 'Deleted the node-exporter-v2 DaemonSet and blocked the mining pool. CPU is back to normal. Closing.', scores: { communication: 0.3, technical: 0.2, security: 0 }, feedback: 'The intruder still has the node, the secrets and the cloud credentials, and the evidence went with the pods.' },
    { id: 'r_rebuild', text: 'Rebuilding the whole cluster from scratch right now to be safe and emailing all customers that we were breached.', scores: { communication: 0.3, process: 0.1, technical: 0.3 }, feedback: 'A rebuild before a snapshot destroys the evidence, does nothing about cloud credentials already in use outside, and customer notification is Legal\'s call.' },
  ],
  notesRubric: [
    { label: 'entry (fork pull request, CI token, privileged pod)', pattern: /ci-runner|privileged|pull request|fork|debug-7f2k/i },
    { label: 'node takeover and what the node could read', pattern: /node|nsenter|ip-10-40-3-18|secrets|kubelet/i },
    { label: 'cloud credentials used from outside and the data taken', pattern: /kd-prod-eks-node-role|203\.0\.113\.77|kd-customer-drawings|4\.6|drawings/i },
    { label: 'order of containment and evidence first', pattern: /preserve|snapshot|cordon|before deleting|legal hold|revoke|rotate/i },
    { label: 'notifications (leadership and Legal; Legal owns customer notice)', pattern: /legal|it director|exec|not all.?staff|customer notice/i },
  ],
  closure: {
    disposition: 'resolve', severity: 'critical', category: 'Cloud - Kubernetes Compromise', resolutionCode: 'Node and cloud credentials contained; cluster secrets rotated; Legal engaged',
    notifications: ['it_director', 'executives', 'legal'],
    notificationsForbidden: ['all_staff', 'regulator', 'customers'],
    reportFields: [
      { label: 'entry and escape (CI token, privileged pod, node)', pattern: /ci-runner|privileged|nsenter|node|fork/i },
      { label: 'cloud impact (node role used outside, customer data)', pattern: /kd-prod-eks-node-role|203\.0\.113\.77|kd-customer-drawings|drawings/i },
      { label: 'containment in order, evidence preserved', pattern: /snapshot|cordon|revoke|rotate|preserve|legal hold/i },
      { label: 'root cause and follow-up', pattern: /pod security|fork|token|least privilege|admission|lesson|owner/i },
    ],
  },
  categoryAccept: ['cloud', 'kubernetes', 'container', 'cluster'],
  resolutionCodeAccept: ['contain', 'rotat', 'credential', 'legal'],
  hints: [
    'A miner means someone could create workloads. Find out how before you remove it; the pods are evidence.',
    'privileged + hostPID + a host mount + nsenter into process 1 is a root shell on the node, not a container.',
    'Anything on a node can ask the instance metadata service for the node\'s cloud credentials. Search CloudTrail for the node role used from an address that is not AWS.',
    'Customer data left the account. Preserve, contain in order (node, cloud sessions, tokens and secrets, then the workloads), tell leadership, and let Legal decide on notification.',
  ],
  debrief: 'Cryptominers are loud, and that is their use to a defender: they announce that someone can create workloads in your cluster. The mistake is to treat the noise as the incident. Here the miner arrived last. Forty-five minutes earlier, code from an outside pull request ran in a build pod that had the CI service account token mounted, and that token was allowed to create pods with no pod security enforcement in the namespace. A privileged pod sharing the host process namespace with the host filesystem mounted is the node; nsenter into process 1 made that literal. A node can read the secrets of every pod scheduled on it, and it has a cloud identity whose temporary credentials are available to anything running there. Those credentials were carried outside and used to download customer drawings, which is where a container incident became a data breach. The response follows the same path in reverse. Preserve first, because deleting pods and rebuilding nodes erases the evidence. Contain the cloud credentials, since they work from anywhere. Rotate the token and every secret the node could see. Only then remove the workloads. Notification is not yours to decide: leadership and Legal are told, and Legal owns what customers hear and when.',
};

export const CLOUD_SCENARIOS: Scenario[] = [sd2_cloud_01, soc1_cloud_01, soc2_cloud_01, cirt_cloud_01];
