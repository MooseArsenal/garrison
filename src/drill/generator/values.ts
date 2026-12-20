// Sampled values for generated alerts. Everything here is a reserved
// documentation value or plainly invented:
//   - addresses: RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and
//     RFC 3849 (2001:db8::/32) only. No private or routable addresses.
//   - names: example.com / example.net / example.org (RFC 2606) for anything
//     outside the company, and the reserved .test top-level domain for its
//     own hosts.
//   - people: "demo." accounts, so nobody could mistake one for a real user.
// src/drill/validate.ts (generatedProblems) rejects an alert that strays.

import { intBetween, pick, type Rng } from '../rng';

export interface Values {
  /** Workstation, fully qualified, and its short name. */
  ws: string; wsShort: string;
  srv: string; srvShort: string;
  /** An ordinary employee: account name, mail address and department. */
  user: string; mail: string; dept: string;
  /** A second ordinary employee. */
  user2: string;
  /** An IT administrator account. */
  admin: string;
  /** Outside addresses (documentation ranges). */
  ip: string; ip2: string; ip6: string;
  /** The company's own internet egress address (also a documentation address). */
  egress: string;
  /** An outside domain. */
  domain: string;
  change: string; request: string;
  date: string; time: string; hhmm: string;
  /** hh:mm a few minutes before `time`. */
  earlier: string;
  /** hh:mm the given number of minutes (under 60) before `time`. */
  ago: (minutes: number) => string;
  n: (min: number, max: number) => number;
  pick: <T>(items: readonly T[]) => T;
}

const SURNAMES = ['harlow', 'quill', 'marsh', 'tavish', 'wren', 'okoro', 'lind', 'vance', 'ibarra', 'sorrel', 'fenn', 'castel', 'brandt', 'nakai'];
const ADMINS = ['pike', 'rowan', 'stell', 'amato'];
const DEPTS = ['Accounts Payable', 'Sales Operations', 'Human Resources', 'Facilities', 'Marketing', 'Customer Support', 'Procurement'];
const SERVER_ROLES = ['APP', 'FS', 'WEB', 'DB', 'PRN'];
const DOMAIN_A = ['cdn', 'files', 'portal', 'update', 'sync', 'docs', 'assets', 'static'];
const DOMAIN_B = ['relay', 'share', 'hub', 'desk', 'gate', 'store', 'node'];
const NETS = ['192.0.2.', '198.51.100.', '203.0.113.'];

const two = (n: number) => String(n).padStart(2, '0');

export function sampleValues(rng: Rng): Values {
  const wsShort = `LT-${intBetween(rng, 1000, 9899)}`;
  const srvShort = `SRV-${pick(rng, SERVER_ROLES)}-${two(intBetween(rng, 1, 19))}`;
  const surname = pick(rng, SURNAMES);
  let other = pick(rng, SURNAMES);
  if (other === surname) other = SURNAMES[(SURNAMES.indexOf(surname) + 1) % SURNAMES.length];
  const address = () => `${pick(rng, NETS)}${intBetween(rng, 2, 253)}`;
  // outside addresses never collide with each other or with the office egress (198.51.100.2-30)
  const outside = () => { const a = address(); return /^198\.51\.100\.([2-9]|[12]\d|30)$/.test(a) ? `198.51.100.${intBetween(rng, 40, 253)}` : a; };
  const ip = outside();
  let ip2 = outside();
  if (ip2 === ip) ip2 = `203.0.113.${ip.endsWith('.77') ? 78 : 77}`;
  const hex = () => intBetween(rng, 0x10, 0xfffe).toString(16);
  // a fixed training month; the day and time of day vary with the seed
  const day = intBetween(rng, 2, 27);
  // from 01:06 onward, so "up to an hour earlier" never crosses midnight
  const hour = intBetween(rng, 1, 23), minute = intBetween(rng, 6, 59), second = intBetween(rng, 0, 59);
  const ago = (minutes: number) => { const t = hour * 60 + minute - Math.max(0, Math.min(59, Math.round(minutes))); return `${two(Math.floor(t / 60))}:${two(t % 60)}`; };
  return {
    ws: `${wsShort}.kestrel.test`, wsShort,
    srv: `${srvShort}.kestrel.test`, srvShort,
    user: `demo.${surname}`, mail: `demo.${surname}@kestrel.example.com`, dept: pick(rng, DEPTS),
    user2: `demo.${other}`,
    admin: `adm.demo.${pick(rng, ADMINS)}`,
    ip, ip2, ip6: `2001:db8:${hex()}:${hex()}::${hex()}`,
    egress: `198.51.100.${intBetween(rng, 2, 30)}`,
    domain: `${pick(rng, DOMAIN_A)}-${pick(rng, DOMAIN_B)}.example.${pick(rng, ['net', 'org', 'com'])}`,
    change: `CHG-${intBetween(rng, 4000, 9899)}`, request: `REQ-${intBetween(rng, 10000, 98999)}`,
    date: `2026-11-${two(day)}`, time: `${two(hour)}:${two(minute)}:${two(second)}`, hhmm: `${two(hour)}:${two(minute)}`,
    earlier: ago(intBetween(rng, 2, 5)), ago,
    n: (min, max) => intBetween(rng, min, max),
    pick: (items) => pick(rng, items),
  };
}
