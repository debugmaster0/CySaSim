// The shared simulated company: people, hosts and ordinary daily activity.
// Each scenario file adds an attack on top of this.
import { makeRng } from '../random.js';

const PEOPLE = [
  ['mgarcia', 'Maria Garcia'], ['jchen', 'Jordan Chen'], ['apatel', 'Anika Patel'],
  ['dokafor', 'David Okafor'], ['lnguyen', 'Linh Nguyen'], ['rkowalski', 'Robin Kowalski'],
  ['sbrooks', 'Sam Brooks'], ['thaddad', 'Tala Haddad'],
];

export const HOUR = 3600;
const pad = (n) => String(n).padStart(2, '0');
export const formatTime = (s) => `2026-03-17 ${pad(Math.floor(s / 3600))}:${pad(Math.floor(s / 60) % 60)}:${pad(s % 60)}`;

export function createWorld(seed, platform) {
  const rng = makeRng(seed);
  const coin = rng.next() < 0.5 ? 'windows' : 'linux';
  const os = platform || coin;
  const win = os === 'windows';

  const people = rng.shuffle(PEOPLE).map(([name, fullName], i) => ({
    name, fullName, role: i === 2 ? 'IT administrator' : 'Staff', ip: `10.20.5.${20 + i * 25 + rng.int(0, 20)}`,
  }));
  const [victim, bystander, admin, ...others] = people;
  const service = win ? 'svc_backup' : 'backup';
  const accounts = [
    ...people.map(({ name, fullName, role }) => ({ name, fullName, role })),
    { name: service, fullName: 'Backup service', role: 'Service account' },
  ].map((a) => ({ ...a, enabled: true, passwordReset: false, mfa: false, deleted: false }));

  const host = (name, ip, hostOs, role) => ({
    name, ip, os: hostOs, role, platform: hostOs.startsWith('Ubuntu') ? 'linux' : 'windows',
    isolated: false, patched: false, reimaged: false,
  });
  const serverOs = win ? 'Windows Server 2022' : 'Ubuntu 24.04 LTS';
  const server = host(
    win ? rng.pick(['SRV-FILE01', 'SRV-APP02', 'SRV-RDS01']) : rng.pick(['web-prod01', 'app-srv02', 'files01']),
    `10.20.0.${rng.int(10, 60)}`, serverOs, 'Main application and file server',
  );
  const victimPc = host(`WS-${rng.int(100, 149)}`, victim.ip, 'Windows 11', `${victim.fullName}'s laptop`);
  const otherPc = host(`WS-${rng.int(150, 199)}`, bystander.ip, 'Windows 11', `${bystander.fullName}'s laptop`);

  const env = {
    seed: String(seed), platform: os,
    hosts: [server, victimPc, otherPc],
    accounts, sessions: [], processes: [], files: [], tasks: [], connections: [], emails: [],
    blockedIps: [], blockedDomains: [], blockedSenders: [], ddosProtection: false, history: [],
    tables: { AuthLogs: [], ProcessLogs: [], NetworkLogs: [], FileLogs: [], AuditLogs: [], EmailLogs: [] },
  };

  const log = (table, t, row) => env.tables[table].push({ t, TimeGenerated: formatTime(t), ...row });
  const usedPids = new Set();
  let nextSession = rng.int(2, 4);

  const w = {
    rng, win, env, seed, server, victimPc, otherPc, victim, bystander, admin, others, people, service,
    pick: (windows, linux) => (win ? windows : linux),
    externalIp: () => `${rng.pick(['203.0.113', '198.51.100', '192.0.2'])}.${rng.int(2, 250)}`,
    start: () => 10 * HOUR + rng.int(0, HOUR),
    remote: win ? 'RDP' : 'SSH',

    addHost(name, ip, role) {
      const h = host(name, ip, serverOs, role);
      env.hosts.splice(1, 0, h);
      return h;
    },
    auth(t, { account, ip, ok, computer = server.name, protocol = win ? 'RDP' : 'SSH', location = ip.startsWith('10.') ? 'Office' : 'Unknown' }) {
      const known = env.accounts.some((a) => a.name === account);
      log('AuthLogs', t, {
        Computer: computer, Account: account, SourceIP: ip, Location: location, Result: ok ? 'Success' : 'Failure',
        EventID: ok ? 4624 : 4625, Protocol: protocol, Details: ok ? 'Logon succeeded' : known ? 'Bad password' : 'Unknown user name',
      });
    },
    proc(t, computer, user, name, cmd, parent, { alive = false, malicious = false } = {}) {
      let pid;
      do pid = rng.int(1200, 9800); while (usedPids.has(pid));
      usedPids.add(pid);
      log('ProcessLogs', t, { Computer: computer, Account: user, PID: pid, ProcessName: name, CommandLine: cmd, ParentProcess: parent });
      if (alive) env.processes.push({ host: computer, pid, name, cmd, user, malicious, alive: true });
      return pid;
    },
    net(t, { computer = server.name, src, dest, port = 443, domain = '-', action = 'Allowed', sent = rng.int(1, 40) * 1000, received = rng.int(2, 200) * 1000 }) {
      log('NetworkLogs', t, { Computer: computer, SourceIP: src, DestinationIP: dest, DestinationPort: port, Domain: domain, Action: action, BytesSent: sent, BytesReceived: received });
    },
    file(t, { computer = server.name, account, action, path, result = 'Success' }) {
      log('FileLogs', t, { Computer: computer, Account: account, Action: action, FilePath: path, Result: result });
    },
    audit(t, { computer = server.name, actor, action, target, details = '-' }) {
      log('AuditLogs', t, { Computer: computer, Actor: actor, Action: action, Target: target, Details: details });
    },
    mail(t, { sender, recipient, subject, url = '-', clicked = 'No' }) {
      log('EmailLogs', t, { Sender: sender, Recipient: recipient, Subject: subject, URL: url, Status: 'Delivered', Clicked: clicked });
      env.emails.push({ time: formatTime(t), sender, recipient, subject, url, purged: false });
    },
    session(user, computer, sourceIp, t, { malicious = false } = {}) {
      const id = nextSession++;
      env.sessions.push({ id, user, host: computer, sourceIp, since: formatTime(t), type: win ? 'RDP' : 'SSH', malicious, active: true });
      return id;
    },
    addFile(computer, path, { malicious = false } = {}) {
      env.files.push({ host: computer, path, malicious, quarantined: false });
      return path;
    },
    connect(computer, remote, owner) {
      env.connections.push({ host: computer, remote, ...owner });
    },

    // Sorted logs without the internal sort key.
    finish() {
      for (const [name, rows] of Object.entries(env.tables)) {
        env.tables[name] = rows.sort((a, b) => a.t - b.t).map(({ t: _t, ...row }) => row);
      }
    },
  };

  background(w);
  return w;
}

function background(w) {
  const { rng, win, env, server, victim, bystander, admin, others, people, service, victimPc, otherPc } = w;

  people.forEach((p) => {
    w.auth(7 * HOUR + rng.int(0, 2 * HOUR), { account: p.name, ip: p.ip, ok: true });
  });
  for (let i = 0; i < 5; i++) w.auth(rng.int(8 * HOUR, 12 * HOUR), { account: service, ip: server.ip, ok: true, protocol: 'Service' });
  // A colleague mistypes a password a few times. Not every failure is an attack.
  const typo = 9 * HOUR + rng.int(0, 1800);
  const typos = rng.int(2, 4);
  for (let i = 0; i < typos; i++) w.auth(typo + i * 11, { account: bystander.name, ip: bystander.ip, ok: false });
  w.auth(typo + typos * 11, { account: bystander.name, ip: bystander.ip, ok: true });
  w.session(admin.name, server.name, admin.ip, 8 * HOUR + 300);

  const s = server.name;
  if (win) {
    w.proc(6 * HOUR, s, 'SYSTEM', 'lsass.exe', 'C:\\Windows\\system32\\lsass.exe', 'wininit.exe', { alive: true });
    w.proc(6 * HOUR + 2, s, 'SYSTEM', 'svchost.exe', 'svchost.exe -k netsvcs', 'services.exe', { alive: true });
    w.proc(8 * HOUR + 100, s, service, 'wbengine.exe', 'wbengine.exe', 'services.exe', { alive: true });
    w.proc(8 * HOUR + 400, s, admin.name, 'mmc.exe', 'mmc.exe eventvwr.msc', 'explorer.exe', { alive: true });
  } else {
    w.proc(6 * HOUR, s, 'root', 'sshd', '/usr/sbin/sshd -D', 'systemd', { alive: true });
    w.proc(6 * HOUR + 2, s, 'www-data', 'nginx', 'nginx: worker process', 'nginx', { alive: true });
    w.proc(8 * HOUR + 100, s, service, 'rsync', 'rsync -a /srv/data /mnt/backup', 'cron', { alive: true });
    w.proc(8 * HOUR + 400, s, admin.name, 'vim', 'vim /etc/nginx/nginx.conf', 'bash', { alive: true });
  }
  for (const [pc, user] of [[victimPc, victim], [otherPc, bystander]]) {
    w.proc(8 * HOUR + rng.int(0, 900), pc.name, user.name, 'outlook.exe', 'outlook.exe', 'explorer.exe', { alive: true });
    w.proc(8 * HOUR + rng.int(900, 1800), pc.name, user.name, 'chrome.exe', 'chrome.exe', 'explorer.exe', { alive: true });
  }

  const sites = [['52.96.10.20', 'outlook.office365.com'], ['140.82.112.3', 'github.com'], ['172.217.4.46', 'google.com'], ['104.16.85.20', 'cdn.jsdelivr.net']];
  for (let i = 0; i < 30; i++) {
    const pc = rng.pick([victimPc, otherPc, server]);
    const [dest, domain] = rng.pick(sites);
    w.net(rng.int(8 * HOUR, 12 * HOUR), { computer: pc.name, src: pc.ip, dest, domain });
  }

  const docs = w.pick(['D:\\Shares\\Sales\\forecast.xlsx', 'D:\\Shares\\HR\\handbook.pdf', 'D:\\Shares\\IT\\inventory.csv'], ['/srv/data/sales/forecast.xlsx', '/srv/data/hr/handbook.pdf', '/srv/data/it/inventory.csv']);
  for (let i = 0; i < 14; i++) {
    w.file(rng.int(8 * HOUR, 12 * HOUR), { account: rng.pick(others).name, action: rng.pick(['Read', 'Read', 'Modify']), path: rng.pick(docs) });
  }
  for (const path of docs) w.addFile(server.name, path);

  w.audit(8 * HOUR + rng.int(0, 900), { actor: admin.name, action: 'GroupMemberAdded', target: others[0].name, details: 'Added to group: Sales' });
  w.audit(9 * HOUR + rng.int(0, 900), { actor: others[1].name, action: 'PasswordChanged', target: others[1].name, details: 'User changed own password' });

  const mails = [
    ['newsletter@vendor-updates.example', 'Your monthly product news'],
    ['hr@cysacorp.example', 'Reminder: timesheets due Friday'],
    ['it@cysacorp.example', 'Planned maintenance this weekend'],
  ];
  mails.forEach(([sender, subject], i) => {
    for (const p of rng.shuffle(people).slice(0, 4)) w.mail(8 * HOUR + i * 700 + rng.int(0, 600), { sender, recipient: p.name, subject });
  });
  env.accounts.find((a) => a.name === admin.name).mfa = true;
}
