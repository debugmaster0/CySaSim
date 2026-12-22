// 40 points for the report and 60 for containment. A case that needs no containment
// puts all 100 on the report. Collateral damage is deducted either way.

const UNDO = new Set(['unblockIp', 'unblockDomain', 'enableAccount', 'releaseHost']);
const HARMLESS = new Set(['requireMfa', 'patchHost', 'enableDdosProtection']);
const DESCRIBE = {
  blockIp: (a) => `Blocked an address that was not part of the attack (${a.ip})`,
  blockDomain: (a) => `Blocked a domain that was not part of the attack (${a.domain})`,
  blockSender: (a) => `Blocked a legitimate sender (${a.sender})`,
  purgeEmails: (a) => `Deleted legitimate mail from ${a.sender}`,
  disableAccount: (a) => `Disabled an unaffected account (${a.user})`,
  resetPassword: (a) => `Reset the password of an unaffected account (${a.user})`,
  deleteAccount: (a) => `Deleted an account that should not have been (${a.user})`,
  revokeSession: (a) => `Ended a legitimate session (${a.id})`,
  killProcess: (a) => `Terminated a legitimate process (PID ${a.pid})`,
  quarantineFile: (a) => `Quarantined a legitimate file (${a.path})`,
  isolateHost: (a) => `Isolated an unaffected host (${a.host})`,
  removeTask: (a) => `Removed a legitimate scheduled task (${a.task})`,
  restoreBackup: (a) => `Restored a host that did not need it (${a.host})`,
  reimageHost: (a) => `Reimaged a host that did not need it (${a.host})`,
};

const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
const matches = (action, rule) => Object.entries(rule).every(([k, v]) => same(action[k], v));

function stillInEffect(env, a) {
  if (a.type === 'blockIp') return env.blockedIps.includes(a.ip);
  if (a.type === 'blockDomain') return env.blockedDomains.includes(a.domain);
  if (a.type === 'disableAccount') return !env.accounts.find((x) => same(x.name, a.user)).enabled;
  if (a.type === 'isolateHost') return env.hosts.find((h) => same(h.name, a.host)).isolated;
  return true;
}

// Splits a total into whole numbers that add up exactly.
const split = (total, n) => Array.from({ length: n }, (_, i) => Math.floor((total * (i + 1)) / n) - Math.floor((total * i) / n));

export function score(env, brief, report, hintsUsed = 0) {
  const clean = (v) => String(v ?? '').trim().toLowerCase();
  const group = (name, total, list, test) => {
    const points = split(total, list.length);
    return list.map((x, i) => {
      const ok = Boolean(test(x));
      return { group: name, label: x.label, points: points[i], earned: ok ? points[i] : 0, ok, explain: x.why };
    });
  };
  const items = [
    ...group('Assessment', brief.fixes.length ? 40 : 100, brief.questions, (q) => clean(report[q.key]) === clean(q.answer)),
    ...group('Containment', 60, brief.fixes, (f) => f.met(env)),
  ];

  const penalties = [];
  const seen = new Set();
  for (const a of env.history) {
    if (UNDO.has(a.type) || HARMLESS.has(a.type) || brief.allow.some((rule) => matches(a, rule))) continue;
    const label = DESCRIBE[a.type](a);
    if (seen.has(label)) continue;
    seen.add(label);
    penalties.push({ label, points: stillInEffect(env, a) ? 10 : 3 });
  }
  for (const h of env.hosts.filter((x) => x.isolated)) {
    if (brief.allow.some((rule) => rule.type === 'isolateHost' && rule.host === h.name)) penalties.push({ label: `${h.name} left isolated, so nobody can use it`, points: 5 });
  }
  if (hintsUsed) penalties.push({ label: `Hints used (${hintsUsed})`, points: hintsUsed * 5 });

  const earned = items.reduce((n, i) => n + i.earned, 0);
  const lost = penalties.reduce((n, p) => n + p.points, 0);
  return { total: Math.max(0, earned - lost), items, penalties };
}
