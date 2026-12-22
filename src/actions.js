// Every change to the environment goes through apply(), whether it came from a
// console button or a terminal command. Replaying history rebuilds the state.

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;

export function apply(env, action) {
  const result = run(env, action);
  if (result.ok) env.history.push({ ...action });
  return result;
}

const fail = (message) => ({ ok: false, message });
const done = (message) => ({ ok: true, message });

function run(env, a) {
  const account = () => env.accounts.find((x) => !x.deleted && x.name.toLowerCase() === String(a.user).toLowerCase());
  const host = () => env.hosts.find((x) => x.name.toLowerCase() === String(a.host).toLowerCase());

  switch (a.type) {
    case 'blockIp':
      if (!IPV4.test(a.ip) || a.ip.split('.').some((n) => Number(n) > 255)) return fail(`"${a.ip}" is not a valid IPv4 address.`);
      if (env.blockedIps.includes(a.ip)) return fail(`${a.ip} is already blocked.`);
      env.blockedIps.push(a.ip);
      return done(`Blocked new connections from ${a.ip}. Sessions that are already open stay open.`);
    case 'unblockIp':
      if (!env.blockedIps.includes(a.ip)) return fail(`${a.ip} is not blocked.`);
      env.blockedIps = env.blockedIps.filter((ip) => ip !== a.ip);
      return done(`Unblocked ${a.ip}.`);
    case 'disableAccount':
    case 'enableAccount': {
      const acc = account();
      if (!acc) return fail(`No account named "${a.user}".`);
      const enabled = a.type === 'enableAccount';
      if (acc.enabled === enabled) return fail(`${acc.name} is already ${enabled ? 'enabled' : 'disabled'}.`);
      acc.enabled = enabled;
      return done(enabled ? `Enabled ${acc.name}.` : `Disabled ${acc.name}. This stops new logons but does not end open sessions.`);
    }
    case 'resetPassword': {
      const acc = account();
      if (!acc) return fail(`No account named "${a.user}".`);
      acc.passwordReset = true;
      return done(`Password reset for ${acc.name}. Open sessions are not ended by a reset.`);
    }
    case 'revokeSession': {
      const s = env.sessions.find((x) => x.id === Number(a.id) && x.active);
      if (!s) return fail(`No active session with ID ${a.id}.`);
      s.active = false;
      return done(`Ended session ${s.id} (${s.user} from ${s.sourceIp}).`);
    }
    case 'killProcess': {
      const h = host();
      const proc = h && env.processes.find((x) => x.host === h.name && x.pid === Number(a.pid) && x.alive);
      if (!proc) return fail(`No running process with PID ${a.pid}.`);
      proc.alive = false;
      if (proc.task) a.task = proc.task;
      const task = env.tasks.find((x) => x.name === proc.task && x.host === h.name && !x.removed);
      if (!task) return done(`Terminated ${proc.name} (PID ${proc.pid}).`);
      // A scheduled job brings its program straight back.
      let pid = proc.pid + 4;
      while (env.processes.some((x) => x.pid === pid)) pid += 4;
      env.processes.push({ ...proc, pid, alive: true });
      env.tables.ProcessLogs.push({ TimeGenerated: env.tables.ProcessLogs.at(-1).TimeGenerated, Computer: h.name, Account: proc.user, PID: pid, ProcessName: proc.name, CommandLine: proc.cmd, ParentProcess: task.runner });
      return done(`Terminated ${proc.name} (PID ${proc.pid}), but it started again at once as PID ${pid}. Something is scheduling it.`);
    }
    case 'isolateHost':
    case 'releaseHost': {
      const h = host();
      if (!h) return fail(`No host named "${a.host}".`);
      const isolated = a.type === 'isolateHost';
      if (h.isolated === isolated) return fail(`${h.name} is ${isolated ? 'already' : 'not'} isolated.`);
      h.isolated = isolated;
      return done(isolated ? `Isolated ${h.name}. Only your management tools can reach it now.` : `Released ${h.name} back to the network.`);
    }
    case 'deleteAccount': {
      const acc = account();
      if (!acc) return fail(`No account named "${a.user}".`);
      acc.deleted = true;
      return done(`Deleted ${acc.name}.`);
    }
    case 'requireMfa': {
      const acc = account();
      if (!acc) return fail(`No account named "${a.user}".`);
      if (acc.mfa) return fail(`${acc.name} already requires MFA.`);
      acc.mfa = true;
      return done(`${acc.name} must now use multi-factor authentication.`);
    }
    case 'blockDomain':
      if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(a.domain)) return fail(`"${a.domain}" is not a domain name.`);
      if (env.blockedDomains.includes(a.domain)) return fail(`${a.domain} is already blocked.`);
      env.blockedDomains.push(a.domain);
      return done(`Blocked the domain ${a.domain}.`);
    case 'unblockDomain':
      if (!env.blockedDomains.includes(a.domain)) return fail(`${a.domain} is not blocked.`);
      env.blockedDomains = env.blockedDomains.filter((d) => d !== a.domain);
      return done(`Unblocked ${a.domain}.`);
    case 'enableDdosProtection':
      if (env.ddosProtection) return fail('DDoS protection is already on.');
      env.ddosProtection = true;
      return done('DDoS protection is on. Flood traffic is now filtered upstream.');
    case 'purgeEmails': {
      const found = env.emails.filter((m) => m.sender === a.sender && !m.purged);
      if (!found.length) return fail(`No messages from ${a.sender} left to purge.`);
      found.forEach((m) => { m.purged = true; });
      return done(`Purged ${found.length} message(s) from ${a.sender}.`);
    }
    case 'blockSender':
      if (env.blockedSenders.includes(a.sender)) return fail(`${a.sender} is already blocked.`);
      env.blockedSenders.push(a.sender);
      return done(`Blocked further mail from ${a.sender}.`);
    case 'quarantineFile': {
      const file = env.files.find((f) => f.host === a.host && f.path === a.path && !f.quarantined);
      if (!file) return fail('That file is not there.');
      file.quarantined = true;
      return done(`Quarantined ${file.path}.`);
    }
    case 'patchHost':
    case 'reimageHost': {
      const h = host();
      if (!h) return fail(`No host named "${a.host}".`);
      if (a.type === 'patchHost') {
        if (h.patched) return fail(`${h.name} is already patched.`);
        h.patched = true;
        return done(`Installed pending security updates on ${h.name}.`);
      }
      h.reimaged = true;
      env.processes.filter((x) => x.host === h.name).forEach((x) => { x.alive = false; });
      env.sessions.filter((x) => x.host === h.name).forEach((x) => { x.active = false; });
      env.files.filter((x) => x.host === h.name).forEach((x) => { x.quarantined = true; });
      return done(`Reimaged ${h.name}. Everything on it was wiped and rebuilt.`);
    }
    case 'removeTask': {
      const task = env.tasks.find((x) => !x.removed && x.host === a.host && x.name.toLowerCase() === String(a.task).toLowerCase());
      if (!task) return fail(`No scheduled task named "${a.task}" on that host.`);
      task.removed = true;
      a.task = task.name;
      return done(`Removed the scheduled task ${task.name}. A copy already running stays up until you stop it.`);
    }
    case 'restoreBackup': {
      const h = host();
      if (!h?.encrypted) return fail('Nothing on that host needs restoring.');
      if (env.processes.some((x) => x.alive && x.encrypts === h.name)) return fail('The encryption is still running. Anything restored now would be encrypted again.');
      h.encrypted = false;
      return done(`Restored the files on ${h.name} from last night's backup.`);
    }
    default:
      return fail('Unknown action.');
  }
}
