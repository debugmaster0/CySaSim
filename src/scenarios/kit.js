// Building blocks for scenario files: report questions, investigation steps and
// containment actions. A containment action carries its own walkthrough text.

export const TECHNIQUES = {
  'T1021': 'Remote Services (lateral movement)',
  'T1046': 'Network Service Discovery',
  'T1053': 'Scheduled Task/Job (persistence)',
  'T1048': 'Exfiltration Over Alternative Protocol',
  'T1068': 'Exploitation for Privilege Escalation',
  'T1071': 'Application Layer Protocol (command and control)',
  'T1078': 'Valid Accounts',
  'T1110.001': 'Password Guessing',
  'T1110.003': 'Password Spraying',
  'T1110.004': 'Credential Stuffing',
  'T1136': 'Create Account',
  'T1486': 'Data Encrypted for Impact (ransomware)',
  'T1498': 'Network Denial of Service',
  'T1499': 'Endpoint Denial of Service',
  'T1566.002': 'Phishing: Spearphishing Link',
};

export const NO_TECHNIQUE = 'None: this was not an attack';

export const ask = {
  text: (key, label, answer, why) => ({ key, label, answer: String(answer), why }),
  select: (key, label, options, answer, why) => ({ key, label, options, answer, why }),
  account: (name, label = 'Compromised account') => ask.text('account', label, name, `The account was ${name}.`),
  ip: (ip, label = 'Attacker IP address') => ask.text('attackerIp', label, ip, `The attacker used ${ip}.`),
};

// A walkthrough step proved by a query result.
export const query = (title, why, how, code, source, match) => ({ phase: 'Investigate', tab: 'search', title, why, how, code, expect: { source, match } });
// A step proved by running commands on a host.
export const commands = (title, why, how, host, code) => ({ phase: 'Investigate', tab: 'terminal', title, why, how, host, code });
// A step proved by opening a screen.
export const look = (tab, title, why, how) => ({ phase: 'Investigate', tab, title, why, how, view: tab });

export function fixes(w) {
  const { env, win } = w;
  const account = (name) => env.accounts.find((a) => a.name === name);
  const host = (name) => env.hosts.find((h) => h.name === name);
  return {
    block: (ip, why = 'Blocking stops new connections from this address. It does not end what is already open.') => ({
      label: `Block ${ip}`, why, tab: 'network',
      code: win ? `New-NetFirewallRule -DisplayName Block -Direction Inbound -RemoteAddress ${ip} -Action Block` : `sudo ufw deny from ${ip}`,
      host: w.server.name, met: (e) => e.blockedIps.includes(ip), allow: [{ type: 'blockIp', ip }],
    }),
    reset: (user, why = 'The attacker knows this password, so it has to change.') => ({
      label: `Secure the account ${user}`, why, tab: 'accounts', code: win ? `net user ${user} *` : `sudo passwd ${user}`, host: w.server.name,
      met: () => account(user).passwordReset || !account(user).enabled || account(user).deleted,
      allow: [{ type: 'resetPassword', user }, { type: 'disableAccount', user }],
    }),
    mfa: (user, why = 'With multi-factor authentication a stolen password is no longer enough on its own.') => ({
      label: `Require MFA for ${user}`, why, tab: 'accounts', met: () => account(user).mfa, allow: [],
    }),
    remove: (user, why = 'An account nobody authorised is a back door.') => ({
      label: `Remove the account ${user}`, why: `${why} Disabling it also works and keeps it for evidence.`, tab: 'accounts',
      code: win ? `net user ${user} /delete` : `sudo userdel ${user}`, host: w.server.name,
      met: () => account(user).deleted || !account(user).enabled,
      allow: [{ type: 'deleteAccount', user }, { type: 'disableAccount', user }, { type: 'resetPassword', user }],
    }),
    endSession: (id, computer, why = 'Changing a password does not log anyone out.') => ({
      label: `End session ${id} on ${computer}`, why, tab: 'hosts', host: computer,
      code: host(computer).platform === 'windows' ? `logoff ${id}` : `sudo loginctl terminate-session ${id}`,
      met: () => !env.sessions.find((s) => s.id === id).active, allow: [{ type: 'revokeSession', id }],
    }),
    kill: (pid, computer, why = 'It keeps running, even after a logout, until someone stops it.') => ({
      label: `Terminate PID ${pid} on ${computer}`, why, tab: 'hosts', host: computer,
      code: host(computer).platform === 'windows' ? `Stop-Process -Id ${pid}` : `sudo kill ${pid}`,
      met: () => !env.processes.find((p) => p.pid === pid).alive,
      allow: [{ type: 'killProcess', pid }, { type: 'reimageHost', host: computer }],
    }),
    isolate: (computer, why = 'Isolation cuts the host off from everything except your tools, which buys time to clean it.') => ({
      label: `Isolate ${computer}`, why, tab: 'hosts',
      // Stays met after a later release, as long as it was done.
      met: (e) => e.history.some((a) => a.type === 'isolateHost' && a.host === computer),
      allow: [{ type: 'isolateHost', host: computer }],
    }),
    quarantine: (path, computer, why = 'Quarantine stops the file from running again but keeps it as evidence.') => ({
      label: `Quarantine ${path}`, why, tab: 'hosts',
      met: () => env.files.find((f) => f.host === computer && f.path === path).quarantined,
      allow: [{ type: 'quarantineFile', host: computer, path }, { type: 'reimageHost', host: computer }],
    }),
    patch: (computer, why = 'Until the flaw is patched, the same trick will work again.') => ({
      label: `Patch ${computer}`, why, tab: 'hosts', met: () => host(computer).patched, allow: [],
    }),
    purge: (sender, why = 'Other people can still open the message while it sits in their inbox.') => ({
      label: `Purge messages from ${sender}`, why, tab: 'email',
      met: (e) => e.emails.filter((m) => m.sender === sender).every((m) => m.purged), allow: [{ type: 'purgeEmails', sender }],
    }),
    blockSender: (sender, why = 'This stops follow-up messages from the same address.') => ({
      label: `Block the sender ${sender}`, why, tab: 'email', met: (e) => e.blockedSenders.includes(sender), allow: [{ type: 'blockSender', sender }],
    }),
    blockDomain: (domain, why = 'Attackers can move to a new IP address while keeping the domain name.') => ({
      label: `Block the domain ${domain}`, why, tab: 'network', met: (e) => e.blockedDomains.includes(domain), allow: [{ type: 'blockDomain', domain }],
    }),
    removeTask: (name, computer, why = 'While the schedule exists, the program comes back however often you stop it.') => ({
      label: `Remove the scheduled task ${name}`, why, tab: 'hosts', host: computer,
      code: host(computer).platform === 'windows' ? `Unregister-ScheduledTask -TaskName ${name}` : `sudo rm /etc/cron.d/${name}`,
      met: () => env.tasks.find((t) => t.host === computer && t.name === name).removed,
      allow: [{ type: 'removeTask', host: computer, task: name }],
    }),
    // Stops every copy a scheduled task has started, whatever its current PID.
    killTask: (name, computer, why = 'Stop the copy that is still running, now that nothing will restart it.') => {
      const running = () => env.processes.find((p) => p.task === name && p.alive);
      return {
        label: `Stop the program ${name} started`, why, tab: 'hosts', host: computer,
        get code() {
          const pid = (running() ?? env.processes.find((p) => p.task === name)).pid;
          return host(computer).platform === 'windows' ? `Stop-Process -Id ${pid}` : `sudo kill ${pid}`;
        },
        met: () => !running(), allow: [{ type: 'killProcess', task: name }],
      };
    },
    reimage: (computer, why = 'Ransomware cannot be cleaned with confidence. Wipe the machine and rebuild it.') => ({
      label: `Reimage ${computer}`, why, tab: 'hosts', met: () => host(computer).reimaged, allow: [{ type: 'reimageHost', host: computer }],
    }),
    restore: (computer, why = 'With the attack stopped, bring the files back from backup. Never pay to get them.') => ({
      label: `Restore ${computer} from backup`, why, tab: 'hosts', met: () => !host(computer).encrypted, allow: [{ type: 'restoreBackup', host: computer }],
    }),
    ddos: (why = 'There are too many sources to block one at a time. Upstream protection filters the flood before it reaches you.') => ({
      label: 'Turn on DDoS protection', why, tab: 'network', met: (e) => e.ddosProtection, allow: [],
    }),
  };
}
