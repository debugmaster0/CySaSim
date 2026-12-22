// Simulated PowerShell and bash on whichever host is selected. Nothing here runs on the
// real computer; commands only read or change the scenario state.
import { apply } from './actions.js';

function split(line, separator) {
  const parts = [];
  let current = '', quote = '', depth = 0;
  for (const c of line) {
    if (quote) { if (c === quote) quote = ''; }
    else if (c === '"' || c === "'") quote = c;
    else if (c === '{' || c === '(') depth++;
    else if (c === '}' || c === ')') depth--;
    if (!quote && depth <= 0 && separator.test(c)) { parts.push(current); current = ''; }
    else current += c;
  }
  parts.push(current);
  return parts;
}

const words = (text) => split(text.trim(), /\s/).filter(Boolean).map((w) => w.replace(/^(["'])(.*)\1$/, '$2'));

const table = (headers, rows) => {
  const width = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => String(r[i]).length)));
  const line = (r) => r.map((v, i) => String(v).padEnd(width[i])).join('  ').trimEnd();
  return [line(headers), line(width.map((w) => '-'.repeat(w))), ...rows.map(line)];
};

const flag = (args, name) => {
  const i = args.findIndex((a) => a.toLowerCase() === name.toLowerCase());
  return i < 0 ? undefined : args[i + 1];
};

const findHost = (env, name) => env.hosts.find((h) => h.name === name) ?? env.hosts[0];

function context(env, hostName) {
  const host = findHost(env, hostName);
  return {
    env,
    host,
    procs: env.processes.filter((p) => p.host === host.name && p.alive),
    sessions: env.sessions.filter((s) => s.host === host.name && s.active),
    act: (action) => [apply(env, { ...action, via: 'terminal' }).message],
  };
}

export function authLogLines(env, host = env.hosts[0]) {
  return env.tables.AuthLogs.filter((r) => r.Computer === host.name && r.Protocol !== 'Service').map((r, i) => {
    const stamp = `Mar 17 ${r.TimeGenerated.slice(11)} ${host.name} sshd[${2100 + i}]:`;
    const unknown = r.Details === 'Unknown user name' ? 'invalid user ' : '';
    return `${stamp} ${r.Result === 'Success' ? 'Accepted' : 'Failed'} password for ${unknown}${r.Account} from ${r.SourceIP} port ${40000 + i * 7} ssh2`;
  });
}

const POWERSHELL_HELP = [
  'Look around:',
  '  hostname | whoami',
  '  Get-LocalUser                     list accounts',
  '  query user                        who is logged on, with session IDs',
  '  Get-Process                       running processes',
  '  Get-Process -Id <PID>             details, including the command line',
  '  Get-NetTCPConnection              network connections',
  '  Get-ScheduledTask                 scheduled tasks',
  '  Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4625}',
  'Respond:',
  '  Stop-Process -Id <PID>',
  '  Unregister-ScheduledTask -TaskName <name>',
  '  logoff <session ID>',
  '  Disable-LocalUser -Name <user>    (Enable-LocalUser to undo)',
  '  net user <user> /delete',
  '  net user <user> *                 reset a password',
  '  New-NetFirewallRule -DisplayName Block -Direction Inbound -RemoteAddress <IP> -Action Block',
  'Filters: | Select-String <text>   | Select-Object -First <n>   | Measure-Object',
];

const BASH_HELP = [
  'Look around:',
  '  hostname | whoami',
  '  cat /etc/passwd                   list accounts',
  '  who                               who is logged on, with session IDs',
  '  ps aux                            running processes',
  '  ss -tnp                           network connections',
  '  ls /etc/cron.d                    scheduled jobs (cat a file to read it)',
  '  cat /var/log/auth.log             SSH logins (also grep, tail, head)',
  'Respond:',
  '  sudo kill <PID>',
  '  sudo rm /etc/cron.d/<name>        remove a scheduled job',
  '  sudo loginctl terminate-session <ID>',
  '  sudo pkill -KILL -u <user>        end every session and process of a user',
  '  sudo passwd -l <user>             lock an account (-u to undo)',
  '  sudo passwd <user>                reset a password',
  '  sudo userdel <user>               delete an account',
  '  sudo ufw deny from <IP>           or: iptables -A INPUT -s <IP> -j DROP',
  'Filters: | grep <text>   | wc -l   | head   | tail   | sort   | uniq -c',
];

function connections({ host, sessions, procs, env }) {
  const port = host.platform === 'windows' ? 3389 : 22;
  const list = sessions.map((s, i) => [`${host.ip}:${port}`, `${s.sourceIp}:${51000 + i * 113}`, 'ESTABLISHED', `session ${s.id}`]);
  for (const c of env.connections.filter((x) => x.host === host.name)) {
    if (procs.some((p) => p.pid === c.pid)) list.push([`${host.ip}:49822`, c.remote, 'ESTABLISHED', `PID ${c.pid}`]);
  }
  return list;
}

const accountRows = (env) => env.accounts.filter((a) => !a.deleted);

const POWERSHELL = {
  help: () => POWERSHELL_HELP,
  'get-help': () => POWERSHELL_HELP,
  hostname: ({ host }) => [host.name],
  whoami: ({ host }) => [`${host.name.toLowerCase()}\\soc_analyst`],
  'get-localuser': ({ env }) => table(['Name', 'Enabled', 'Description'], accountRows(env).map((a) => [a.name, a.enabled ? 'True' : 'False', `${a.fullName} - ${a.role}`])),
  query: (c, args) => (/^(user|session)$/i.test(args[0]) ? POWERSHELL.quser(c) : ['Usage: query user']),
  quser: ({ sessions }) => table(['USERNAME', 'SESSIONNAME', 'ID', 'CLIENT', 'LOGON TIME'], sessions.map((s) => [s.user, 'rdp-tcp', s.id, s.sourceIp, s.since])),
  'get-process': ({ procs }, args) => {
    const id = flag(args, '-Id');
    if (id !== undefined) {
      const p = procs.find((x) => x.pid === Number(id));
      return p ? [`Id          : ${p.pid}`, `ProcessName : ${p.name}`, `UserName    : ${p.user}`, `CommandLine : ${p.cmd}`] : [`Get-Process: Cannot find a process with the process identifier ${id}.`];
    }
    return table(['Id', 'ProcessName', 'UserName'], procs.map((p) => [p.pid, p.name, p.user]));
  },
  'get-nettcpconnection': (c) => table(['LocalAddress:Port', 'RemoteAddress:Port', 'State', 'Owner'], connections(c)),
  netstat: (c) => POWERSHELL['get-nettcpconnection'](c),
  'get-scheduledtask': ({ env, host }) => table(['TaskName', 'RunAs', 'Schedule', 'Action'], env.tasks.filter((t) => t.host === host.name && !t.removed).map((t) => [t.name, t.user, t.schedule, t.command])),
  'unregister-scheduledtask': (c, args) => c.act({ type: 'removeTask', host: c.host.name, task: flag(args, '-TaskName') ?? args[0] }),
  schtasks: (c, args) => {
    if (args[0]?.toLowerCase() === '/query') return POWERSHELL['get-scheduledtask'](c);
    const task = flag(args, '/tn');
    return args[0]?.toLowerCase() === '/delete' && task ? c.act({ type: 'removeTask', host: c.host.name, task }) : ['Usage: schtasks /query   or   schtasks /delete /tn <name> /f'];
  },
  'get-winevent': ({ env, host }, args, raw) => {
    const id = raw.match(/\b(4624|4625)\b/)?.[1];
    const rows = env.tables.AuthLogs.filter((r) => r.Computer === host.name && (!id || r.EventID === Number(id)));
    return table(['TimeCreated', 'Id', 'Account', 'SourceIP', 'Message'], rows.map((r) => [r.TimeGenerated, r.EventID, r.Account, r.SourceIP, r.Details]));
  },
  'stop-process': (c, args) => {
    const pid = flag(args, '-Id');
    return pid === undefined ? ['Usage: Stop-Process -Id <PID>'] : c.act({ type: 'killProcess', host: c.host.name, pid: Number(pid) });
  },
  taskkill: (c, args) => {
    const pid = flag(args, '/PID');
    return pid === undefined ? ['Usage: taskkill /PID <PID> /F'] : c.act({ type: 'killProcess', host: c.host.name, pid: Number(pid) });
  },
  logoff: (c, args) => (args[0] ? c.act({ type: 'revokeSession', id: Number(args[0]) }) : ['Usage: logoff <session ID>   (find IDs with: query user)']),
  'disable-localuser': (c, args) => c.act({ type: 'disableAccount', user: flag(args, '-Name') ?? args[0] }),
  'enable-localuser': (c, args) => c.act({ type: 'enableAccount', user: flag(args, '-Name') ?? args[0] }),
  'set-localuser': (c, args) => (flag(args, '-Password') === undefined ? ['Usage: Set-LocalUser -Name <user> -Password <value>'] : c.act({ type: 'resetPassword', user: flag(args, '-Name') ?? args[0] })),
  net: (c, args) => {
    const [sub, user, change] = args;
    if (sub?.toLowerCase() !== 'user') return ['Supported: net user'];
    if (!user) return POWERSHELL['get-localuser'](c);
    if (!change) {
      const a = accountRows(c.env).find((x) => x.name.toLowerCase() === user.toLowerCase());
      return a ? [`User name       ${a.name}`, `Full name       ${a.fullName}`, `Comment         ${a.role}`, `Account active  ${a.enabled ? 'Yes' : 'No'}`] : [`No account named "${user}".`];
    }
    if (/^\/active:no$/i.test(change)) return c.act({ type: 'disableAccount', user });
    if (/^\/active:yes$/i.test(change)) return c.act({ type: 'enableAccount', user });
    if (/^\/del(ete)?$/i.test(change)) return c.act({ type: 'deleteAccount', user });
    return c.act({ type: 'resetPassword', user });
  },
  'remove-localuser': (c, args) => c.act({ type: 'deleteAccount', user: flag(args, '-Name') ?? args[0] }),
  'new-netfirewallrule': (c, args) => {
    const ip = flag(args, '-RemoteAddress');
    if (!ip || flag(args, '-Action')?.toLowerCase() !== 'block') return ['Usage: New-NetFirewallRule -DisplayName Block -Direction Inbound -RemoteAddress <IP> -Action Block'];
    return c.act({ type: 'blockIp', ip });
  },
};

function files({ env, host }, path) {
  if (path === '/var/log/auth.log') return authLogLines(env, host);
  if (path === '/etc/passwd') {
    return ['root:x:0:0:root:/root:/bin/bash', ...accountRows(env).map((a, i) => `${a.name}:x:${1001 + i}:${1001 + i}:${a.fullName}:/home/${a.name}:/bin/bash`)];
  }
  const task = env.tasks.find((t) => t.host === host.name && !t.removed && path === `/etc/cron.d/${t.name}`);
  if (task) return [`${task.schedule} ${task.user} ${task.command}`];
  return null;
}

function readFiles(c, command, paths, input) {
  if (!paths.length) return input ?? [`${command}: give a file, for example /var/log/auth.log`];
  return paths.flatMap((p) => files(c, p) ?? [`${command}: ${p}: No such file or directory`]);
}

function takeLines(c, command, args, input, fromEnd) {
  let n = 10;
  const paths = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '-n') n = Number(args[++i]);
    else if (/^-\d+$/.test(args[i])) n = Number(args[i].slice(1));
    else paths.push(args[i]);
  }
  const lines = readFiles(c, command, paths, input);
  return fromEnd ? lines.slice(Math.max(0, lines.length - n)) : lines.slice(0, n);
}

const BASH = {
  help: () => BASH_HELP,
  ls: ({ env, host }, args) => {
    if (args.filter((a) => !a.startsWith('-'))[0]?.replace(/\/$/, '') !== '/etc/cron.d') return ['Supported: ls /etc/cron.d'];
    return env.tasks.filter((t) => t.host === host.name && !t.removed).map((t) => t.name);
  },
  rm: (c, args) => {
    const name = args.find((a) => a.startsWith('/etc/cron.d/'))?.slice('/etc/cron.d/'.length);
    return name ? c.act({ type: 'removeTask', host: c.host.name, task: name }) : ['Only scheduled jobs can be removed here: rm /etc/cron.d/<name>'];
  },
  hostname: ({ host }) => [host.name],
  whoami: () => ['soc_analyst'],
  cat: (c, args, _raw, input) => readFiles(c, 'cat', args, input),
  head: (c, args, _raw, input) => takeLines(c, 'head', args, input, false),
  tail: (c, args, _raw, input) => takeLines(c, 'tail', args, input, true),
  grep: (c, args, _raw, input) => {
    const flags = args.filter((a) => /^-[ivcE]+$/.test(a)).join('');
    const [pattern, ...paths] = args.filter((a) => !/^-[ivcE]+$/.test(a));
    if (pattern === undefined) return ['Usage: grep [-i] [-v] [-c] <text> <file>'];
    const fold = (s) => (flags.includes('i') ? s.toLowerCase() : s);
    const found = readFiles(c, 'grep', paths, input).filter((l) => fold(l).includes(fold(pattern)) !== flags.includes('v'));
    return flags.includes('c') ? [String(found.length)] : found;
  },
  wc: (c, args, _raw, input) => {
    if (args[0] !== '-l') return ['Supported: wc -l'];
    return [String(readFiles(c, 'wc', args.slice(1), input).length)];
  },
  sort: (c, args, _raw, input) => [...readFiles(c, 'sort', args.filter((a) => !a.startsWith('-')), input)].sort(),
  uniq: (c, args, _raw, input = []) => {
    const groups = [];
    for (const line of input) {
      if (groups.at(-1)?.[0] === line) groups.at(-1)[1]++;
      else groups.push([line, 1]);
    }
    return groups.map(([line, n]) => (args.includes('-c') ? `${String(n).padStart(7)} ${line}` : line));
  },
  ps: ({ procs }) => table(['USER', 'PID', 'COMMAND'], procs.map((p) => [p.user, p.pid, p.cmd])),
  who: ({ sessions }) => table(['USER', 'SESSION', 'LOGIN TIME', 'FROM'], sessions.map((s) => [s.user, s.id, s.since, s.sourceIp])),
  w: (c) => BASH.who(c),
  ss: (c) => table(['Local', 'Peer', 'State', 'Owner'], connections(c)),
  netstat: (c) => BASH.ss(c),
  kill: (c, args) => {
    const pid = args.find((a) => /^\d+$/.test(a) && a !== '-9');
    return pid ? c.act({ type: 'killProcess', host: c.host.name, pid: Number(pid) }) : ['Usage: kill <PID>'];
  },
  loginctl: (c, args) => (args[0] === 'terminate-session' && args[1] ? c.act({ type: 'revokeSession', id: Number(args[1]) }) : ['Usage: loginctl terminate-session <ID>   (find IDs with: who)']),
  pkill: (c, args) => {
    const user = flag(args, '-u');
    if (!user) return ['Usage: pkill -KILL -u <user>'];
    const out = [
      ...c.sessions.filter((s) => s.user === user).flatMap((s) => c.act({ type: 'revokeSession', id: s.id })),
      ...c.procs.filter((p) => p.user === user).flatMap((p) => c.act({ type: 'killProcess', host: c.host.name, pid: p.pid })),
    ];
    return out.length ? out : [`Nothing is running as ${user}.`];
  },
  passwd: (c, args) => {
    const user = args.find((a) => !a.startsWith('-'));
    if (!user) return ['Usage: passwd [-l | -u] <user>'];
    if (args.includes('-l')) return c.act({ type: 'disableAccount', user });
    if (args.includes('-u')) return c.act({ type: 'enableAccount', user });
    return c.act({ type: 'resetPassword', user });
  },
  userdel: (c, args) => c.act({ type: 'deleteAccount', user: args.find((a) => !a.startsWith('-')) }),
  usermod: (c, args) => {
    const user = args.find((a) => !a.startsWith('-'));
    if (args.includes('-L')) return c.act({ type: 'disableAccount', user });
    if (args.includes('-U')) return c.act({ type: 'enableAccount', user });
    return ['Supported: usermod -L <user> or usermod -U <user>'];
  },
  iptables: (c, args) => {
    const ip = flag(args, '-s');
    if (!ip || flag(args, '-j') !== 'DROP') return ['Usage: iptables -A INPUT -s <IP> -j DROP'];
    if (args.includes('-D')) return c.act({ type: 'unblockIp', ip });
    return c.act({ type: 'blockIp', ip });
  },
  ufw: (c, args) => {
    const ip = flag(args, 'from');
    if (!ip) return ['Usage: ufw deny from <IP>'];
    if (args[0] === 'delete') return c.act({ type: 'unblockIp', ip });
    return args[0] === 'deny' ? c.act({ type: 'blockIp', ip }) : ['Usage: ufw deny from <IP>'];
  },
};

const POWERSHELL_FILTERS = {
  'select-string': (lines, args) => lines.filter((l) => l.toLowerCase().includes(String(flag(args, '-Pattern') ?? args[0] ?? '').toLowerCase())),
  'select-object': (lines, args) => {
    const first = flag(args, '-First'), last = flag(args, '-Last');
    if (first !== undefined) return lines.slice(0, Number(first) + 2);
    if (last !== undefined) return [...lines.slice(0, 2), ...lines.slice(2).slice(-Number(last))];
    return lines;
  },
  'measure-object': (lines) => [`Count : ${lines.length}`],
};

export function promptFor(env, hostName) {
  const host = findHost(env, hostName);
  return host.platform === 'windows' ? 'PS C:\\>' : `soc_analyst@${host.name}:~$`;
}

export function runCommand(env, line, hostName) {
  const windows = findHost(env, hostName).platform === 'windows';
  const commands = windows ? POWERSHELL : BASH;
  let output;
  for (const [i, segment] of split(line, /\|/).entries()) {
    let parts = words(segment);
    if (!windows && parts[0] === 'sudo') parts = parts.slice(1);
    if (!parts.length) continue;
    const [name, ...args] = parts;
    const key = windows ? name.toLowerCase() : name;
    if (windows && i > 0 && Object.hasOwn(POWERSHELL_FILTERS, key)) output = POWERSHELL_FILTERS[key](output ?? [], args);
    else if (Object.hasOwn(commands, key)) output = commands[key](context(env, hostName), args, segment, i > 0 ? output : undefined);
    else return [`${name}: command not recognized in this simulator. Type "help" to see what works.`];
  }
  return output ?? [];
}
