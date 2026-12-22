import { ask, query, commands, fixes } from './kit.js';

export default {
  id: 'persistence', name: 'Persistence: scheduled task', technique: 'T1053', level: 'Intermediate',
  build(w) {
    const { server, victim: u, admin, rng, env } = w;
    const ip = w.externalIp();
    const name = w.pick(rng.pick(['WindowsUpdateCheck', 'OneDriveSyncHelper']), rng.pick(['logrotate-daily', 'apt-compat-helper']));
    const script = w.addFile(server.name, w.pick('C:\\ProgramData\\svc\\sync.ps1', '/usr/local/lib/.sync.sh'), { malicious: true });
    const command = w.pick(`powershell.exe -WindowStyle Hidden -File ${script}`, `/bin/bash ${script}`);
    const runner = w.pick('svchost.exe', 'cron');
    const task = (taskName, user, schedule, run) => env.tasks.push({ host: server.name, name: taskName, user, schedule, command: run, runner, removed: false });
    task(w.pick('NightlyBackup', 'nightly-backup'), w.service, w.pick('Daily 01:00', '0 1 * * *'), w.pick('wbengine.exe', '/usr/bin/rsync -a /srv/data /mnt/backup'));
    w.audit(8 * 3600 + 120, { actor: admin.name, action: 'TaskCreated', target: env.tasks[0].name, details: 'Nightly backup, approved' });

    let t = w.start();
    w.auth(t, { account: u.name, ip, ok: true, protocol: 'VPN' });
    const session = w.session(u.name, server.name, ip, t, { malicious: true });
    w.file((t += 40), { account: u.name, action: 'Create', path: script });
    task(name, u.name, w.pick('Every 5 minutes', '*/5 * * * *'), command);
    w.audit((t += 20), { actor: u.name, action: 'TaskCreated', target: name, details: 'No ticket' });
    for (let i = 1; i <= 4; i++) w.proc(t + i * 300 - 250, server.name, u.name, w.pick('powershell.exe', 'bash'), command, runner);
    const pid = w.proc(t + 1250, server.name, u.name, w.pick('powershell.exe', 'bash'), command, runner, { alive: true, malicious: true });
    env.processes.find((p) => p.pid === pid).task = name;
    w.connect(server.name, `${ip}:8080`, { pid });
    const fix = fixes(w);
    return {
      incident: { title: `The same program keeps starting on ${server.name}`, severity: 'Low', host: server.name, start: t + 1300, rule: 'One command line started 5 or more times in 30 minutes' },
      severity: 'High',
      story: `An outside address (${ip}) signed in as ${u.name} over VPN, wrote ${script} and created the scheduled task ${name}, which relaunched it every five minutes so the attacker would keep a foothold after being logged off.`,
      advice: 'Review all scheduled tasks on other servers, require MFA for VPN, and alert on new tasks that have no change ticket.',
      questions: [
        ask.account(u.name), ask.ip(ip),
        ask.text('task', 'Name of the malicious scheduled task', name, `${name} had no ticket.`),
        ask.text('file', 'Full path of the script it runs', script, script),
        ask.text('pid', 'PID of the running copy when you were alerted', pid, `PID ${pid}.`),
      ],
      affected: [server.name],
      steps: [
        query('Spot the repetition', 'A program that keeps coming back is being started by something.', 'Count how often each command line ran.', 'ProcessLogs\n| summarize count() by CommandLine, ParentProcess\n| sort by count_ desc', 'ProcessLogs', (r) => r.CommandLine === command && r.count_ >= 5),
        query('Who scheduled it?', 'Persistence means arranging to stay: a scheduled task survives logoffs and reboots.', 'Compare the tasks created today.', 'AuditLogs\n| where Action == "TaskCreated"', 'AuditLogs', (r) => r.Target === name),
        query('How did they get in?', 'Removing the task is not enough if the way in stays open.', 'Check that account\'s logins.', `AuthLogs\n| where Account == "${u.name}"`, 'AuthLogs', (r) => r.SourceIP === ip),
        commands('Read the schedule on the host', 'See what runs, how often and as whom.', 'List the scheduled jobs and processes.', server.name, w.pick('Get-ScheduledTask\nGet-Process', `ls /etc/cron.d\ncat /etc/cron.d/${name}\nps aux`)),
      ],
      fixes: [fix.removeTask(name, server.name), fix.killTask(name, server.name), fix.quarantine(script, server.name), fix.endSession(session, server.name), fix.reset(u.name), fix.block(ip)],
      hints: [
        'Which command keeps reappearing, and what is its parent?',
        'Something was created to keep restarting it. The audit log records that.',
        'Order matters: remove what restarts it before you stop it.',
      ],
    };
  },
};
