import { ask, query, commands, fixes } from './kit.js';

export default {
  id: 'account-takeover', name: 'Account takeover', technique: 'T1078', level: 'Intermediate',
  build(w) {
    const { server, victim: u, rng } = w;
    const ip = w.externalIp();
    const place = rng.pick(['Lagos, NG', 'Minsk, BY', 'Sao Paulo, BR', 'Hanoi, VN']);
    let t = w.start();
    w.auth(t, { account: u.name, ip, ok: true, location: place, protocol: 'VPN' });
    const start = t;
    const session = w.session(u.name, server.name, ip, t, { malicious: true });
    const secrets = w.pick(['D:\\Shares\\Finance\\payroll.xlsx', 'D:\\Shares\\HR\\salaries.csv', 'D:\\Shares\\IT\\admin-passwords.kdbx', 'C:\\Windows\\System32\\config\\SAM'], ['/etc/shadow', '/root/.ssh/id_rsa', '/srv/data/finance/payroll.xlsx', '/srv/data/hr/salaries.csv']);
    for (const path of secrets) w.file((t += rng.int(20, 90)), { account: u.name, action: 'Read', path, result: 'Denied' });
    const pid = w.proc((t += 30), server.name, u.name, w.pick('findstr.exe', 'find'),
      w.pick('findstr /s /i "password" D:\\Shares\\*.*', 'find / -name "*password*" -type f'), w.pick('cmd.exe', 'bash'), { alive: true, malicious: true });
    const fix = fixes(w);
    return {
      incident: { title: `Denied access to sensitive files on ${server.name}`, severity: 'Low', host: server.name, start: t, rule: 'One account denied access to 3 or more sensitive files' },
      severity: 'High',
      story: `Someone in ${place} used a valid password for ${u.name}, was refused several sensitive files and started searching for passwords.`,
      advice: `Require MFA and alert on sign-ins from new countries.`,
      questions: [
        ask.account(u.name), ask.ip(ip),
        ask.text('denied', 'How many sensitive files were refused?', secrets.length, `${secrets.length} denied reads.`),
        ask.text('pid', 'PID of the suspicious process', pid, `PID ${pid} was searching for passwords.`),
      ],
      affected: [server.name],
      steps: [
        query('Read the denied access', 'There are no failed logins here. The clue is someone trying things they never normally do.', 'Which account, and what kind of files?', 'FileLogs\n| where Result == "Denied"', 'FileLogs', (r) => r.Account === u.name && r.Result === 'Denied'),
        query('How did they log in?', 'A correct password proves nothing about WHO typed it. Compare location, address and protocol with their usual logins.', 'Look at every login for this account.',
          `AuthLogs\n| where Account == "${u.name}"`, 'AuthLogs', (r) => r.SourceIP === ip),
        query('What did they run?', 'Processes show intent.', 'Check this account\'s processes.', `ProcessLogs\n| where Account == "${u.name}"`, 'ProcessLogs', (r) => r.PID === pid),
        commands('Check the live host', 'Is the intruder still on?', 'Look at sessions and processes.', server.name, w.pick('query user\nGet-Process', 'who\nps aux')),
      ],
      fixes: [fix.endSession(session, server.name), fix.reset(u.name), fix.kill(pid, server.name), fix.block(ip), fix.mfa(u.name)],
      hints: [
        'No failed logins does not mean the login was legitimate.',
        'Compare this login with where and how that person normally signs in.',
        'A stolen password that works needs live access removed and more than a new password.',
      ],
    };
  },
};
