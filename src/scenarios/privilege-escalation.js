import { ask, query, commands, look, fixes } from './kit.js';

export default {
  id: 'privilege-escalation', name: 'Privilege escalation', technique: 'T1068', level: 'Intermediate',
  build(w) {
    const { server, victim: u, rng } = w;
    let t = w.start();
    w.auth(t, { account: u.name, ip: u.ip, ok: true });
    const session = w.session(u.name, server.name, u.ip, t, { malicious: true });
    const top = w.pick('SYSTEM', 'root');
    const path = w.addFile(server.name, w.pick('C:\\Users\\Public\\spool-fix.exe', '/tmp/pk-fix'), { malicious: true });
    w.file((t += 40), { account: u.name, action: 'Create', path });
    w.proc((t += 20), server.name, u.name, path.split(/[\\/]/).at(-1), path, w.pick('cmd.exe', 'bash'));
    const pid = w.proc((t += rng.int(3, 9)), server.name, top, w.pick('cmd.exe', 'bash'), w.pick('cmd.exe /c "whoami && net localgroup administrators"', '/bin/bash -p'), path.split(/[\\/]/).at(-1), { alive: true, malicious: true });
    w.audit((t += 30), { actor: top, action: 'GroupMemberAdded', target: u.name, details: `Added to group: ${w.pick('Administrators', 'sudo')}` });
    const fix = fixes(w);
    return {
      incident: { title: `${top} shell started by an unusual parent on ${server.name}`, severity: 'Medium', host: server.name, start: t, rule: `A shell running as ${top} whose parent program is not a system component` },
      severity: 'Critical',
      story: `${u.name} ran ${path}, which gave a ${top} shell on ${server.name} and added the account to the administrators.`,
      advice: `Patch promptly and block programs from running out of temporary or public folders.`,
      questions: [
        ask.account(u.name, 'Account that gained higher privileges'),
        ask.text('file', 'Full path of the exploit file', path, `The file was ${path}.`),
        ask.text('pid', 'PID of the high-privilege shell', pid, `PID ${pid}.`),
        ask.select('gained', 'What level of access was gained?', ['Another standard user', 'Full control of the host', 'Read-only access'], 'Full control of the host', `${top} can do anything on the machine.`),
      ],
      affected: [server.name],
      steps: [
        query('Inspect the shell', `A normal user's program should never be the parent of a ${top} process.`, 'Read the parent and command line.', `ProcessLogs\n| where Account == "${top}" and ParentProcess !in ("services.exe", "wininit.exe", "systemd", "nginx", "cron")`, 'ProcessLogs', (r) => r.PID === pid),
        query('Where did the parent come from?', 'Exploits have to be written to disk or downloaded first.', 'Look for newly created files.', 'FileLogs\n| where Action == "Create"', 'FileLogs', (r) => r.FilePath === path),
        query('What changed?', 'Attackers make their new power permanent.', 'Check the audit log for group changes.', 'AuditLogs\n| where Action == "GroupMemberAdded"', 'AuditLogs', (r) => r.Target === u.name),
        look('accounts', 'Check the account', 'Confirm who this is.', `Find ${u.name}.`),
        commands('Check the live host', 'Is the shell still open?', 'Look at sessions and processes.', server.name, w.pick('query user\nGet-Process', 'who\nps aux')),
      ],
      fixes: [fix.kill(pid, server.name), fix.endSession(session, server.name), fix.reset(u.name, 'The account was used to attack the server, and may itself be stolen.'), fix.quarantine(path, server.name), fix.patch(server.name)],
      hints: [
        'Look at parent and child processes: who started the privileged one?',
        'Find the file behind that parent, then check what was changed afterwards.',
        'Remove the shell, the access and the tool, and close the hole it used.',
      ],
    };
  },
};
