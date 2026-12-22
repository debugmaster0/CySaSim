import { ask, query, commands, fixes } from './kit.js';

export default {
  id: 'lateral-movement', name: 'Lateral movement', technique: 'T1021', level: 'Advanced',
  build(w) {
    const { server, victimPc, admin, rng } = w;
    const db = w.addHost(w.pick('SRV-DB01', 'db-prod01'), '10.20.0.80', 'Database server');
    let t = w.start();
    const start = t;
    const hop = (to, from) => w.auth((t += rng.int(120, 300)), { computer: to.name, account: admin.name, ip: from.ip, ok: true, protocol: w.remote });
    const first = w.proc(t, victimPc.name, admin.name, 'powershell.exe', `powershell.exe -Command "${w.pick(`mstsc /v:${server.name}`, `ssh ${admin.name}@${server.ip}`)}"`, 'winword.exe', { alive: true, malicious: true });
    hop(server, victimPc);
    const s1 = w.session(admin.name, server.name, victimPc.ip, t, { malicious: true });
    w.proc((t += 60), server.name, admin.name, w.pick('net.exe', 'ping'), w.pick(`net view \\\\${db.name}`, `ping -c 1 ${db.name}`), w.pick('cmd.exe', 'bash'));
    hop(db, server);
    w.net(t, { computer: server.name, src: server.ip, dest: db.ip, port: w.pick(3389, 22) });
    const s2 = w.session(admin.name, db.name, server.ip, t, { malicious: true });
    const second = w.proc((t += 60), db.name, admin.name, w.pick('sqlcmd.exe', 'mysqldump'), w.pick('sqlcmd -Q "SELECT * FROM customers" -o C:\\Temp\\c.txt', 'mysqldump --all-databases --result-file=/tmp/c.sql'), w.pick('cmd.exe', 'bash'), { alive: true, malicious: true });
    const fix = fixes(w);
    return {
      incident: { title: `Unusual administrator logon to ${db.name}`, severity: 'Medium', host: db.name, start: t, rule: 'Administrator logon to a database server from a host never seen before' },
      severity: 'Critical',
      story: `Using ${admin.name}'s credentials, activity starting on ${victimPc.name} moved through ${server.name} to ${db.name} and began dumping the database.`,
      advice: `Separate administrator accounts from daily use and restrict which hosts may reach the database.`,
      questions: [
        ask.account(admin.name),
        ask.text('origin', 'Host where the chain started', victimPc.name, `It began on ${victimPc.name}.`),
        ask.text('middle', 'Host used as the stepping stone', server.name, `${server.name} was the middle hop.`),
        ask.text('pid', `PID of the malicious process on ${db.name}`, second, `PID ${second} was dumping the database.`),
      ],
      affected: [victimPc.name, server.name, db.name],
      steps: [
        query('Who logged on to the database server?', 'Lateral movement is one stolen credential used to hop from machine to machine.', 'Note the source address.', `AuthLogs\n| where Computer == "${db.name}" and Account == "${admin.name}"`, 'AuthLogs', (r) => r.Computer === db.name && r.SourceIP === server.ip),
        query('Trace it back', 'The source is another of your own hosts. Follow each hop until you reach where it began.', 'List all of this account\'s logins with computer and source.',
          `AuthLogs\n| where Account == "${admin.name}"\n| project TimeGenerated, Computer, SourceIP`, 'AuthLogs', (r) => r.SourceIP === victimPc.ip && r.Computer === server.name),
        query('What ran on each hop?', 'The parent process often shows how it started. Why would a word processor launch PowerShell?', 'Read processes for this account across all hosts.',
          `ProcessLogs\n| where Account == "${admin.name}"`, 'ProcessLogs', (r) => r.PID === first),
        commands('Check the database server', 'Confirm what is live now.', 'Look at sessions and processes.', db.name, w.pick('query user\nGet-Process', 'who\nps aux')),
      ],
      fixes: [
        fix.isolate(victimPc.name), fix.kill(first, victimPc.name), fix.endSession(s1, server.name), fix.endSession(s2, db.name), fix.kill(second, db.name), fix.reset(admin.name),
      ],
      hints: [
        'The source of that logon is one of your own machines. Where did THAT machine\'s activity come from?',
        'Follow the same account backwards through AuthLogs and ProcessLogs.',
        'Every hop needs cleaning: the starting host, each session, each process, and the credential.',
      ],
    };
  },
};
