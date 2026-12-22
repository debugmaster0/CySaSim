import { ask, query, commands, fixes } from './kit.js';

const PASSIVE = new Set(['requireMfa', 'patchHost', 'enableDdosProtection']);

export default {
  id: 'ransomware', name: 'Ransomware', technique: 'T1486', level: 'Advanced',
  build(w) {
    const { server, victim: u, victimPc: pc, rng } = w;
    const ip = w.externalIp();
    const share = w.pick('D:\\Shares\\Finance\\', '/srv/data/finance/');
    const file = w.addFile(pc.name, `C:\\Users\\${u.name}\\Downloads\\invoice.pdf.exe`, { malicious: true });
    let t = w.start();
    const start = t;
    w.file(t, { computer: pc.name, account: u.name, action: 'Create', path: file });
    const pid = w.proc((t += 30), pc.name, u.name, 'invoice.pdf.exe', file, 'explorer.exe', { alive: true, malicious: true });
    w.env.processes.find((p) => p.pid === pid).encrypts = server.name;
    server.encrypted = true;
    w.net((t += 5), { computer: pc.name, src: pc.ip, dest: ip, sent: 900, received: 2400 });
    w.connect(pc.name, `${ip}:443`, { pid });
    w.auth((t += 5), { account: u.name, ip: pc.ip, ok: true, protocol: 'File share' });
    const count = rng.int(40, 70);
    for (let i = 1; i <= count; i++) w.file(t + Math.floor(i / 4), { account: u.name, action: 'Rename', path: `${share}ledger-${String(i).padStart(3, '0')}.xlsx.locked` });
    w.file((t += 30), { account: u.name, action: 'Create', path: `${share}READ_ME_TO_RECOVER.txt` });
    const fix = fixes(w);
    const first = {
      label: `Isolated ${pc.name} before doing anything else`, why: 'Every second it stays connected, more files are lost.', noStep: true,
      met: (e) => { const a = e.history.find((x) => !PASSIVE.has(x.type)); return a?.type === 'isolateHost' && a.host === pc.name; },
      allow: [],
    };
    return {
      incident: { title: `Many files renamed on ${server.name}`, severity: 'High', host: server.name, start: t, rule: 'More than 20 files renamed by one account in 1 minute' },
      severity: 'Critical',
      story: `${u.name} ran ${file} on ${pc.name}. It contacted ${ip} and then encrypted ${count} files on the share on ${server.name}, leaving a ransom note.`,
      advice: 'Block executables arriving as downloads, limit who can write to shares, and test restoring from backups regularly. Do not pay.',
      questions: [
        ask.account(u.name, 'Account whose access was used'),
        ask.text('origin', 'Infected host', pc.name, `It ran on ${pc.name}.`),
        ask.text('encrypted', 'How many files were encrypted?', count, `${count} files.`),
        ask.text('file', 'Full path of the ransomware program', file, file),
        ask.text('pid', 'PID of the ransomware', pid, `PID ${pid}.`), ask.ip(ip),
      ],
      affected: [pc.name],
      steps: [
        query('Measure the damage', 'Mass renaming with a new extension is encryption in progress. Speed matters: note the account quickly.', 'Count renamed files by account.', 'FileLogs\n| where Action == "Rename"\n| summarize files=count() by Account', 'FileLogs', (r) => r.Account === u.name && r.files === count),
        query('Which machine is doing it?', 'The files are on the server, but the program doing the damage is elsewhere.', 'Find where that account connected from.', `AuthLogs\n| where Account == "${u.name}"`, 'AuthLogs', (r) => r.SourceIP === pc.ip && r.Protocol === 'File share'),
        query('Find the program', 'A double extension such as .pdf.exe is a classic disguise.', 'Search processes on that host.', `ProcessLogs\n| where Computer == "${pc.name}"`, 'ProcessLogs', (r) => r.PID === pid),
        commands('Confirm on the host', 'See that it is still running and what it talks to.', 'Check connections and processes.', pc.name, 'Get-NetTCPConnection\nGet-Process'),
      ],
      fixes: [fix.isolate(pc.name, 'Do this first. Cutting it off stops the encryption spreading.'), first, fix.kill(pid, pc.name), fix.block(ip), fix.reset(u.name), fix.reimage(pc.name), fix.restore(server.name)],
      hints: [
        'Files are changing right now. What is the fastest way to stop more damage?',
        'The server is the victim. Which workstation is connected to it as that account?',
        'After containment comes recovery: a clean machine, then clean files.',
      ],
    };
  },
};
