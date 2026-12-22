import { ask, query, commands, fixes } from './kit.js';

export default {
  id: 'command-and-control', name: 'Command and control beacon', technique: 'T1071', level: 'Intermediate',
  build(w) {
    const { victim: u, victimPc: pc, rng } = w;
    const ip = w.externalIp();
    const domain = rng.pick(['update-check.example', 'cdn-telemetry.example', 'ms-patch.example']);
    const file = w.addFile(pc.name, `C:\\Users\\${u.name}\\AppData\\Roaming\\updater.exe`, { malicious: true });
    w.addFile(pc.name, `C:\\Users\\${u.name}\\Downloads\\quarterly-report.xlsx`);
    let t = w.start();
    const start = t;
    w.file(t, { computer: pc.name, account: u.name, action: 'Create', path: file });
    const pid = w.proc((t += 10), pc.name, u.name, 'updater.exe', file, 'chrome.exe', { alive: true, malicious: true });
    const beats = rng.int(20, 30);
    for (let i = 0; i < beats; i++) w.net(t + i * 60, { computer: pc.name, src: pc.ip, dest: ip, domain, sent: 640, received: 128 });
    w.connect(pc.name, `${ip}:443`, { pid });
    const fix = fixes(w);
    return {
      incident: { title: `Repeated connections to a new domain from ${pc.name}`, severity: 'Low', host: pc.name, start: start + 600, rule: 'More than 10 connections to a domain first seen today' },
      severity: 'High',
      story: `A program in ${u.name}'s profile on ${pc.name} contacted ${domain} (${ip}) every 60 seconds for instructions.`,
      advice: `Block unsigned programs running from AppData and watch for regular beaconing.`,
      questions: [
        ask.text('domain', 'Command and control domain', domain, `The beacon called ${domain}.`), ask.ip(ip),
        ask.text('interval', 'Seconds between connections', 60, 'A machine-regular 60 seconds.'),
        ask.text('file', 'Full path of the malicious file', file, file),
      ],
      affected: [pc.name],
      steps: [
        query('Count the connections', 'Malware "phones home" for instructions. Count how often each domain is contacted.', 'Which domain stands out?', 'NetworkLogs\n| summarize count() by Domain, DestinationIP\n| sort by count_ desc', 'NetworkLogs', (r) => r.Domain === domain && r.count_ >= beats),
        query('Look at the rhythm', 'People browse irregularly. Identical small messages at a fixed interval are a beacon.', 'Read the timestamps and byte counts.', `NetworkLogs\n| where Domain == "${domain}"`, 'NetworkLogs', (r) => r.Domain === domain),
        query('Find the program', 'Something on the host is making those calls. Programs running from AppData deserve suspicion.', 'Search processes on that host.', `ProcessLogs\n| where Computer == "${pc.name}" and CommandLine contains "AppData"`, 'ProcessLogs', (r) => r.PID === pid),
        commands('Confirm on the host', 'Match the connection to a process.', 'Check connections and processes.', pc.name, 'Get-NetTCPConnection\nGet-Process'),
      ],
      fixes: [fix.isolate(pc.name), fix.kill(pid, pc.name), fix.quarantine(file, pc.name, 'Quarantine the implant, or reimage the laptop if you cannot trust it.'), fix.block(ip), fix.blockDomain(domain)],
      hints: [
        'Count connections per destination and look at their timing.',
        'Which process on that host would be responsible?',
        'Cut the host off, remove the running program and its file, and block where it was calling.',
      ],
    };
  },
};
