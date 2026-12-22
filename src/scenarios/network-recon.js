import { ask, query, commands, fixes } from './kit.js';

export default {
  id: 'network-recon', name: 'Network reconnaissance', technique: 'T1046', level: 'Beginner',
  build(w) {
    const { server, bystander: u, otherPc: pc, rng } = w;
    const ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 8080, 8443];
    let t = w.start();
    const start = t;
    const file = w.addFile(pc.name, `C:\\Users\\${u.name}\\Downloads\\netscan.exe`, { malicious: true });
    w.file(t, { computer: pc.name, account: u.name, action: 'Create', path: file });
    const pid = w.proc((t += 20), pc.name, u.name, 'netscan.exe', `netscan.exe -p 1-10000 ${server.ip}`, 'explorer.exe', { alive: true, malicious: true });
    for (const port of ports) w.net((t += rng.int(0, 2)), { computer: server.name, src: pc.ip, dest: server.ip, port, action: [22, 80, 443, 445, 3389].includes(port) ? 'Allowed' : 'Denied', sent: 60, received: 0 });
    const fix = fixes(w);
    return {
      incident: { title: `Many blocked connections to ${server.name}`, severity: 'Low', host: server.name, start: t, rule: 'More than 10 denied connections from one source in 1 minute' },
      severity: 'High',
      story: `A scanning tool on ${pc.name} probed ${ports.length} ports on ${server.name}. Find out how the tool arrived.`,
      advice: `Segment the network and restrict who can install software.`,
      questions: [
        ask.text('origin', 'Host doing the scanning', pc.name, `The scan came from ${pc.name}.`),
        ask.ip(pc.ip, 'Source IP address'),
        ask.text('ports', 'How many different ports were probed?', ports.length, `${ports.length} ports.`),
        ask.text('pid', 'PID of the scanning program', pid, `PID ${pid}.`),
      ],
      affected: [pc.name],
      steps: [
        query('Look at the denied traffic', 'Before attacking, intruders map which services are listening.', 'Notice the source and the DestinationPort column.', 'NetworkLogs\n| where Action == "Denied"', 'NetworkLogs', (r) => r.SourceIP === pc.ip),
        query('Count ports per source', 'One source touching many ports in seconds is a port scan.', 'Count different ports by source.', `NetworkLogs\n| where DestinationIP == "${server.ip}"\n| summarize ports=dcount(DestinationPort) by SourceIP`, 'NetworkLogs', (r) => r.SourceIP === pc.ip && r.ports > 10),
        query('Which machine and program?', 'An internal source means one of your own hosts is being used.', `Find what ran against ${server.ip}.`, `ProcessLogs\n| where CommandLine contains "${server.ip}"`, 'ProcessLogs', (r) => r.PID === pid),
        commands('Check the scanning host', 'Confirm it is still running.', 'List its processes.', pc.name, 'Get-Process'),
      ],
      fixes: [fix.isolate(pc.name), fix.kill(pid, pc.name), fix.quarantine(file, pc.name)],
      hints: [
        'Count how many different ports each source touched.',
        'The source address is inside your network. Which host has it?',
        'Contain that host and remove the tool.',
      ],
    };
  },
};
