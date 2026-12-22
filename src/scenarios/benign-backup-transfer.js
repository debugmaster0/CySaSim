import { ask, query, commands } from './kit.js';

// Looks like data exfiltration; is the off-site backup.
export default {
  id: 'benign-backup-transfer', name: 'Look-alike: off-site backup', technique: null, level: 'Intermediate',
  build(w) {
    const { server, admin, service, rng } = w;
    const ip = w.externalIp();
    const domain = 'vault.backup-provider.example';
    const ticket = `CHG-${rng.int(3000, 8999)}`;
    const archive = w.addFile(server.name, w.pick('D:\\Backups\\nightly.zip', '/mnt/backup/nightly.tar.gz'));
    let t = w.start();
    w.audit(7 * 3600, { actor: admin.name, action: 'ChangeApproved', target: server.name, details: `${ticket}: off-site backup to ${domain}, run by ${service}` });
    w.file((t += 30), { account: service, action: 'Create', path: archive });
    const pid = w.proc((t += 40), server.name, service, 'curl', `curl -T ${archive} https://${domain}/upload`, w.pick('taskeng.exe', 'cron'), { alive: true });
    for (let i = 0; i < 6; i++) w.net((t += 60), { src: server.ip, dest: ip, domain, sent: rng.int(60, 90) * 1000000, received: 2000 });
    w.connect(server.name, `${ip}:443`, { pid });
    return {
      incident: { title: `Large outbound transfer from ${server.name}`, severity: 'Medium', host: server.name, start: t, rule: 'More than 200 MB sent to a single external address in 10 minutes' },
      verdict: 'Benign positive (real but expected activity)', severity: 'Low',
      story: `The upload was the approved off-site backup (${ticket}) run by ${service}. No action was needed.`,
      advice: `Add the backup destination to the rule's known list.`,
      questions: [
        ask.text('account', 'Account running the transfer', service, `It ran as ${service}.`),
        ask.text('domain', 'Destination domain', domain, domain),
        ask.text('ticket', 'Change ticket that covers it', ticket, `${ticket} approved this backup.`),
        ask.text('file', 'Full path of the file being sent', archive, archive),
      ],
      affected: [],
      steps: [
        query('Measure the transfer', 'A large upload is how data theft looks, and also how a backup looks.', 'Total the bytes sent by destination.', 'NetworkLogs\n| summarize total=sum(BytesSent) by DestinationIP, Domain\n| sort by total desc', 'NetworkLogs', (r) => r.Domain === domain && r.total > 100000000),
        query('Who and how?', 'Check which account started it, and what launched the program.', 'Read the account and parent process.', `ProcessLogs\n| where CommandLine contains "${domain}"`, 'ProcessLogs', (r) => r.PID === pid),
        query('What was sent?', 'Know what left the building.', 'Look for the archive.', 'FileLogs\n| where Action == "Create"', 'FileLogs', (r) => r.FilePath === archive),
        query('Was it approved?', 'A service account and a scheduled parent are reassuring, but a written approval settles it.', 'Look for an approved change.', 'AuditLogs\n| where Action == "ChangeApproved"', 'AuditLogs', (r) => r.Details.includes(domain)),
        commands('Check the live host', 'See the transfer for yourself.', 'Look at processes and connections.', server.name, w.pick('Get-Process\nGet-NetTCPConnection', 'ps aux\nss -tnp')),
      ],
      fixes: [],
      hints: ['Who is sending it, and what started that program?', 'Look for a record of approval.', 'Stopping legitimate work has a cost too.'],
    };
  },
};
