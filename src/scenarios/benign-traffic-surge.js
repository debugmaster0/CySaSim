import { ask, query, look } from './kit.js';

// Looks like a denial of service; is a product launch.
export default {
  id: 'benign-traffic-surge', name: 'Look-alike: launch day traffic', technique: null, level: 'Intermediate',
  build(w) {
    const { server, rng, people, admin } = w;
    const visitors = [...new Set(Array.from({ length: 60 }, () => w.externalIp()))];
    let t = w.start();
    const start = t;
    for (const p of rng.shuffle(people).slice(0, 4)) w.mail(t - 3600, { sender: 'marketing@cysacorp.example', recipient: p.name, subject: 'Product launch goes live this morning' });
    w.audit(t - 3000, { actor: admin.name, action: 'ChangeApproved', target: server.name, details: 'Publish launch page; expect heavy web traffic' });
    let i = 0;
    for (const src of visitors) for (let n = 0; n < rng.int(2, 5); n++) w.net(t + Math.floor(i++ / 4), { src, dest: server.ip, sent: rng.int(400, 2500), received: rng.int(20, 400) * 1000 });
    return {
      incident: { title: `Web service on ${server.name} is responding slowly`, severity: 'Medium', host: server.name, start: start + 30, rule: 'Average response time above 5 seconds' },
      verdict: 'Benign positive (real but expected activity)', severity: 'Low',
      story: `${visitors.length} visitors arrived for a planned product launch and were served normally. No containment was needed, though capacity could be reviewed.`,
      advice: `Ask to be told about launches in advance.`,
      questions: [
        ask.text('sources', 'How many outside sources are connecting?', visitors.length, `${visitors.length} visitors.`),
        ask.select('served', 'Are those requests receiving content back?', ['Yes, normal sized pages', 'No, nothing comes back'], 'Yes, normal sized pages', 'Real visitors download pages; a flood usually does not wait for replies.'),
        ask.select('why', 'What explains the traffic?', ['A planned product launch', 'A botnet', 'A single scripted client'], 'A planned product launch', 'The launch was announced and approved.'),
      ],
      affected: [],
      steps: [
        query('Count traffic by source', 'Many sources could be a botnet or many customers.', 'See how requests are spread.', `NetworkLogs\n| where DestinationIP == "${server.ip}"\n| summarize requests=count() by SourceIP\n| sort by requests desc`, 'NetworkLogs', (r) => r.SourceIP === visitors[0]),
        query('Are they real visitors?', 'Compare what is sent with what comes back.', 'Count sources that received content.', 'NetworkLogs\n| where BytesReceived > 0 and SourceIP !startswith "10."\n| summarize sources=dcount(SourceIP) by DestinationPort', 'NetworkLogs', (r) => r.sources >= visitors.length),
        query('Was this expected?', 'Business events cause spikes.', 'Check approved changes.', 'AuditLogs\n| where Action == "ChangeApproved"', 'AuditLogs', (r) => r.Target === server.name),
        look('email', 'Look for an announcement', 'Other teams often know why before the SOC does.', 'Check today\'s mail.'),
      ],
      fixes: [],
      hints: ['Do these requests behave like people or like a flood?', 'Was anything planned for today?', 'Blocking customers would cause the outage you are trying to prevent.'],
    };
  },
};
