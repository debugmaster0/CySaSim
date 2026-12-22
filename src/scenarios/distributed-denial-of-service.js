import { ask, query, fixes } from './kit.js';

export default {
  id: 'distributed-denial-of-service', name: 'Distributed denial of service', technique: 'T1498', level: 'Intermediate',
  build(w) {
    const { server, rng } = w;
    const bots = [...new Set(Array.from({ length: 60 }, () => w.externalIp()))];
    let t = w.start();
    const start = t;
    for (let i = 0; i < 8; i++) w.net(t + i * 20, { src: `198.18.0.${10 + i}`, dest: server.ip });
    let i = 0;
    for (const src of bots) for (let n = 0; n < 4; n++) w.net(t + Math.floor(i++ / 10), { src, dest: server.ip, sent: rng.int(300, 500), received: 0 });
    const fix = fixes(w);
    const block = { type: 'blockIp' };
    return {
      incident: { title: `Web service on ${server.name} is unreachable`, severity: 'High', host: server.name, start: t + 20, rule: 'Health check failed 3 times in a row' },
      severity: 'Critical',
      story: `${bots.length} sources flooded the web service on ${server.name} until it stopped responding.`,
      advice: `Keep upstream DDoS protection in place and have a runbook with the provider.`,
      questions: [
        ask.text('sources', 'How many flooding sources are there?', bots.length, `${bots.length} addresses.`),
        ask.text('target', 'Targeted port', 443, 'The HTTPS service on 443.'),
        ask.select('kind', 'What makes this different from a simple denial of service?', ['Traffic comes from many sources at once', 'It uses a stolen password', 'It reads files'], 'Traffic comes from many sources at once', 'Distributed means many sources.'),
      ],
      affected: [],
      // Blocking individual bots is harmless, though it will not solve the problem.
      alsoAllowed: bots.map((ip) => ({ ...block, ip })),
      steps: [
        query('Count traffic by source', 'See who is sending the requests.', 'Look at how many rows come back.', `NetworkLogs\n| where DestinationIP == "${server.ip}"\n| summarize requests=count() by SourceIP\n| sort by requests desc`, 'NetworkLogs', (r) => r.SourceIP === bots[0]),
        query('Measure the spread', 'dcount() tells you how many different sources there are.', 'Count only the requests that got no reply.', 'NetworkLogs\n| where BytesReceived == 0\n| summarize sources=dcount(SourceIP), requests=count() by DestinationPort', 'NetworkLogs', (r) => r.sources === bots.length),
      ],
      fixes: [fix.ddos()],
      hints: [
        'Count different sources, not only requests.',
        'Could you realistically block them one by one?',
        'Look on the Network tab for a defence that works upstream.',
      ],
    };
  },
};
