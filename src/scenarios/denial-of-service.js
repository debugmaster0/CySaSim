import { ask, query, fixes } from './kit.js';

export default {
  id: 'denial-of-service', name: 'Denial of service (one source)', technique: 'T1499', level: 'Beginner',
  build(w) {
    const { server, rng } = w;
    const ip = w.externalIp();
    let t = w.start();
    const start = t;
    for (let i = 0; i < 8; i++) w.net(t + i * 20, { src: `198.18.0.${10 + i}`, dest: server.ip });
    for (let i = 0; i < 150; i++) w.net(t + Math.floor(i / 8), { src: ip, dest: server.ip, port: 443, sent: rng.int(300, 500), received: 0 });
    const fix = fixes(w);
    return {
      incident: { title: `Web service on ${server.name} is responding slowly`, severity: 'Medium', host: server.name, start: t + 30, rule: 'Average response time above 5 seconds' },
      severity: 'High',
      story: `A single address (${ip}) flooded the web service on ${server.name}.`,
      advice: `Rate-limit requests per source.`,
      questions: [
        ask.ip(ip),
        ask.text('target', 'Targeted port', 443, 'The HTTPS service on 443.'),
        ask.select('kind', 'How many sources are causing this?', ['One', 'Many'], 'One', 'A single address makes up almost all the traffic.'),
      ],
      affected: [],
      steps: [
        query('Count traffic by source', 'A slow service may just be busy. See who is sending the requests.', 'Is one source far above the rest?', `NetworkLogs\n| where DestinationIP == "${server.ip}"\n| summarize requests=count() by SourceIP\n| sort by requests desc`, 'NetworkLogs', (r) => r.SourceIP === ip && r.requests >= 150),
        query('Inspect the flood', 'Note the port and timing.', 'Look at that source\'s requests.', `NetworkLogs\n| where SourceIP == "${ip}"\n| take 20`, 'NetworkLogs', (r) => r.SourceIP === ip),
      ],
      fixes: [fix.block(ip, 'With a single source, a firewall block ends the attack.')],
      hints: [
        'Group the incoming connections by source.',
        'How many sources make up the flood?',
        'Choose a response that matches the number of sources, and leave real visitors alone.',
      ],
    };
  },
};
