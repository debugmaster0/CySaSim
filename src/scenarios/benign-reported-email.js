import { ask, query, look } from './kit.js';

// Looks like phishing; is a genuine HR message.
export default {
  id: 'benign-reported-email', name: 'Look-alike: genuine email reported', technique: null, level: 'Beginner',
  build(w) {
    const { server, victim: u, people, rng } = w;
    const sender = 'benefits@cysacorp.example';
    const subject = rng.pick(['Action required: benefits enrolment closes Friday', 'Please confirm your emergency contact today', 'Your new security training is due']);
    const url = 'https://portal.cysacorp.example/tasks';
    let t = w.start();
    const start = t;
    people.forEach((p, i) => w.mail(t + i, { sender, recipient: p.name, subject, url, clicked: p === u ? 'Yes' : 'No' }));
    w.net((t += 300), { computer: w.victimPc.name, src: u.ip, dest: '10.20.0.5', domain: 'portal.cysacorp.example' });
    return {
      incident: { title: 'User reported a suspicious email', severity: 'Low', host: server.name, start: start + 600, rule: 'Message reported with the "Report phishing" button' },
      verdict: 'False positive (the rule was wrong)', severity: 'Low',
      story: `The reported message was genuine company mail linking to the internal portal. No action was needed.`,
      advice: `Thank the reporter and tell them why it was safe.`,
      questions: [
        ask.text('sender', 'Sender address', sender, sender),
        ask.text('recipients', 'How many people received it?', people.length, `All ${people.length} staff.`),
        ask.select('link', 'Where does the link go?', ['Our own internal portal', 'A look-alike domain', 'An unknown address on the internet'], 'Our own internal portal', 'cysacorp.example is the company domain and resolves inside the network.'),
        ask.select('after', 'Did an unfamiliar login follow the click?', ['Yes', 'No'], 'No', 'No login from outside followed.'),
      ],
      affected: [],
      steps: [
        look('email', 'Read the email', 'Urgency alone does not make a message malicious. Check the sender domain and link character by character.', 'Compare it with other company mail.'),
        query('Who received it?', 'See how widely it went and who clicked.', 'Search by sender.', `EmailLogs\n| where Sender == "${sender}"`, 'EmailLogs', (r) => r.Sender === sender),
        query('Where did the click go?', 'An internal address is very different from a server on the internet.', 'Look up the domain.', 'NetworkLogs\n| where Domain == "portal.cysacorp.example"', 'NetworkLogs', (r) => r.DestinationIP.startsWith('10.')),
        query('Any strange logins?', 'This rules out stolen credentials.', 'Check the person who clicked.', `AuthLogs\n| where Account == "${u.name}"`, 'AuthLogs', (r) => r.Account === u.name),
      ],
      fixes: [],
      hints: ['Read the domain carefully. Is it ours?', 'Follow the click: where did it lead, and what happened after?', 'Thank the reporter, but do not delete genuine mail.'],
    };
  },
};
