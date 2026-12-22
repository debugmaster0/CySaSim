import { ask, query, look, fixes } from './kit.js';

export default {
  id: 'phishing', name: 'Phishing email', technique: 'T1566.002', level: 'Beginner',
  build(w) {
    const { server, victim: u, people, rng } = w;
    const ip = w.externalIp();
    const [domain, subject] = rng.pick([
      ['cysac0rp-login.example', 'Action required: your password expires today'],
      ['cysacorp-hr.example', 'Updated salary statement, please review'],
      ['micros0ft-share.example', 'A document has been shared with you'],
    ]);
    const sender = `no-reply@${domain}`;
    const url = `https://${domain}/signin`;
    let t = w.start();
    const start = t;
    const recipients = [u, ...rng.shuffle(people.filter((p) => p !== u)).slice(0, rng.int(3, 5))];
    recipients.forEach((p, i) => w.mail(t + i, { sender, recipient: p.name, subject, url, clicked: p === u ? 'Yes' : 'No' }));
    w.net((t += 300), { computer: w.victimPc.name, src: u.ip, dest: ip, domain });
    w.auth((t += 400), { account: u.name, ip, ok: true, protocol: 'VPN' });
    const session = w.session(u.name, server.name, ip, t, { malicious: true });
    const fix = fixes(w);
    return {
      incident: { title: 'User reported a suspicious email', severity: 'Low', host: server.name, start: start + 600, rule: 'Message reported with the "Report phishing" button' },
      severity: 'High',
      story: `${recipients.length} people received a message from ${sender}. ${u.name} entered a password on the fake site, and it was used from ${ip}.`,
      advice: `Require MFA, filter look-alike domains and thank the person who reported it.`,
      questions: [
        ask.text('sender', 'Sender address', sender, sender),
        ask.text('recipients', 'How many people received it?', recipients.length, `${recipients.length} mailboxes.`),
        ask.account(u.name, 'Who clicked and was compromised?'), ask.ip(ip),
      ],
      affected: [server.name, w.victimPc.name],
      steps: [
        look('email', 'Read the email', 'Check the sender domain for look-alike characters, false urgency, and where the link really goes.', 'Open the Email tab and find the odd one out.'),
        query('Who received it, and who clicked?', 'One report rarely means one recipient.', 'Search the mail log by sender.', `EmailLogs\n| where Sender == "${sender}"`, 'EmailLogs', (r) => r.Sender === sender),
        query('Did they visit the site?', 'A click tells you where to look in network traffic.', 'Search for the domain.', `NetworkLogs\n| where Domain == "${domain}"`, 'NetworkLogs', (r) => r.Domain === domain),
        query('Were the credentials used?', 'A fake sign-in page collects passwords. Check for a login from the same address.', 'Look at the victim\'s logins.', `AuthLogs\n| where Account == "${u.name}"`, 'AuthLogs', (r) => r.SourceIP === ip),
      ],
      fixes: [fix.purge(sender), fix.blockSender(sender), fix.blockDomain(domain), fix.reset(u.name), fix.endSession(session, server.name), fix.block(ip)],
      hints: [
        'The mail log shows more than the one person who reported it.',
        'Follow the person who clicked into the network and login logs.',
        'Clean the mail, block the lure, and recover the account that was used.',
      ],
    };
  },
};
