import { ask, query, look } from './kit.js';

// Looks like account takeover; is an employee working abroad.
export default {
  id: 'benign-travelling-user', name: 'Look-alike: employee working abroad', technique: null, level: 'Intermediate',
  build(w) {
    const { server, victim: u, admin, env, rng } = w;
    const ip = w.externalIp();
    const place = rng.pick(['Lisbon, PT', 'Toronto, CA', 'Tokyo, JP', 'Nairobi, KE']);
    const ticket = `HR-${rng.int(3000, 8999)}`;
    env.accounts.find((a) => a.name === u.name).mfa = true;
    w.mail(7 * 3600, { sender: `${u.name}@cysacorp.example`, recipient: admin.name, subject: `Working from ${place} this week` });
    w.audit(7 * 3600 + 600, { actor: admin.name, action: 'TravelRegistered', target: u.name, details: `${ticket}: working from ${place}, 16 to 20 March` });
    w.audit(7 * 3600 + 900, { actor: admin.name, action: 'GroupMemberRemoved', target: u.name, details: 'Removed from group: Finance (moved to Sales)' });
    let t = w.start();
    w.auth(t, { account: u.name, ip, ok: true, location: place, protocol: 'VPN + MFA' });
    w.session(u.name, server.name, ip, t);
    const files = w.pick(['D:\\Shares\\Finance\\budget.xlsx', 'D:\\Shares\\Finance\\forecast.xlsx', 'D:\\Shares\\Finance\\q1.xlsx'], ['/srv/data/finance/budget.xlsx', '/srv/data/finance/forecast.xlsx', '/srv/data/finance/q1.xlsx']);
    for (const path of files) w.file((t += rng.int(20, 90)), { account: u.name, action: 'Read', path, result: 'Denied' });
    return {
      incident: { title: `Denied access to sensitive files on ${server.name}`, severity: 'Low', host: server.name, start: t, rule: 'One account denied access to 3 or more sensitive files' },
      verdict: 'Benign positive (real but expected activity)', severity: 'Low',
      story: `${u.name} was working from ${place} (${ticket}) with MFA, and was refused finance files after moving teams. No action was needed.`,
      advice: `Remind the team that travel notices and role changes should be checked before containment.`,
      questions: [
        ask.account(u.name, 'Account involved'),
        ask.text('ticket', 'Record that explains the location', ticket, `${ticket} registered the travel.`),
        ask.select('mfa', 'Did the login pass multi-factor authentication?', ['Yes', 'No'], 'Yes', 'The VPN login used MFA.'),
        ask.select('why', 'Why were the files refused?', ['Their access was removed when they changed teams', 'A wrong password', 'The files were encrypted by malware'], 'Their access was removed when they changed teams', 'They left the Finance group that morning.'),
      ],
      affected: [],
      steps: [
        query('Read the denied access', 'Denied reads can be an intruder exploring, or someone who lost access this morning.', 'Which account and which folder?', 'FileLogs\n| where Result == "Denied"', 'FileLogs', (r) => r.Account === u.name && r.Result === 'Denied'),
        query('How did they log in?', 'A foreign location is a reason to check, not proof.', 'Look at the location and protocol.', `AuthLogs\n| where Account == "${u.name}"`, 'AuthLogs', (r) => r.SourceIP === ip),
        query('Is there an explanation?', 'Audit records show travel notices and permission changes.', 'Search the audit log for this person.', `AuditLogs\n| where Target == "${u.name}"`, 'AuditLogs', (r) => r.Details.includes(ticket)),
        look('email', 'Check for notice', 'A message sent before the alert supports the story.', 'Look for anything they sent to IT.'),
      ],
      fixes: [],
      hints: ['Where is this person expected to be?', 'Did anything about their permissions change today?', 'Weigh all the evidence before locking someone out.'],
    };
  },
};
