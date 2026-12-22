import { ask, query, look, fixes } from './kit.js';

export default {
  id: 'rogue-account', name: 'Unauthorized account creation', technique: 'T1136', level: 'Beginner',
  build(w) {
    const { server, victim: u, admin, rng, env } = w;
    const ip = w.externalIp();
    const hire = 'nbello';
    const rogue = rng.pick(['support_admin', 'sysupdate', 'helpdesk2', 'svc_update']);
    for (const [name, fullName, role] of [[hire, 'Noor Bello', 'Staff (new starter)'], [rogue, '-', 'Administrator']]) {
      env.accounts.push({ name, fullName, role, enabled: true, passwordReset: false, mfa: false, deleted: false });
    }
    w.audit(9 * 3600, { actor: admin.name, action: 'UserCreated', target: hire, details: 'New starter, ticket HR-2291' });
    let t = w.start();
    w.auth(t, { account: u.name, ip, ok: true, protocol: 'VPN' });
    const start = t;
    const session = w.session(u.name, server.name, ip, t, { malicious: true });
    w.proc((t += 90), server.name, u.name, w.pick('net.exe', 'useradd'), w.pick(`net user ${rogue} ******** /add`, `useradd -m -G sudo ${rogue}`), w.pick('cmd.exe', 'bash'));
    w.audit(t, { actor: u.name, action: 'UserCreated', target: rogue, details: 'No ticket' });
    w.audit((t += 15), { actor: u.name, action: 'GroupMemberAdded', target: rogue, details: `Added to group: ${w.pick('Administrators', 'sudo')}` });
    const fix = fixes(w);
    return {
      incident: { title: `New user account created on ${server.name}`, severity: 'Low', host: server.name, start: t, rule: 'Any new account on a server' },
      severity: 'Critical',
      story: `An outside address signed in as ${u.name} and created the administrator account ${rogue}. The other new account, ${hire}, was a genuine starter.`,
      advice: `Require a ticket for every new account and alert on new administrators.`,
      questions: [
        ask.text('newAccount', 'Unauthorized account', rogue, `${rogue} had no ticket. ${hire} was a real new starter.`),
        ask.account(u.name, 'Account that created it'), ask.ip(ip),
        ask.select('admin', 'Was it given administrator rights?', ['Yes', 'No'], 'Yes', 'It was added to the administrator group.'),
      ],
      affected: [server.name],
      steps: [
        query('See who created what', 'Account creation is normal work, so compare each one against the reason for it.', 'Two accounts were created. Which has a ticket?', 'AuditLogs\n| where Action == "UserCreated"', 'AuditLogs', (r) => r.Target === rogue),
        query('Was it given extra power?', 'A new administrator account is a classic back door.', 'Check group changes.', 'AuditLogs\n| where Action == "GroupMemberAdded"', 'AuditLogs', (r) => r.Target === rogue),
        query('Was the creator really them?', 'The creator\'s own account may be compromised.', 'Check how that account logged in.', `AuthLogs\n| where Account == "${u.name}"`, 'AuthLogs', (r) => r.SourceIP === ip),
        look('accounts', 'Review the accounts', 'Be sure which is the real starter before you touch anything.', 'Compare the two new accounts.'),
      ],
      fixes: [fix.remove(rogue), fix.reset(u.name), fix.endSession(session, server.name), fix.block(ip)],
      hints: [
        'Not every new account is bad. What justifies each one?',
        'Who created the odd one, and from where did they sign in?',
        'Deal with both the back door and the account that built it.',
      ],
    };
  },
};
