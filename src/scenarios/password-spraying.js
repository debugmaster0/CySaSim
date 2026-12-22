import { ask, query, look, fixes } from './kit.js';

export default {
  id: 'password-spraying', name: 'Password spraying', technique: 'T1110.003', level: 'Beginner',
  build(w) {
    const { server, victim: u, rng, people } = w;
    const ip = w.externalIp();
    let t = w.start();
    const start = t;
    const names = [...w.env.accounts.map((a) => a.name)];
    for (let round = 0; round < 2; round++) {
      for (const name of rng.shuffle(names)) {
        if (round === 1 && name === u.name) continue;
        w.auth((t += rng.int(15, 30)), { account: name, ip, ok: false });
      }
      t += 600;
    }
    w.auth((t += 20), { account: u.name, ip, ok: true });
    const session = w.session(u.name, server.name, ip, t, { malicious: true });
    w.proc((t += 30), server.name, u.name, 'whoami', 'whoami', w.pick('cmd.exe', 'bash'));
    const fix = fixes(w);
    return {
      incident: { title: `Failed logins across several accounts on ${server.name}`, severity: 'Medium', host: server.name, start, rule: 'Failed logins for more than 5 different accounts within 10 minutes' },
      severity: 'High',
      story: `${ip} tried a few passwords against ${names.length} accounts and got into ${u.name}.`,
      advice: `Ban common passwords, require MFA for everyone and alert on one source touching many accounts.`,
      questions: [
        ask.account(u.name), ask.ip(ip),
        ask.text('targeted', 'How many different accounts were tried?', names.length, `${names.length} accounts, ${people.length} people and the backup service.`),
        ask.select('access', 'Did they get in?', ['Yes', 'No'], 'Yes', 'One account accepted the password.'),
      ],
      affected: [server.name],
      steps: [
        query('Look at the failed logins', 'Start with the evidence behind the alert.', 'Notice the Account column changing from row to row.', 'AuthLogs\n| where Result == "Failure"', 'AuthLogs', (r) => r.SourceIP === ip),
        query('Count accounts per source', 'Spraying tries one or two common passwords on MANY accounts, to stay under lockout limits. dcount() counts different values.', 'Compare how many accounts each source touched.',
          'AuthLogs\n| where Result == "Failure"\n| summarize attempts=count(), accounts=dcount(Account) by SourceIP', 'AuthLogs', (r) => r.SourceIP === ip && r.accounts > 5),
        query('Find the success', 'With spraying you must check which of all those accounts opened.', 'Filter to successes from that source.',
          `AuthLogs\n| where SourceIP == "${ip}" and Result == "Success"`, 'AuthLogs', (r) => r.SourceIP === ip && r.Result === 'Success'),
        look('accounts', 'Check the account', 'Know who is affected and how much access they have.', `Find ${u.name}.`),
      ],
      fixes: [fix.block(ip), fix.reset(u.name), fix.endSession(session, server.name), fix.mfa(u.name)],
      hints: [
        'Count not only failures per source, but how many different accounts each source tried.',
        'Somewhere in that list of accounts, did one succeed?',
        'Close the source, fix the credential, remove live access, and make a guessed password less useful.',
      ],
    };
  },
};
