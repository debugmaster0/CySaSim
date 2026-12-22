import { ask, query, look, fixes } from './kit.js';

export default {
  id: 'credential-stuffing', name: 'Credential stuffing', technique: 'T1110.004', level: 'Intermediate',
  build(w) {
    const { server, victim: u, rng, others } = w;
    const ips = [w.externalIp()];
    while (ips.length < 3) { const ip = w.externalIp(); if (!ips.includes(ip)) ips.push(ip); }
    let t = w.start();
    const start = t;
    const leaked = rng.shuffle(['john.smith', 'kwilson', 'bjones', 'amartin', 'cdavis', 'emiller', 'ftaylor', 'gwhite', 'hlee', 'iclark', 'jyoung', 'khall', 'pwright', 'qadams', 'nbaker', 'ohill', others[0].name, others[1].name, others[2].name]);
    leaked.forEach((name, i) => w.auth((t += rng.int(2, 7)), { account: name, ip: ips[i % 3], ok: false, protocol: 'HTTPS portal' }));
    const winner = rng.pick(ips);
    w.auth((t += 4), { account: u.name, ip: winner, ok: true, protocol: 'HTTPS portal' });
    const session = w.session(u.name, server.name, winner, t, { malicious: true });
    w.file((t += 60), { account: u.name, action: 'Read', path: w.pick('D:\\Shares\\HR\\handbook.pdf', '/srv/data/hr/handbook.pdf') });
    const fix = fixes(w);
    return {
      incident: { title: 'Unusual volume of failed portal logins', severity: 'Medium', host: server.name, start, rule: 'More than 15 failed web portal logins within 5 minutes' },
      severity: 'High',
      story: `Leaked username and password pairs were replayed from ${ips.join(', ')}. One pair still worked, for ${u.name}.`,
      advice: `Require MFA, screen passwords against known leaks and rate-limit the portal.`,
      questions: [
        ask.account(u.name),
        ask.ip(winner, 'IP address that logged in successfully'),
        ask.select('pattern', 'What do most tried user names tell you?', ['They do not exist here: a list from somewhere else', 'They are all our staff', 'It is one account repeatedly'], 'They do not exist here: a list from somewhere else', 'Stuffing replays username and password pairs leaked from other sites.'),
        ask.select('access', 'Did they get in?', ['Yes', 'No'], 'Yes', 'A leaked pair still worked here.'),
      ],
      affected: [server.name],
      steps: [
        query('Look at the failures', 'Start with the evidence.', '"project" keeps only the columns you name. Read Account and Details: do these people work here, and how often is each name tried?', 'AuthLogs\n| where Result == "Failure"\n| project TimeGenerated, Account, SourceIP, Details', 'AuthLogs', (r) => ips.includes(r.SourceIP)),
        query('Group by reason', '"Unknown user name" means the list came from somewhere else. One try per name, from a few rotating addresses, is credential stuffing.', 'This is a query for Log Search. "summarize ... by SourceIP, Details" makes one row for each source and reason, counting the attempts and the different account names.',
          'AuthLogs\n| where Result == "Failure"\n| summarize attempts=count(), accounts=dcount(Account) by SourceIP, Details', 'AuthLogs', (r) => r.SourceIP === winner && r.Details === 'Unknown user name'),
        query('Find the success', 'A few hits among many misses is the goal of stuffing.', 'Check all three sources at once with "in".',
          `AuthLogs\n| where SourceIP in (${ips.map((i) => `"${i}"`).join(', ')}) and Result == "Success"`, 'AuthLogs', (r) => r.SourceIP === winner && r.Result === 'Success'),
        look('accounts', 'Check the account', 'This person probably reused a password that leaked elsewhere.', `Find ${u.name}.`),
      ],
      fixes: [...ips.map((ip) => fix.block(ip)), fix.reset(u.name), fix.endSession(session, server.name), fix.mfa(u.name)],
      hints: [
        'Look closely at the user names and the failure reason.',
        'There is more than one source. Which of them succeeded, and against whom?',
        'Block every source, not just the successful one, then deal with the reused password.',
      ],
    };
  },
};
