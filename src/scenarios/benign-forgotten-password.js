import { ask, query } from './kit.js';

// Looks like password guessing; is someone who just changed their password.
export default {
  id: 'benign-forgotten-password', name: 'Look-alike: forgotten new password', technique: null, level: 'Beginner',
  build(w) {
    const { server, victim: u, victimPc: pc, rng } = w;
    let t = w.start();
    const start = t;
    w.audit(t - 1800, { actor: u.name, action: 'PasswordChanged', target: u.name, details: 'User changed own password' });
    const tries = rng.int(11, 16);
    for (let i = 0; i < tries; i++) w.auth((t += rng.int(9, 18)), { account: u.name, ip: u.ip, ok: false });
    w.auth((t += 45), { account: u.name, ip: u.ip, ok: true });
    w.session(u.name, server.name, u.ip, t);
    return {
      incident: { title: `Multiple failed logins on ${server.name}`, severity: 'Medium', host: server.name, start: start + 90, rule: 'More than 10 failed logins against one host within 5 minutes' },
      verdict: 'Benign positive (real but expected activity)', severity: 'Low',
      story: `${u.name} mistyped a newly changed password from their own laptop, then signed in. No action was needed.`,
      advice: `Consider a rule that treats failures right after a password change as lower priority.`,
      questions: [
        ask.account(u.name, 'Account involved'),
        ask.ip(u.ip, 'Source IP address'),
        ask.text('origin', 'Which host is that address?', pc.name, `${pc.name} is their own laptop.`),
        ask.select('why', 'What explains the failures?', ['The password was changed shortly before', 'A leaked password list', 'A tool guessing from the internet'], 'The password was changed shortly before', 'They changed it half an hour earlier.'),
      ],
      affected: [],
      steps: [
        query('Look at the failed logins', 'The rule counts failures; it cannot tell why they happened.', 'Where do they come from? Inside or outside?', 'AuthLogs\n| where Result == "Failure"', 'AuthLogs', (r) => r.Account === u.name),
        query('Count by source', 'Compare the source with where this person normally signs in.', 'Group the failures.', 'AuthLogs\n| where Result == "Failure"\n| summarize count() by SourceIP, Account', 'AuthLogs', (r) => r.SourceIP === u.ip && r.count_ > 10),
        query('What happened before?', 'Look for a change that would explain it.', 'Search the audit log.', `AuditLogs\n| where Target == "${u.name}"`, 'AuditLogs', (r) => r.Action === 'PasswordChanged'),
        query('How did it end?', 'A success after failures is alarming from a stranger and ordinary from the owner\'s laptop.', 'Look for the success.', `AuthLogs\n| where SourceIP == "${u.ip}" and Result == "Success"`, 'AuthLogs', (r) => r.SourceIP === u.ip),
      ],
      fixes: [],
      hints: ['Whose machine is the source?', 'Did something change for this account recently?', 'Locking out a real user is its own harm.'],
    };
  },
};
