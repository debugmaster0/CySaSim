import test from 'node:test';
import assert from 'node:assert/strict';
import { createCase, codeFor, parseCode } from '../src/case.js';
import { SCENARIOS } from '../src/scenarios/index.js';
import { apply } from '../src/actions.js';
import { runQuery, QueryError } from '../src/kql.js';
import { runCommand } from '../src/shell.js';
import { factsFromQuery, factsFromCommand, stepDone } from '../src/study.js';
import { score } from '../src/scoring.js';
import { attemptFrom, addAttempt, report as progressReport, SKILLS } from '../src/progress.js';
import { candidates, evidenceFields } from '../src/evidence.js';

const answers = (brief) => Object.fromEntries(brief.questions.map((q) => [q.key, q.answer]));
const FOLLOW_UP = { network: ['blockDomain', 'enableDdosProtection'] };

// Performs a containment step the way a learner would: terminal command if shown, console button otherwise.
function perform(env, brief, step) {
  if (step.code) {
    for (const line of step.code.split('\n')) runCommand(env, line, step.host);
    return;
  }
  const fix = brief.fixes.find((f) => f.label === step.title);
  const rule = fix.allow[0];
  if (rule) apply(env, { ...rule, via: 'console' });
  else if (step.title.startsWith('Require MFA')) apply(env, { type: 'requireMfa', user: step.title.split(' ').at(-1) });
  else if (step.title.startsWith('Patch')) apply(env, { type: 'patchHost', host: step.title.split(' ').at(-1) });
  else for (const type of FOLLOW_UP[step.tab]) apply(env, { type });
}

for (const scenario of SCENARIOS) {
  test(`${scenario.id}: walkthrough completes as written and scores 100`, () => {
    for (const platform of ['windows', 'linux']) {
      for (let n = 0; n < 40; n++) {
        const { env, brief } = createCase(scenario.id, `s${n}`, { platform, hard: n % 2 === 1 });
        const facts = new Set(['openedIncident']);
        const report = answers(brief);
        assert.equal(score(env, brief, {}).total, 0, 'doing nothing earns nothing');
        brief.steps.forEach((step, i) => {
          const where = `${platform} s${n} step ${i} "${step.title}"`;
          if (step.expect) for (const f of factsFromQuery(brief, env, runQuery(step.code, env.tables))) facts.add(f);
          else if (step.view) facts.add(step.view);
          else if (step.phase === 'Investigate') {
            for (const line of step.code.split('\n')) {
              assert.doesNotMatch(runCommand(env, line, step.host).join('\n'), /not recognized/, where);
              for (const f of factsFromCommand(brief, line, step.host)) facts.add(f);
            }
          } else if (step.met) perform(env, brief, step);
          else if (step.submit) for (const h of env.hosts.filter((x) => x.isolated)) apply(env, { type: 'releaseHost', host: h.name });
          assert.ok(stepDone(step, i, { env, brief, facts, report, submitted: true }), `${where} did not complete`);
        });
        const result = score(env, brief, report);
        assert.equal(result.total, 100, JSON.stringify(result.penalties));
      }
    }
  });
}

test('harmless cases need no action, and acting on them costs points', () => {
  for (const scenario of SCENARIOS.filter((s) => !s.technique)) {
    const { env, brief } = createCase(scenario.id, 'q');
    assert.equal(brief.fixes.length, 0);
    assert.equal(score(env, brief, answers(brief)).total, 100);
    apply(env, { type: 'disableAccount', user: env.accounts[0].name });
    assert.equal(score(env, brief, answers(brief)).total, 90);
  }
});

test('a case code replays the same case', () => {
  for (const s of SCENARIOS) {
    assert.deepEqual(parseCode(codeFor(s.id, 'abc')), { scenarioId: s.id, seed: 'abc', hard: false });
    assert.equal(parseCode(codeFor(s.id, 'abc', true)).hard, true);
  }
  assert.equal(parseCode('abc-'), null);
  assert.equal(parseCode('nonsense'), null);
  assert.deepEqual(createCase('phishing', 'abc').env, createCase('phishing', 'abc').env);
});

test('collateral damage costs points, less if undone', () => {
  const { env, brief } = createCase('password-guessing', 'x', { platform: 'windows' });
  const innocent = env.accounts.find((a) => a.role === 'IT administrator').name;
  apply(env, { type: 'disableAccount', user: innocent });
  assert.equal(score(env, brief, {}).penalties[0].points, 10);
  apply(env, { type: 'enableAccount', user: innocent });
  assert.equal(score(env, brief, {}).penalties[0].points, 3);
});

test('replaying history rebuilds the state', () => {
  const { env } = createCase('password-guessing', 'r', { platform: 'linux' });
  runCommand(env, `sudo pkill -KILL -u ${env.sessions.at(-1).user}`);
  runCommand(env, 'iptables -A INPUT -s 203.0.113.9 -j DROP');
  const again = createCase('password-guessing', 'r', { platform: 'linux' }).env;
  for (const a of env.history) apply(again, a);
  assert.deepEqual(again, env);
});

test('query language', () => {
  const tables = { T: [{ a: 'x', n: 1 }, { a: 'y', n: 2 }, { a: 'x', n: 3 }] };
  const rows = (q) => runQuery(q, tables).rows;
  assert.equal(rows('T | where a == "x" and (n > 1 or n == 99)').length, 1);
  assert.equal(rows('T | where a in ("x", "y") | count')[0].Count, 3);
  assert.deepEqual(rows('T | summarize total=sum(n), max(n) by a | sort by total desc | take 1'), [{ a: 'x', total: 4, max_n: 3 }]);
  assert.equal(rows("T | where a contains 'X' // comment\n| distinct a").length, 1);
  for (const bad of ['', 'Nope', 'T | where a = "x"', 'T | where A == "x"', 'T | where a == x', 'T | where a == "x', 'T | frobnicate', 'T | take', 'T | where a constructor "x"', 'T | constructor']) {
    assert.throws(() => rows(bad), QueryError, bad);
  }
});

test('terminal filters and unknown commands', () => {
  const linux = createCase('password-guessing', 's', { platform: 'linux' }).env;
  const [n] = runCommand(linux, 'grep "Failed password" /var/log/auth.log | wc -l');
  assert.ok(Number(n) > 20);
  assert.match(runCommand(linux, 'constructor')[0], /not recognized/);
  const windows = createCase('password-guessing', 's', { platform: 'windows' }).env;
  assert.match(runCommand(windows, 'Get-LocalUser | Select-String svc')[0], /svc_backup/);
});

// Every typed report field should be fillable from something on screen. The beacon
// interval is the exception: the learner has to work it out from timestamps.
test('report evidence can be sent from the logs', () => {
  for (const scenario of SCENARIOS) {
    for (const platform of ['windows', 'linux']) {
      for (let n = 0; n < 15; n++) {
        const { env, brief } = createCase(scenario.id, `e${n}`, { platform, hard: n % 2 === 1 });
        const results = brief.steps.filter((x) => x.expect).map((x) => runQuery(x.code, env.tables));
        const seen = [
          ...[...Object.values(env.tables), ...results.map((r) => r.rows)].flat().flatMap(Object.values),
          ...results.map((r) => r.rows.length),
        ];
        const offered = new Set(seen.flatMap((v) => candidates(env, brief.questions, v)).map((c) => `${c.key}=${c.value}`));
        for (const q of evidenceFields(brief.questions).filter((x) => x.key !== 'interval')) {
          assert.ok(offered.has(`${q.key}=${q.answer}`), `${scenario.id} ${platform} e${n}: nothing offers ${q.key}=${q.answer}`);
        }
      }
    }
  }
});

test('choices are never filled from evidence', () => {
  const { env, brief } = createCase('password-guessing', 'c', { platform: 'windows' });
  const keys = candidates(env, brief.questions, 'High True positive (real attack) Yes').map((c) => c.key);
  assert.deepEqual(keys, []);
});

test('hard mode adds noise without changing the answers', () => {
  for (const s of SCENARIOS) {
    const normal = createCase(s.id, 'h');
    const hard = createCase(s.id, 'h', { hard: true });
    assert.deepEqual(hard.brief.questions.map((q) => q.answer), normal.brief.questions.map((q) => q.answer), s.id);
    const size = (c) => Object.values(c.env.tables).flat().length;
    assert.ok(size(hard) > size(normal) + 400, s.id);
    assert.ok(normal.brief.summary.length > 100 && !normal.brief.summary.includes('undefined'), s.id);
  }
});

test('a scheduled task restarts its program until the task is removed', () => {
  for (const platform of ['windows', 'linux']) {
    const { env, brief } = createCase('persistence', 'p', { platform });
    const host = env.hosts[0].name;
    const first = env.processes.find((p) => p.task && p.alive);
    assert.match(apply(env, { type: 'killProcess', host, pid: first.pid }).message, /started again/);
    const second = env.processes.find((p) => p.task && p.alive);
    assert.notEqual(second.pid, first.pid);
    apply(env, { type: 'removeTask', host, task: first.task });
    apply(env, { type: 'killProcess', host, pid: second.pid });
    assert.equal(env.processes.some((p) => p.task && p.alive), false);
    assert.equal(score(env, brief, {}).penalties.length, 0);
  }
});

test('ransomware: restoring too early fails, and isolating late loses points', () => {
  const { env, brief } = createCase('ransomware', 'z');
  const server = env.hosts.find((h) => h.encrypted).name;
  assert.equal(apply(env, { type: 'restoreBackup', host: server }).ok, false);
  apply(env, { type: 'blockIp', ip: brief.questions.find((q) => q.key === 'attackerIp').answer });
  apply(env, { type: 'isolateHost', host: brief.questions.find((q) => q.key === 'origin').answer });
  const first = score(env, brief, {}).items.find((i) => i.label.includes('before doing anything else'));
  assert.equal(first.ok, false);
});

test('progress records first attempts and names weak skills', () => {
  const { env, brief } = createCase('password-guessing', 'g');
  const attempt = attemptFrom(score(env, brief, { ...answers(brief), severity: 'Low' }), 'code-1', false);
  let entry = addAttempt(undefined, attempt);
  entry = addAttempt(entry, { ...attempt, score: 100 });
  assert.equal(entry.attempts.length, 1, 'a retry of the same case does not count');
  const data = progressReport({ 'password-guessing': entry }, SCENARIOS);
  const skill = (name) => data.skills.find((s) => s.name === name).status;
  assert.equal(skill(SKILLS[1]), 'Needs work');
  assert.equal(skill(SKILLS[0]), 'Going well');
  assert.equal(skill(SKILLS[4]), 'Needs work');
  assert.equal(data.rows.filter((r) => r.status === 'Not tested').length, SCENARIOS.length - 1);
});
