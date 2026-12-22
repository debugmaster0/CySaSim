// Turns saved test results into "what is going well and what is not".

export const PASS = 80;
export const SKILLS = ['Verdict (real or harmless)', 'Severity', 'MITRE technique', 'Collecting evidence', 'Containment', 'Avoiding collateral damage'];

function skillOf(item) {
  if (item.group === 'Containment') return SKILLS[4];
  if (item.label === 'Verdict') return SKILLS[0];
  if (item.label === 'Severity') return SKILLS[1];
  if (item.label === 'MITRE ATT&CK technique') return SKILLS[2];
  return SKILLS[3];
}

// One test attempt: how many items of each skill were right.
export function attemptFrom(result, code, hard) {
  const skills = {};
  for (const item of result.items) {
    const s = (skills[skillOf(item)] ??= [0, 0]);
    s[0] += item.ok ? 1 : 0;
    s[1] += 1;
  }
  const harm = result.penalties.some((p) => !p.label.startsWith('Hints used'));
  skills[SKILLS[5]] = [harm ? 0 : 1, 1];
  return { code, hard, score: result.total, skills };
}

// Records a first attempt at a case. Retries of a case already seen do not count,
// because its answers are known by then.
export function addAttempt(entry = {}, attempt) {
  const attempts = entry.attempts ?? [];
  if (attempts.some((a) => a.code === attempt.code)) return entry;
  return { ...entry, attempts: [...attempts, attempt].slice(-10), best: Math.max(entry.best ?? 0, attempt.score) };
}

export function report(progress, scenarios) {
  const rows = scenarios.map((s) => {
    const entry = progress[s.id] ?? {};
    const attempts = entry.attempts ?? [];
    const latest = attempts.at(-1)?.score;
    const status = latest === undefined ? 'Not tested' : latest >= PASS ? 'Going well' : 'Needs work';
    return { id: s.id, name: s.name, studied: Boolean(entry.studied), tries: attempts.length, latest, best: entry.best, hard: attempts.some((a) => a.hard && a.score >= PASS), status };
  });
  const skills = SKILLS.map((name) => {
    let right = 0, total = 0;
    for (const s of scenarios) {
      for (const a of progress[s.id]?.attempts ?? []) {
        right += a.skills[name]?.[0] ?? 0;
        total += a.skills[name]?.[1] ?? 0;
      }
    }
    const percent = total ? Math.round((100 * right) / total) : null;
    return { name, right, total, percent, status: percent === null ? 'No data' : percent >= PASS ? 'Going well' : 'Needs work' };
  });
  return { rows, skills, tests: rows.reduce((n, r) => n + r.tries, 0) };
}
