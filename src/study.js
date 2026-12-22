// Works out which walkthrough steps the learner has completed.

const firstWord = (line) => line.trim().replace(/^sudo\s+/, '').split(/\s+/)[0].toLowerCase();

export function factsFromQuery(brief, env, result) {
  return brief.steps.flatMap((step, i) => (
    step.expect && result.source === step.expect.source && result.rows.length < env.tables[result.source].length && result.rows.some(step.expect.match)
      ? [`q${i}`] : []
  ));
}

export function factsFromCommand(brief, line, host) {
  return brief.steps.flatMap((step, i) => (step.phase === 'Investigate' && step.tab === 'terminal' && step.host === host
    ? step.code.split('\n').flatMap((expected, j) => (firstWord(expected) === firstWord(line) ? [`c${i}.${j}`] : []))
    : []));
}

export function stepDone(step, i, { env, facts, report, brief, submitted }) {
  if (step.expect) return facts.has(`q${i}`);
  if (step.view) return facts.has(step.view);
  if (step.report) return brief.questions.every((q) => report[q.key]);
  if (step.met) return step.met(env);
  if (step.submit) return submitted;
  return step.code.split('\n').every((_line, j) => facts.has(`c${i}.${j}`));
}
