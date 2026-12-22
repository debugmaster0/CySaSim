// Turns a scenario plus a seed into a playable case: the environment (data only)
// and the brief (questions, walkthrough and containment rules).
import { SCENARIOS } from './scenarios/index.js';
import { createWorld, formatTime, HOUR } from './scenarios/world.js';
import { TECHNIQUES, NO_TECHNIQUE, ask } from './scenarios/kit.js';
import { makeRng } from './random.js';
import { addNoise } from './scenarios/noise.js';

// The letter in a case code names the scenario, shifted by the seed so that a test
// does not give away which scenario it is. Hard cases end in -hard.
const shift = (seed) => [...seed].reduce((n, c) => n + c.charCodeAt(0), 0);

export function codeFor(scenarioId, seed, hard = false) {
  const index = SCENARIOS.findIndex((s) => s.id === scenarioId);
  return `${seed}-${String.fromCharCode(97 + ((index + shift(seed)) % 26))}${hard ? '-hard' : ''}`;
}

export function parseCode(code) {
  const [, seed, letter, hard] = String(code).trim().toLowerCase().match(/^([a-z0-9]+)-([a-z])(-hard)?$/) ?? [];
  if (!seed) return null;
  const scenario = SCENARIOS[(((letter.charCodeAt(0) - 97 - shift(seed)) % 26) + 26) % 26];
  return scenario ? { scenarioId: scenario.id, seed, hard: Boolean(hard) } : null;
}

export function createCase(scenarioId, seed, { platform, hard = false } = {}) {
  const scenario = SCENARIOS.find((s) => s.id === scenarioId);
  if (!scenario) throw new Error(`Unknown scenario ${scenarioId}`);
  const w = createWorld(`${scenarioId}:${seed}`, platform);
  const spec = scenario.build(w);
  if (hard) addNoise(w);
  w.finish();
  const env = w.env;
  env.seed = String(seed);

  const { start, ...alert } = spec.incident;
  const incident = { id: `INC-${makeRng(seed).int(1000, 9999)}`, time: formatTime(start ?? 10 * HOUR), ...alert };

  const technique = scenario.technique ? `${scenario.technique} ${TECHNIQUES[scenario.technique]}` : NO_TECHNIQUE;

  const questions = [
    ask.select('verdict', 'Verdict', ['True positive (real attack)', 'Benign positive (real but expected activity)', 'False positive (the rule was wrong)'], spec.verdict ?? 'True positive (real attack)', spec.verdict ? 'The activity was harmless once you check the context.' : 'This was a real attack.'),
    ask.select('severity', 'Severity', ['Low', 'Medium', 'High', 'Critical'], spec.severity, `${spec.severity} fits the impact, whatever the rule assigned.`),
    ...spec.questions,
    ask.select('technique', 'MITRE ATT&CK technique', [...Object.entries(TECHNIQUES).map(([id, name]) => `${id} ${name}`), NO_TECHNIQUE], technique, `${technique}.`),
  ];

  const steps = [
    { phase: 'Investigate', tab: 'incident', view: 'openedIncident', title: 'Read the alert', why: 'An alert is a lead, not a conclusion. Note what rule fired and on which host, then prove or disprove it.', how: 'Open the Incident tab and select the incident.' },
    ...spec.steps,
    { phase: 'Assess', tab: 'report', title: 'Write your assessment', report: true, why: 'Decide before you act: is it real, how bad is it, what is affected? The severity the rule assigned may be wrong.', how: `Fill in every field on the Report tab, without submitting yet. Severity guide: Low = only suspicious; Medium = an attempt with nothing lost; High = an account or host is compromised, or a service is degraded; Critical = administrator control, data stolen, or a service down. For MITRE ATT&CK technique choose "${technique}".` },
    ...spec.fixes.filter((f) => !f.noStep).map((f) => ({
      phase: 'Remediate', tab: f.tab, title: f.label, why: f.why, host: f.host, met: f.met,
      get code() { return f.code; },
      how: f.code ? 'Use the console button, or the terminal:' : 'Use the console button on that tab.',
    })),
    spec.fixes.length
      ? { phase: 'Close', tab: 'report', title: 'Release and submit', submit: true, why: 'Isolation takes a machine away from its user, so release it once the threat is gone. Then close the case.', how: 'Release any isolated host, then submit the report.' }
      : { phase: 'Close', tab: 'report', title: 'Close without action', submit: true, why: 'Containing harmless activity disrupts real work. Recording why it is harmless is the whole job here.', how: 'Change nothing, then submit the report.' },
  ];

  const allow = [...spec.fixes.flatMap((f) => f.allow), ...(spec.alsoAllowed ?? []), ...spec.affected.map((host) => ({ type: 'isolateHost', host }))];

  // A model write-up: what a good case summary covers, using this case's facts.
  const summary = [
    `Verdict: ${questions[0].answer}. Severity: ${spec.severity}.`,
    `What happened: ${spec.story}`,
    `Evidence: ${spec.questions.map((q) => `${q.label.replace(/\?$/, '')}: ${q.answer}`).join('; ')}.`,
    `Actions: ${spec.fixes.length ? `${spec.fixes.filter((f) => !f.noStep).map((f) => f.label).join('; ')}.` : 'None. Closed without containment.'}`,
    `Recommendation: ${spec.advice}`,
  ].join('\n\n');

  return { env, brief: { scenario, incident, questions, steps, fixes: spec.fixes, allow, hints: spec.hints, summary } };
}
