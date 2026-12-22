import { createCase, codeFor, parseCode } from './case.js';
import { SCENARIOS } from './scenarios/index.js';
import { apply } from './actions.js';
import { runQuery, QueryError } from './kql.js';
import { runCommand, promptFor } from './shell.js';
import { factsFromQuery, factsFromCommand, stepDone } from './study.js';
import { score } from './scoring.js';
import { candidates, evidenceFields } from './evidence.js';
import * as progressLib from './progress.js';

const SAVE_KEY = 'cysasim.save2';
const PROGRESS_KEY = 'cysasim.progress';
const TABS = [['incident', 'Incident'], ['search', 'Log Search'], ['hosts', 'Hosts'], ['accounts', 'Accounts'], ['network', 'Network'], ['email', 'Email'], ['terminal', 'Terminal'], ['report', 'Report']];

const root = document.getElementById('app');
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const MAX_ROWS = 200;

let page = { name: 'home' }; // which screen to show when no case is open
let hardChoice = false;
let env = null;
let brief = null;
let game = null; // what gets saved
let view = null; // screen state that does not need saving

const read = (key) => { try { return JSON.parse(localStorage.getItem(key)); } catch { return null; } };
const write = (key, value) => { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* private browsing: play without saving */ } };
const save = () => write(SAVE_KEY, { ...game, facts: [...game.facts], history: env.history });

function load(saved) {
  ({ env, brief } = createCase(saved.scenarioId, saved.seed, { hard: saved.hard }));
  for (const action of saved.history ?? []) apply(env, action);
  game = { scenarioId: saved.scenarioId, seed: saved.seed, hard: Boolean(saved.hard), mode: saved.mode, facts: new Set(saved.facts), report: saved.report ?? {}, hints: saved.hints ?? 0, submitted: saved.submitted ?? false, terminal: saved.terminal ?? [], host: saved.host ?? env.hosts[0].name };
  if (game.facts.has('search')) game.facts.add('openedIncident');
  view = { shown: null, tab: game.submitted ? 'report' : 'incident', query: 'AuthLogs\n| take 20', result: null, error: '', command: '', recall: null, notice: '', incidentOpen: game.facts.has('openedIncident') };
  save();
  render();
}

function start(mode, scenarioId, seed, hard = false) {
  load({ mode, scenarioId, hard, seed: seed || Math.random().toString(36).slice(2, 7) });
}

// A test picks a scenario at random, avoiding the one just played.
function randomScenario() {
  const last = read(SAVE_KEY)?.scenarioId;
  const pool = SCENARIOS.filter((x) => x.id !== last);
  return pool[Math.floor(Math.random() * pool.length)].id;
}

// ---------- screens ----------

function homeScreen() {
  const saved = read(SAVE_KEY);
  const progress = read(PROGRESS_KEY) ?? {};
  return `<main class="home">
    <h1>CySaSim</h1>
    <p>Practice SOC analyst work in a simulated SIEM. Investigate an alert, decide what happened, and contain it.</p>
    ${saved ? `<p><button class="quiet" data-do="resume">Resume ${esc(saved.mode)} case ${esc(codeFor(saved.scenarioId, saved.seed, saved.hard))}</button></p>` : ''}
    <div class="modes">
      <section><h2>Test mode</h2><p>A surprise incident. No walkthrough; up to three hints, each costing points.</p>
        <p><label><input type="checkbox" id="hard" ${hardChoice ? 'checked' : ''}> Hard mode: much noisier logs and no hints</label></p>
        <p><button data-do="test">Start a random test</button> <button class="quiet" data-do="progress">Your progress</button></p></section>
      <section><h2>Replay a case</h2><p><label>Case code <input id="code" maxlength="24" autocomplete="off" placeholder="abc12-k"></label></p><button class="quiet" data-do="replay" data-mode="study">Study it</button> <button class="quiet" data-do="replay" data-mode="test">Test it</button><p class="error" id="code-error" role="alert"></p></section>
    </div>
    <h2>Study mode</h2><p>Pick a scenario for a guided walkthrough.</p>
    ${grid(['Scenario', 'Level', 'MITRE', 'Walkthrough', 'Best test', ''], SCENARIOS.map((x) => [
      esc(x.name), esc(x.level), esc(x.technique ?? 'none'), progress[x.id]?.studied ? '✔ done' : '', esc(progress[x.id]?.best ?? ''),
      `<button data-do="study" data-id="${x.id}">Study</button> <button class="quiet" data-do="example" data-id="${x.id}">Example report</button>`,
    ]))}
    <p class="muted">Everything is simulated in your browser. All names, hosts and addresses are made up.</p>
  </main>`;
}

function progressScreen() {
  const data = progressLib.report(read(PROGRESS_KEY) ?? {}, SCENARIOS);
  const kind = { 'Going well': 'good', 'Needs work': 'bad' };
  const mark = (status) => (kind[status] ? badge(status, kind[status]) : `<span class="muted">${status}</span>`);
  const weakFirst = [...data.rows].sort((a, b) => ['Needs work', 'Going well', 'Not tested'].indexOf(a.status) - ['Needs work', 'Going well', 'Not tested'].indexOf(b.status));
  return `<main class="home">
    <p><button class="quiet" data-do="home">← Home</button></p>
    <h1>Your progress</h1>
    <p>Based on your first try at each test case. ${data.tests} test${data.tests === 1 ? '' : 's'} recorded. "Going well" means ${progressLib.PASS} or higher.</p>
    <h2>Skills</h2>
    ${grid(['Skill', 'Right', 'Status'], data.skills.map((x) => [esc(x.name), x.total ? `${x.right} of ${x.total} (${x.percent}%)` : '', mark(x.status)]))}
    <h2>Scenarios</h2>
    ${grid(['Scenario', 'Status', 'Last', 'Best', 'Tests', 'Walkthrough', ''], weakFirst.map((x) => [
      esc(x.name), `${mark(x.status)} ${x.hard ? badge('Passed hard', 'warn') : ''}`, esc(x.latest ?? ''), esc(x.best ?? ''), esc(x.tries || ''), x.studied ? '✔ done' : '',
      `<button class="quiet" data-do="study" data-id="${x.id}">Study</button>`,
    ]))}
  </main>`;
}

// A finished write-up for a different case of the same scenario, to show what good looks like.
function exampleScreen(id) {
  const example = createCase(id, 'example');
  return `<main class="home">
    <p><button class="quiet" data-do="home">← Home</button></p>
    <h1>Example report: ${esc(example.brief.scenario.name)}</h1>
    <p>This is from a sample case. When you study it, you get a fresh one with different names, addresses and numbers.</p>
    ${grid(['Field', 'Answer'], example.brief.questions.map((q) => [esc(q.label), esc(q.answer)]))}
    <h2>Written summary</h2>
    <div class="card summary">${esc(example.brief.summary)}</div>
    <p><button data-do="study" data-id="${esc(id)}">Study a fresh case</button></p>
  </main>`;
}

const grid = (columns, rows) => `<div class="scroll"><table><thead><tr>${columns.map((c) => `<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>${
  rows.map((r) => `<tr>${r.map((v) => `<td>${v}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;

const button = (label, action, cls = '') => `<button class="${cls}" data-do="act" data-action="${esc(JSON.stringify(action))}">${esc(label)}</button>`;
const badge = (text, kind) => `<span class="badge ${kind}">${esc(text)}</span>`;

const PANELS = {
  incident() {
    const i = brief.incident;
    return `<h2>Incidents</h2>
      <button class="incident" data-do="openIncident">${badge(i.severity, 'warn')} <strong>${esc(i.id)}</strong> ${esc(i.title)} <span class="muted">${esc(i.time)}</span> <strong>Open ›</strong></button>
      ${view.incidentOpen ? `<div class="card"><p><strong>Rule:</strong> ${esc(i.rule)}</p><p><strong>Host:</strong> ${esc(i.host)}</p><p><strong>Assigned severity:</strong> ${esc(i.severity)} (set by the rule; you may disagree)</p><p>Your job: find out what happened, record it on the Report tab, and contain any threat.</p></div>` : ''}
      <h3>Your actions</h3>
      ${env.history.length ? `<ol>${env.history.map((a) => `<li><code>${esc(a.type)}</code> ${esc(a.ip ?? a.domain ?? a.user ?? a.sender ?? a.path ?? a.task ?? a.pid ?? a.id ?? a.host ?? '')} <span class="muted">via ${esc(a.via)}</span></li>`).join('')}</ol>` : '<p class="muted">Nothing changed yet.</p>'}`;
  },

  email() {
    const senders = [...new Set(env.emails.map((m) => m.sender))];
    return `<h2>Email</h2><p class="muted">Messages delivered to staff mailboxes today, grouped by sender.</p>${senders.map((sender) => {
      const list = env.emails.filter((m) => m.sender === sender);
      const purged = list.every((m) => m.purged);
      return `<div class="card"><h3>${esc(list[0].subject)}</h3><p>From: <code>${esc(sender)}</code> ${env.blockedSenders.includes(sender) ? badge('Sender blocked', 'bad') : ''} ${purged ? badge('Purged', 'warn') : ''}</p>
        ${list[0].url !== '-' ? `<p>Link in message: <code>${esc(list[0].url)}</code></p>` : ''}
        <p class="muted">To: ${list.map((m) => `<span data-v>${esc(m.recipient)}</span>`).join(', ')}</p>
        <p>${button('Purge from all mailboxes', { type: 'purgeEmails', sender }, 'quiet')} ${button('Block sender', { type: 'blockSender', sender }, 'quiet')}</p></div>`;
    }).join('')}`;
  },

  search() {
    const r = view.result;
    return `<h2>Log Search</h2>
      <p class="muted">Tables: ${Object.keys(env.tables).join(', ')}. Steps: where, summarize, project, sort by, take, top, distinct, count. Ctrl+Enter runs (Cmd+Enter on a Mac).</p>
      <textarea id="query" rows="5" spellcheck="false" aria-label="Query">${esc(view.query)}</textarea>
      <p><button data-do="query">Run query</button></p>
      ${view.error ? `<p class="error" role="alert">${esc(view.error)}</p>` : ''}
      ${r ? `<p class="muted"><span data-v="${r.rows.length}">${r.rows.length} row${r.rows.length === 1 ? '' : 's'}</span></p>${r.rows.length > MAX_ROWS ? `<p class="muted">Showing the first ${MAX_ROWS}. Narrow or summarize the query.</p>` : ''}${grid(r.columns, r.rows.slice(0, MAX_ROWS).map((row) => r.columns.map((c) => esc(row[c]))))}` : ''}`;
  },

  hosts() {
    return `<h2>Hosts</h2>${env.hosts.map((h) => {
      const procs = env.processes.filter((p) => p.host === h.name && p.alive);
      const sessions = env.sessions.filter((s) => s.host === h.name && s.active);
      const tasks = env.tasks.filter((t) => t.host === h.name && !t.removed);
      const files = env.files.filter((f) => f.host === h.name && !f.quarantined);
      return `<div class="card">
        <h3><span data-v>${esc(h.name)}</span> ${h.isolated ? badge('Isolated', 'bad') : badge('Online', 'good')}</h3>
        <p class="muted">${esc(h.os)}, <span data-v>${esc(h.ip)}</span>, ${esc(h.role)}</p>
        <p>${h.isolated ? button('Release from isolation', { type: 'releaseHost', host: h.name }) : button('Isolate host', { type: 'isolateHost', host: h.name }, 'danger')} ${button('Install patches', { type: 'patchHost', host: h.name }, 'quiet')} ${button('Reimage', { type: 'reimageHost', host: h.name }, 'quiet')} ${button('Restore from backup', { type: 'restoreBackup', host: h.name }, 'quiet')} ${h.patched ? badge('Patched', 'good') : ''} ${h.reimaged ? badge('Reimaged', 'warn') : ''}</p>
        ${sessions.length ? `<h4>Open sessions</h4>${grid(['ID', 'User', 'From', 'Since', ''], sessions.map((s) => [s.id, esc(s.user), esc(s.sourceIp), esc(s.since), button('End session', { type: 'revokeSession', id: s.id }, 'quiet')]))}` : ''}
        ${procs.length ? `<h4>Running processes</h4>${grid(['PID', 'Name', 'User', 'Command line', ''], procs.map((p) => [p.pid, esc(p.name), esc(p.user), `<code>${esc(p.cmd)}</code>`, button('Terminate', { type: 'killProcess', host: h.name, pid: p.pid }, 'quiet')]))}` : ''}
        ${tasks.length ? `<h4>Scheduled tasks</h4>${grid(['Name', 'Runs as', 'Schedule', 'Command', ''], tasks.map((t) => [`<code>${esc(t.name)}</code>`, esc(t.user), esc(t.schedule), `<code>${esc(t.command)}</code>`, button('Remove', { type: 'removeTask', host: h.name, task: t.name }, 'quiet')]))}` : ''}
        ${files.length ? `<h4>Files of interest</h4>${grid(['Path', ''], files.map((f) => [`<code>${esc(f.path)}</code>`, button('Quarantine', { type: 'quarantineFile', host: h.name, path: f.path }, 'quiet')]))}` : ''}
      </div>`;
    }).join('')}`;
  },

  accounts() {
    return `<h2>Accounts</h2>${grid(['Account', 'Name', 'Role', 'Status', 'Actions'], env.accounts.filter((a) => !a.deleted).map((a) => [
      esc(a.name), esc(a.fullName), esc(a.role),
      `${a.enabled ? badge('Enabled', 'good') : badge('Disabled', 'bad')} ${a.passwordReset ? badge('Password reset', 'warn') : ''} ${a.mfa ? badge('MFA', 'good') : ''}`,
      `${a.enabled ? button('Disable', { type: 'disableAccount', user: a.name }, 'quiet') : button('Enable', { type: 'enableAccount', user: a.name }, 'quiet')} ${button('Reset password', { type: 'resetPassword', user: a.name }, 'quiet')} ${button('Require MFA', { type: 'requireMfa', user: a.name }, 'quiet')} ${button('Delete', { type: 'deleteAccount', user: a.name }, 'quiet')}`,
    ]))}`;
  },

  network() {
    return `<h2>Network controls</h2>
      <p><label>IP address <input id="ip" autocomplete="off" placeholder="0.0.0.0"></label> <button data-do="block">Block</button></p>
      ${env.blockedIps.length ? grid(['Blocked address', ''], env.blockedIps.map((ip) => [esc(ip), button('Unblock', { type: 'unblockIp', ip }, 'quiet')])) : '<p class="muted">No addresses are blocked.</p>'}
      <p><label>Domain <input id="domain" autocomplete="off" placeholder="bad-site.example"></label> <button data-do="blockDomain">Block</button></p>
      ${env.blockedDomains.length ? grid(['Blocked domain', ''], env.blockedDomains.map((domain) => [esc(domain), button('Unblock', { type: 'unblockDomain', domain }, 'quiet')])) : '<p class="muted">No domains are blocked.</p>'}
      <h3>Upstream DDoS protection</h3>
      <p>${env.ddosProtection ? badge('On', 'good') : button('Turn on', { type: 'enableDdosProtection' }, 'quiet')}</p>`;
  },

  terminal() {
    const h = env.hosts.find((x) => x.name === game.host);
    const prompt = esc(promptFor(env, game.host));
    return `<h2>Terminal <span class="muted">${h.platform === 'windows' ? 'PowerShell' : 'bash'}</span></h2>
      <p><label>Connected to <select id="host">${env.hosts.map((x) => `<option ${x.name === game.host ? 'selected' : ''}>${esc(x.name)}</option>`).join('')}</select></label></p>
      <p class="muted">Simulated. Type "help" for the commands that work. Up arrow recalls the last command.</p>
      <div class="term" id="term">
        <pre>${game.terminal.map((e) => `<span class="prompt">${esc(e.prompt)}</span> ${esc(e.cmd)}\n${esc(e.out.join('\n'))}`).join('\n')}</pre>
        <label><span class="prompt">${prompt}</span> <input id="command" autocomplete="off" spellcheck="false" autocapitalize="off" aria-label="Command" value="${esc(view.command)}"></label>
      </div>`;
  },

  report() {
    const r = game.report;
    const locked = game.submitted ? 'disabled' : '';
    const field = (q) => (q.options
      ? `<label>${esc(q.label)}<select data-field="${q.key}" ${locked}><option value="">Choose…</option>${q.options.map((o) => `<option ${r[q.key] === o ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>`
      : `<label>${esc(q.label)}<input data-field="${q.key}" value="${esc(r[q.key])}" autocomplete="off" ${locked}></label>`);
    return `<h2>Case report</h2>
      ${game.submitted ? '' : '<p class="muted">On other tabs, click an underlined value or highlight some text to send it here. Choices from the lists are yours to make.</p>'}
      <div class="form">${brief.questions.map(field).join('')}
        <label>Written summary (not scored)<textarea data-field="summary" rows="8" placeholder="What happened, the evidence, what you did, and what you recommend." ${locked}>${esc(r.summary)}</textarea></label>
      </div>
      ${game.submitted ? results() : submitControls()}`;
  },
};

// Confirmed on the page: some browsers silently suppress pop-up confirm boxes.
function submitControls() {
  if (!view.confirming) return '<p><button data-do="submit">Submit and close case</button></p>';
  return `<div class="card" role="alert"><p>Submit and close this case? You cannot change it afterwards.</p>
    <p><button data-do="confirmSubmit">Yes, submit</button> <button class="quiet" data-do="cancelSubmit">Keep working</button></p></div>`;
}

function results() {
  const s = score(env, brief, game.report, game.hints);
  return `<div class="card results"><h3>Score: ${s.total}/100</h3><p>Scenario: <strong>${esc(brief.scenario.name)}</strong> (${esc(brief.scenario.technique ?? 'not an attack')})</p>
    ${grid(['Area', 'Item', 'Points', 'Why'], s.items.map((i) => [esc(i.group), `${i.ok ? '✔' : '✘'} ${esc(i.label)}`, `${i.earned}/${i.points}`, esc(i.explain)]))}
    ${s.penalties.length ? `<h4>Deductions</h4><ul>${s.penalties.map((p) => `<li>-${p.points}: ${esc(p.label)}</li>`).join('')}</ul>` : ''}
    <h4>Your summary</h4><div class="card summary">${esc(game.report.summary || 'You did not write one this time.')}</div>
    <h4>Model summary for this case</h4><div class="card summary">${esc(brief.summary)}</div>
    <p>${game.mode === 'test' ? '<button data-do="test">Another random test</button>' : '<button data-do="home">Choose another scenario</button>'} <button class="quiet" data-do="retry">Retry this case</button></p></div>`;
}

function sidePanel() {
  if (game.mode === 'test') {
    return `<h2>Test mode</h2><p>Investigate the incident, fill in the report, contain any threat, then submit. Not every alert is an attack.</p>
      ${game.hard ? '<p class="muted">Hard mode: no hints, and plenty of ordinary activity to sift through.</p>' : ''}
      ${brief.hints.slice(0, game.hints).map((h) => `<div class="card">${esc(h)}</div>`).join('')}
      ${!game.submitted && !game.hard && game.hints < brief.hints.length ? `<button class="quiet" data-do="hint">Get a hint (-5 points)</button>` : ''}`;
  }
  const current = updateSteps();
  return `<h2>${esc(brief.scenario.name)}</h2><p class="muted">${brief.steps.filter((_s, i) => game.facts.has(`step${i}`)).length} of ${brief.steps.length} steps done. Select any step to read it.</p>
    <ol class="steps">${brief.steps.map((step, i) => {
    const mark = game.facts.has(`step${i}`) ? 'done' : i === current ? 'current' : 'todo';
    return `<li class="${mark}"><button data-do="step" data-i="${i}" ${view.shown === i ? 'aria-current="step"' : ''}><span class="phase">${esc(step.phase)}</span> ${esc(step.title)}</button></li>`;
  }).join('')}</ol>`;
}

// Marks finished steps and returns the index of the next unfinished one (-1 if none).
function updateSteps() {
  const state = { env, facts: game.facts, report: game.report, brief, submitted: game.submitted };
  // Finished steps stay finished, except containment, which follows the live state.
  brief.steps.forEach((step, i) => {
    if (stepDone(step, i, state)) game.facts.add(`step${i}`);
    else if (step.met) game.facts.delete(`step${i}`);
  });
  return brief.steps.findIndex((_s, i) => !game.facts.has(`step${i}`));
}

// The instructions for one step, shown above whichever tab is open. It stays on a
// finished step until the learner moves on, so there is time to read the results.
function stepBanner() {
  if (game.mode !== 'study') return '';
  const current = updateSteps();
  if (view.shown === null) view.shown = current < 0 ? brief.steps.length - 1 : current;
  const i = view.shown;
  const step = brief.steps[i];
  const done = game.facts.has(`step${i}`);
  const tabName = TABS.find((t) => t[0] === step.tab)[1];
  const lines = step.code?.split('\n') ?? [];
  const actions = [];
  if (step.code && step.tab === 'search') actions.push(`<button data-do="use" data-i="${i}">Put this query in Log Search</button>`);
  else {
    if (view.tab !== step.tab) actions.push(`<button data-do="goto" data-tab="${step.tab}" data-host="${esc(step.host)}">Go to ${esc(tabName)}</button>`);
    lines.forEach((line, n) => actions.push(`<button class="quiet" data-do="use" data-i="${i}" data-line="${n}">Type ${lines.length > 1 ? `command ${n + 1}` : 'it'} in Terminal</button>`));
  }
  const how = step.code && step.tab === 'search' ? `${step.how} Then press Run query.` : step.how;
  return `<section class="card banner" aria-label="Walkthrough step">
    <h3>Step ${i + 1} of ${brief.steps.length}: ${esc(step.title)} ${done ? badge('✔ Done', 'good') : ''}</h3>
    <p>${esc(step.why)}</p><p>${esc(how)}</p>
    ${step.code ? `${step.tab !== 'search' && step.host ? `<p class="muted">On ${esc(step.host)}:</p>` : ''}<pre class="code">${esc(step.code)}</pre>` : ''}
    <p>${actions.join(' ')} ${done && current >= 0 ? '<button data-do="next">Next step →</button>' : ''}</p>
  </section>`;
}

function render() {
  if (!env) {
    root.innerHTML = page.name === 'progress' ? progressScreen() : page.name === 'example' ? exampleScreen(page.id) : homeScreen();
    return;
  }
  const banner = stepBanner();
  const side = sidePanel();
  if (game.mode === 'study' && game.submitted) record({ studied: true });
  save();
  root.innerHTML = `
    <header><strong>CySaSim</strong> ${badge(game.mode === 'study' ? 'Study' : 'Test', 'warn')} ${game.hard ? badge('Hard', 'bad') : ''} <span class="muted">Case code ${esc(codeFor(game.scenarioId, game.seed, game.hard))}</span><button class="quiet" data-do="home">Home</button></header>
    <div class="layout">
      <nav>${TABS.map(([id, name]) => `<button data-do="tab" data-tab="${id}" ${view.tab === id ? 'aria-current="page"' : ''}>${name}</button>`).join('')}</nav>
      <main>${view.notice ? `<p class="notice" role="status">${esc(view.notice)}</p>` : ''}${banner}${PANELS[view.tab]()}</main>
      <aside>${side}</aside>
    </div>`;
  for (const box of root.querySelectorAll('.layout > main > .scroll, .layout > main .card:not(.banner) > .scroll')) {
    if (box.scrollWidth > box.clientWidth) box.insertAdjacentHTML('beforebegin', '<p class="muted">→ This table is wider than the window. Scroll it sideways to see every column.</p>');
  }
  markEvidence();
  const term = document.getElementById('term');
  if (term) term.scrollTop = term.scrollHeight;
}

// ---------- sending evidence to the report ----------

const sendable = () => !game.submitted && view.tab !== 'report';
const valueOf = (el) => el.dataset.v || el.textContent;

// Underlines every value on screen that could fill a report field.
function markEvidence() {
  if (!sendable()) return;
  for (const el of root.querySelectorAll('.layout > main :is(td, code, [data-v])')) {
    if (el.closest('.banner') || el.querySelector('button, code') || !candidates(env, brief.questions, valueOf(el)).length) continue;
    el.classList.add('send');
    el.tabIndex = 0;
    el.title = 'Send to report';
  }
}

const closeMenu = () => root.querySelector('.menu')?.remove();

function openMenu(value, choices, x, y) {
  closeMenu();
  const menu = document.createElement('div');
  menu.className = 'menu';
  menu.setAttribute('role', 'menu');
  menu.innerHTML = `<p class="muted">Send to report</p>${choices.map((c) => `<button class="quiet" role="menuitem" data-do="send" data-key="${c.key}" data-value="${esc(c.value)}">
    ${esc(c.label)}: <strong>${esc(c.value)}</strong>${game.report[c.key] && game.report[c.key] !== c.value ? `<span class="muted"> (replaces ${esc(game.report[c.key])})</span>` : ''}</button>`).join('')}`;
  root.append(menu);
  menu.style.left = `${Math.max(8, Math.min(x, window.innerWidth - menu.offsetWidth - 8))}px`;
  menu.style.top = `${Math.max(8, Math.min(y + 8, window.innerHeight - menu.offsetHeight - 8))}px`;
}

// Highlighted text wins over the clicked value. Text that matches no field type
// can still be sent to any typed field.
function offerEvidence(e) {
  if (!env || !sendable() || e.target.closest('.menu, .banner, button, input, textarea, select')) return;
  if (!e.target.closest('.layout > main')) return;
  const selected = window.getSelection().toString().trim();
  if (selected && selected.length <= 200 && !selected.includes('\n')) {
    const found = candidates(env, brief.questions, selected);
    openMenu(selected, found.length ? found : evidenceFields(brief.questions).map((q) => ({ key: q.key, label: q.label, value: selected })), e.clientX, e.clientY);
    return;
  }
  const el = e.target.closest('.send');
  if (!el) return;
  const box = el.getBoundingClientRect();
  openMenu(valueOf(el), candidates(env, brief.questions, valueOf(el)), e.clientX || box.left, e.clientY || box.bottom);
}

// Updates the walkthrough and shows a brief confirmation without redrawing the
// page, so the learner keeps their place in the logs.
function sendEvidence(key, value) {
  game.report[key] = value;
  closeMenu();
  window.getSelection().removeAllRanges();
  refreshWalkthrough();
  root.querySelector('.toast')?.remove();
  const toast = document.createElement('p');
  toast.className = 'toast';
  toast.setAttribute('role', 'status');
  toast.textContent = `✔ Added to report. ${brief.questions.find((q) => q.key === key).label}: ${value}`;
  root.append(toast);
  setTimeout(() => toast.remove(), 2500);
}

function refreshWalkthrough() {
  const banner = root.querySelector('.banner');
  if (banner) banner.outerHTML = stepBanner();
  root.querySelector('aside').innerHTML = sidePanel();
  save();
}

function record(change) {
  const progress = read(PROGRESS_KEY) ?? {};
  progress[game.scenarioId] = { ...progress[game.scenarioId], ...change };
  write(PROGRESS_KEY, progress);
}

// ---------- events ----------

function act(action) {
  if (game.submitted) view.notice = 'This case is closed. Retry it or start a new one.';
  else view.notice = apply(env, { ...action, via: 'console' }).message;
  render();
}

function query() {
  view.error = '';
  view.result = null;
  try {
    view.result = runQuery(view.query, env.tables);
    for (const f of factsFromQuery(brief, env, view.result)) game.facts.add(f);
  } catch (e) {
    if (!(e instanceof QueryError)) throw e;
    view.error = e.message;
  }
  render();
}

function command() {
  const cmd = view.command.trim();
  view.command = '';
  view.recall = null;
  if (/^(clear|cls|clear-host)$/i.test(cmd)) game.terminal = [];
  else if (cmd) {
    const prompt = promptFor(env, game.host);
    const out = game.submitted ? ['This case is closed.'] : runCommand(env, cmd, game.host);
    game.terminal = [...game.terminal, { prompt, cmd, out }].slice(-50);
    for (const f of factsFromCommand(brief, cmd, game.host)) game.facts.add(f);
  }
  render();
  document.getElementById('command')?.focus();
}

const HANDLERS = {
  study: (el) => start('study', el.dataset.id),
  test: () => {
    hardChoice = document.getElementById('hard')?.checked ?? game?.hard ?? false;
    start('test', randomScenario(), null, hardChoice);
  },
  progress: () => { page = { name: 'progress' }; render(); scrollTo(0, 0); },
  example: (el) => { page = { name: 'example', id: el.dataset.id }; render(); scrollTo(0, 0); },
  replay: (el) => {
    const found = parseCode(document.getElementById('code').value);
    if (found) start(el.dataset.mode, found.scenarioId, found.seed, found.hard);
    else document.getElementById('code-error').textContent = 'That is not a case code. It looks like abc12-k.';
  },
  resume: () => {
    const saved = read(SAVE_KEY);
    // The save can be gone or out of date if storage was cleared since this screen was drawn.
    if (SCENARIOS.some((x) => x.id === saved?.scenarioId)) load(saved);
    else render(); // redraws the home screen without the stale button
  },
  retry: () => start(game.mode, game.scenarioId, game.seed, game.hard),
  home: () => { env = null; page = { name: 'home' }; render(); },
  goto: (el) => { if (el.dataset.tab === 'terminal' && el.dataset.host) game.host = el.dataset.host; HANDLERS.tab(el); },
  tab: (el) => { if (view.tab === 'incident') game.facts.add('openedIncident'); view.tab = el.dataset.tab; view.notice = ''; view.confirming = false; game.facts.add(view.tab); render(); },
  step: (el) => { view.shown = Number(el.dataset.i); render(); root.querySelector('.banner').scrollIntoView({ block: 'nearest' }); },
  next: () => { view.shown = null; render(); },
  use: (el) => {
    const step = brief.steps[el.dataset.i];
    const inSearch = step.tab === 'search';
    if (inSearch) view.query = step.code;
    else {
      view.command = step.code.split('\n')[el.dataset.line];
      if (step.host) game.host = step.host;
    }
    HANDLERS.tab({ dataset: { tab: inSearch ? 'search' : 'terminal' } });
    document.getElementById(inSearch ? 'query' : 'command').focus();
  },
  send: (el) => sendEvidence(el.dataset.key, el.dataset.value),
  openIncident: () => { view.incidentOpen = true; game.facts.add('openedIncident'); render(); },
  act: (el) => act(JSON.parse(el.dataset.action)),
  block: () => act({ type: 'blockIp', ip: document.getElementById('ip').value.trim() }),
  blockDomain: () => act({ type: 'blockDomain', domain: document.getElementById('domain').value.trim() }),
  query,
  hint: () => { game.hints++; render(); },
  submit: () => { view.confirming = true; render(); root.querySelector('[data-do=confirmSubmit]').scrollIntoView({ block: 'nearest' }); },
  cancelSubmit: () => { view.confirming = false; render(); },
  confirmSubmit: () => {
    view.confirming = false;
    game.submitted = true;
    game.facts.add('submitted');
    view.notice = '';
    if (game.mode === 'test') {
      const attempt = progressLib.attemptFrom(score(env, brief, game.report, game.hints), codeFor(game.scenarioId, game.seed), game.hard);
      record(progressLib.addAttempt(read(PROGRESS_KEY)?.[game.scenarioId], attempt));
    }
    render();
  },
};

root.addEventListener('click', (e) => {
  const el = e.target.closest('[data-do]');
  if (el) { HANDLERS[el.dataset.do](el); return; }
  if (!e.target.closest('.menu')) closeMenu();
  offerEvidence(e);
});
// Scrolling moves the value away from its menu.
root.addEventListener('scroll', (e) => { if (!e.target.closest?.('.menu')) closeMenu(); }, true);

root.addEventListener('input', (e) => {
  if (e.target.id === 'query') view.query = e.target.value;
  if (e.target.id === 'command') view.command = e.target.value;
  if (e.target.dataset.field) { game.report[e.target.dataset.field] = e.target.value; save(); }
});

// Refresh the walkthrough once a report field is finished.
root.addEventListener('change', (e) => {
  if (e.target.id === 'host') { game.host = e.target.value; render(); return; }
  if (!e.target.dataset.field || game.mode !== 'study') return;
  refreshWalkthrough();
});

root.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeMenu();
  if (e.key === 'Enter' && e.target.classList.contains('send')) {
    e.preventDefault();
    offerEvidence(e);
    root.querySelector('.menu button')?.focus();
  }
  if (e.target.id === 'query' && e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); query(); }
  if (e.target.id === 'command') {
    if (e.key === 'Enter') { e.preventDefault(); command(); }
    if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      e.preventDefault();
      const past = game.terminal.map((t) => t.cmd);
      const i = Math.min(past.length, Math.max(0, (view.recall ?? past.length) + (e.key === 'ArrowUp' ? -1 : 1)));
      view.recall = i;
      view.command = e.target.value = past[i] ?? '';
    }
  }
});

render();
