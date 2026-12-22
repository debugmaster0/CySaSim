// Which report fields a piece of on-screen text could fill. Only typed-in fields
// take evidence: verdict, severity, technique and the other choices stay manual.

const KIND = {
  account: 'account', newAccount: 'account', attackerIp: 'ip', domain: 'domain', file: 'path', ticket: 'ticket',
  task: 'task', encrypted: 'number', origin: 'host', middle: 'host', sender: 'email',
  pid: 'number', targeted: 'number', denied: 'number', interval: 'number', ports: 'number', recipients: 'number', sources: 'number', target: 'number',
};

const all = (text, pattern) => [...new Set(text.match(pattern) ?? [])];

const FIND = {
  account: (text, env) => env.accounts.filter((a) => a.name === text).map((a) => a.name),
  ip: (text) => all(text, /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g),
  domain: (text) => all(text, /(?<![\w@.-])(?:[a-z0-9-]+\.)+(?:example|com|net)(?![\w-])/gi),
  path: (text) => (/^(?:[A-Z]:\\|\/)[^"*]*[^"*\\/]$/.test(text) ? [text] : all(text, /[A-Z]:\\[^\s"*]+[^\s"*\\]|(?<![\w/:.])\/(?:[\w.-]+\/)*[\w.-]+/g)),
  ticket: (text) => all(text, /\b(?:CHG|HR)-\d+\b/g),
  host: (text, env) => env.hosts.map((h) => h.name).filter((n) => new RegExp(`(?<![\\w-])${n}(?![\\w-])`).test(text)),
  task: (text, env) => env.tasks.map((t) => t.name).filter((n) => new RegExp(`(?<![\\w-])${n}(?![\\w-])`).test(text)),
  email: (text) => all(text, /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g),
  number: (text) => (/^\d+$/.test(text) ? [text] : []),
};

export const evidenceFields = (questions) => questions.filter((q) => !q.options);

export function candidates(env, questions, raw) {
  const text = String(raw).trim();
  return evidenceFields(questions).flatMap((q) => (FIND[KIND[q.key]]?.(text, env) ?? []).map((value) => ({ key: q.key, label: q.label, value })));
}
