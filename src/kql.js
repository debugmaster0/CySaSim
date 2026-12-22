// A small, beginner-friendly subset of KQL.

export class QueryError extends Error {}

const TOKEN = /\s+|\/\/[^\n]*|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|datetime\(\s*([^)]*?)\s*\)|(!contains\b|!startswith\b|!has\b|!in\b|==|!=|=~|!~|<=|>=|[|(),=<>])|(\d+(?![\w.]))|([A-Za-z_]\w*)|(.)/gy;

export function tokenize(text) {
  const out = [];
  TOKEN.lastIndex = 0;
  let m;
  while (TOKEN.lastIndex < text.length && (m = TOKEN.exec(text))) {
    const [, str, date, op, num, word, bad] = m;
    if (str) out.push({ type: 'value', value: str.slice(1, -1).replace(/\\(["'\\])/g, '$1') });
    else if (date !== undefined) out.push({ type: 'value', value: date.replace(/^["']|["']$/g, '').replace('T', ' ') });
    else if (op) out.push({ type: 'op', value: op });
    else if (num) out.push({ type: 'value', value: Number(num) });
    else if (word) out.push({ type: 'word', value: word });
    else if (bad) {
      if (bad === '"' || bad === "'") throw new QueryError('A text value is missing its closing quote.');
      throw new QueryError(`Unexpected character "${bad}". Text values need quotes, for example "10.0.0.1".`);
    }
  }
  return out;
}

class Stream {
  constructor(tokens) { this.tokens = tokens; this.i = 0; }
  peek() { return this.tokens[this.i]; }
  next() { return this.tokens[this.i++]; }
  get done() { return this.i >= this.tokens.length; }
  accept(value) {
    const t = this.peek();
    if (t && t.type !== 'value' && t.value === value) { this.i++; return true; }
    return false;
  }
  expect(value) {
    if (!this.accept(value)) throw new QueryError(`Expected "${value}"${this.peek() ? ` but found "${this.peek().value}"` : ' at the end'}.`);
  }
}

function column(stream, columns) {
  const t = stream.next();
  if (!t || t.type !== 'word') throw new QueryError(`Expected a column name. Columns here: ${columns.join(', ')}.`);
  if (columns.includes(t.value)) return t.value;
  const close = columns.find((c) => c.toLowerCase() === t.value.toLowerCase());
  throw new QueryError(close
    ? `Column names are case-sensitive. Did you mean ${close}?`
    : `Unknown column "${t.value}". Columns here: ${columns.join(', ')}.`);
}

function literal(stream) {
  const t = stream.next();
  if (!t || t.type !== 'value') throw new QueryError(`Expected a value${t ? ` but found "${t.value}". Put text in quotes` : ''}.`);
  return t.value;
}

const lower = (v) => String(v).toLowerCase();
const escapeRe = (v) => String(v).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const order = (a, b) => (typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b)));

const OPERATORS = {
  '==': (a, b) => String(a) === String(b),
  '!=': (a, b) => String(a) !== String(b),
  '=~': (a, b) => lower(a) === lower(b),
  '!~': (a, b) => lower(a) !== lower(b),
  '<': (a, b) => order(a, b) < 0,
  '<=': (a, b) => order(a, b) <= 0,
  '>': (a, b) => order(a, b) > 0,
  '>=': (a, b) => order(a, b) >= 0,
  contains: (a, b) => lower(a).includes(lower(b)),
  '!contains': (a, b) => !lower(a).includes(lower(b)),
  startswith: (a, b) => lower(a).startsWith(lower(b)),
  '!startswith': (a, b) => !lower(a).startsWith(lower(b)),
  endswith: (a, b) => lower(a).endsWith(lower(b)),
  has: (a, b) => new RegExp(`(^|\\W)${escapeRe(b)}($|\\W)`, 'i').test(a),
  '!has': (a, b) => !OPERATORS.has(a, b),
};

// expression := and ('or' and)*
function expression(s, columns) {
  let left = conjunction(s, columns);
  while (s.accept('or')) {
    const l = left, r = conjunction(s, columns);
    left = (row) => l(row) || r(row);
  }
  return left;
}

function conjunction(s, columns) {
  let left = term(s, columns);
  while (s.accept('and')) {
    const l = left, r = term(s, columns);
    left = (row) => l(row) && r(row);
  }
  return left;
}

function term(s, columns) {
  if (s.accept('(')) {
    const inner = expression(s, columns);
    s.expect(')');
    return inner;
  }
  if (s.accept('not')) {
    s.expect('(');
    const inner = expression(s, columns);
    s.expect(')');
    return (row) => !inner(row);
  }
  const col = column(s, columns);
  const op = s.next();
  if (op && (op.value === 'in' || op.value === '!in')) {
    s.expect('(');
    const values = [String(literal(s))];
    while (s.accept(',')) values.push(String(literal(s)));
    s.expect(')');
    return (row) => values.includes(String(row[col])) === (op.value === 'in');
  }
  if (!op || !Object.hasOwn(OPERATORS, op.value)) {
    throw new QueryError(op?.value === '=' ? 'Use == to compare values, not =.' : `Expected a comparison after ${col}, such as == or contains.`);
  }
  const value = literal(s);
  return (row) => OPERATORS[op.value](row[col], value);
}

function columnList(s, columns) {
  const list = [column(s, columns)];
  while (s.accept(',')) list.push(column(s, columns));
  return list;
}

const AGGREGATES = {
  count: (rows) => rows.length,
  countif: (rows, test) => rows.filter(test).length,
  sum: (rows, col) => rows.reduce((n, r) => n + (Number(r[col]) || 0), 0),
  dcount: (rows, col) => new Set(rows.map((r) => r[col])).size,
  min: (rows, col) => rows.map((r) => r[col]).sort(order)[0],
  max: (rows, col) => rows.map((r) => r[col]).sort(order).at(-1),
  make_set: (rows, col) => [...new Set(rows.map((r) => r[col]))].join(', '),
};

function summarize(s, table) {
  const aggregates = [];
  do {
    if (s.peek()?.value === 'by') break;
    let name = s.next()?.value;
    let alias;
    if (s.accept('=')) { alias = name; name = s.next()?.value; }
    if (!Object.hasOwn(AGGREGATES, name)) throw new QueryError(`Unknown function "${name}". Try count(), countif(), dcount(), sum(), min(), max() or make_set().`);
    s.expect('(');
    let arg;
    if (name === 'countif') arg = expression(s, table.columns);
    else if (name !== 'count') arg = column(s, table.columns);
    s.expect(')');
    const fallback = name === 'count' || name === 'countif' ? `${name}_` : `${name === 'make_set' ? 'set' : name}_${arg}`;
    aggregates.push({ name: alias || fallback, run: (rows) => AGGREGATES[name](rows, arg) });
  } while (s.accept(','));
  const by = s.accept('by') ? columnList(s, table.columns) : [];

  const groups = new Map();
  for (const row of table.rows) {
    const key = JSON.stringify(by.map((c) => row[c]));
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  if (!by.length && !groups.size) groups.set('[]', []);
  const rows = [...groups.values()].map((members) => Object.fromEntries([
    ...by.map((c) => [c, members[0][c]]),
    ...aggregates.map((a) => [a.name, a.run(members) ?? '']),
  ]));
  return { columns: [...by, ...aggregates.map((a) => a.name)], rows };
}

function sorted(rows, col, direction) {
  return [...rows].sort((a, b) => (direction === 'asc' ? 1 : -1) * order(a[col], b[col]));
}

function count(s) {
  const n = literal(s);
  if (typeof n !== 'number') throw new QueryError('Expected a number of rows.');
  return n;
}

const STAGES = {
  where(s, t) { const test = expression(s, t.columns); return { columns: t.columns, rows: t.rows.filter(test) }; },
  summarize,
  project(s, t) {
    const columns = columnList(s, t.columns);
    return { columns, rows: t.rows.map((r) => Object.fromEntries(columns.map((c) => [c, r[c]]))) };
  },
  distinct(s, t) {
    const p = STAGES.project(s, t);
    return { columns: p.columns, rows: [...new Map(p.rows.map((r) => [JSON.stringify(r), r])).values()] };
  },
  sort(s, t) {
    s.expect('by');
    const col = column(s, t.columns);
    const direction = s.accept('asc') ? 'asc' : (s.accept('desc'), 'desc');
    return { columns: t.columns, rows: sorted(t.rows, col, direction) };
  },
  take(s, t) { return { columns: t.columns, rows: t.rows.slice(0, count(s)) }; },
  top(s, t) {
    const n = count(s);
    const out = STAGES.sort(s, t);
    return { columns: out.columns, rows: out.rows.slice(0, n) };
  },
  count(_s, t) { return { columns: ['Count'], rows: [{ Count: t.rows.length }] }; },
};
STAGES.order = STAGES.sort;
STAGES.limit = STAGES.take;

export function runQuery(text, tables) {
  const tokens = tokenize(text);
  const parts = [[]];
  for (const t of tokens) {
    if (t.type === 'op' && t.value === '|') parts.push([]);
    else parts.at(-1).push(t);
  }
  const [source, ...stages] = parts;
  const names = Object.keys(tables);
  const name = source[0]?.value;
  if (source.length !== 1 || !names.includes(name)) {
    throw new QueryError(`Start with a table name: ${names.join(' or ')}. Then add steps with |, for example: ${names[0]} | take 10`);
  }
  let table = { columns: Object.keys(tables[name][0] || {}), rows: tables[name] };
  for (const part of stages) {
    const s = new Stream(part);
    const verb = s.next()?.value;
    if (!Object.hasOwn(STAGES, verb)) throw new QueryError(`Unknown step "${verb ?? ''}". Try where, summarize, project, sort by, take, top, distinct or count.`);
    table = STAGES[verb](s, table);
    if (!s.done) throw new QueryError(`Unexpected "${s.peek().value}" after ${verb}.`);
  }
  return { source: name, ...table };
}
