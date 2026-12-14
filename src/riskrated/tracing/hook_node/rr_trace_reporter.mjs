// riskrated trace runtime for Node (TypeScript), part 2 of 3: the `node --test` reporter.
//
// Used as `node --test --test-reporter=<this file>` in every run (plain and traced). It runs in the
// controller process of `node --test`, sees every test event, and writes the results, the test
// metadata (requirement tags, scaffold markers) and the exit status to its own evidence file. It
// also prints a short line per test (plus whatever the test files print) so the run log is readable.
//
// The observations are written by the test-file children (rr_trace_runtime.mjs), not here.
// Standard library only; pinned by SHA-256 with its two siblings.

import fs from 'node:fs';
import path from 'node:path';
import { traceEnv, openTraceFile, realOr, relToSandbox, testId } from './rr_trace_jsonl.mjs';

const SENTINEL = 'riskrated scaffold: not satisfying';
const REQ = /^req:([A-Za-z0-9][A-Za-z0-9._-]*)$/;
const TEST_CALL = /^\s*(?:it|test|describe|suite)(?:\.\w+)*\s*\(/;

const sources = new Map();
function sourceLines(file) {
  if (!sources.has(file)) {
    let text = '';
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch {
      text = '';
    }
    sources.set(file, text.split('\n'));
  }
  return sources.get(file);
}

// The tags of a test are the `//` comment lines directly above its `it(` / `test(` call (blank
// lines and comments only, the attachment rule of the `// vv:` grammar):
//   // vv: req:REQ-1, dec:<decision-id>#v2      requirement ids (`req:` items)
//   // mcdc: <decision-id> v2                   the vector the test is meant to drive
//   // riskrated_scaffold: ...                  an unfilled generated stub
function tagsAbove(file, line) {
  const lines = sourceLines(file);
  const req = [];
  const mcdc = [];
  let marker = false;
  for (let i = line - 2; i >= 0 && i < lines.length; i -= 1) {
    const text = lines[i].trim();
    if (text === '') continue;
    if (!text.startsWith('//')) break;
    const body = text.slice(2).trim();
    if (body.startsWith('vv:')) {
      for (const item of body.slice(3).split(',')) {
        const m = REQ.exec(item.trim());
        if (m && !req.includes(m[1])) req.push(m[1]);
      }
    } else if (body.startsWith('mcdc:')) {
      mcdc.push(body.slice(5).trim());
    } else if (body.startsWith('riskrated_scaffold')) {
      marker = true;
    }
  }
  return { req: req.reverse(), mcdc: mcdc.reverse(), marker };
}

// Does the test body (from its call line up to the next test or suite call) still contain the
// scaffold sentinel?
function sentinelInBody(file, line) {
  const lines = sourceLines(file);
  for (let i = line - 1; i < lines.length; i += 1) {
    if (i >= line && TEST_CALL.test(lines[i])) break;
    if (lines[i].includes(SENTINEL)) return true;
  }
  return false;
}

function isFileLevel(data) {
  return data.nesting === 0 && typeof data.file === 'string'
    && realOr(path.resolve(data.name)) === realOr(data.file);
}

function message(data) {
  const error = data.details && data.details.error;
  if (!error) return '';
  const cause = error.cause;
  const text = cause && typeof cause.message === 'string' ? cause.message : error.message;
  return String(text || '').split('\n')[0];
}

export default async function* reporter(source) {
  const env = traceEnv();
  const planHash = env.mode === 'trace' ? env.planHash : '';
  const out = openTraceFile('ctl', env, planHash);
  process.on('exit', (code) => out.close(typeof code === 'number' ? code : 1));

  const stacks = new Map(); // test file -> names of the open tests, outermost first
  const names = new Map(); // test event key -> full name
  const described = new Set();
  let n = 0;

  const key = (d) => `${d.file}|${d.line}|${d.column}|${d.nesting}|${d.name}`;

  function describe(id, rel, file, line) {
    if (described.has(id)) return;
    described.add(id);
    const tags = tagsAbove(file, line);
    out.emit({
      t: 'test',
      test: id,
      file: rel,
      req: tags.req,
      mcdc: tags.mcdc,
      scaffold_marker: tags.marker,
      scaffold_sentinel: sentinelInBody(file, line),
    });
  }

  for await (const event of source) {
    const d = event.data;
    if (event.type === 'test:stdout' || event.type === 'test:stderr') {
      yield String(d.message);
      continue;
    }
    if (event.type === 'test:start' && typeof d.file === 'string') {
      const stack = (stacks.get(d.file) || []).slice(0, d.nesting);
      stack.push(d.name);
      stacks.set(d.file, stack);
      names.set(key(d), stack.join(' > '));
      continue;
    }
    if (event.type !== 'test:pass' && event.type !== 'test:fail') continue;
    if (typeof d.file !== 'string') continue;

    const failed = event.type === 'test:fail';
    const type = d.details && d.details.type;
    const failure = d.details && d.details.error && d.details.error.failureType;
    const rel = relToSandbox(env.sandbox, d.file);
    const fileLevel = isFileLevel(d);
    if (!failed && (fileLevel || type === 'suite')) continue;
    if (failed && type === 'suite' && failure === 'subtestsFailed') continue;

    const fullName = fileLevel ? '<file>' : names.get(key(d)) || d.name;
    const id = testId(env.sandbox, d.file, fullName);
    describe(id, rel, d.file, fileLevel ? 1 : d.line || 1);

    let phases;
    if (!failed && d.skip) phases = { setup: 'skipped', call: 'skipped', teardown: 'skipped' };
    else if (!failed) phases = { setup: 'passed', call: 'passed', teardown: 'passed' };
    else if (fileLevel || failure === 'hookFailed') {
      phases = { setup: 'failed', call: 'skipped', teardown: 'skipped' };
    } else phases = { setup: 'passed', call: 'failed', teardown: 'passed' };
    out.emit({ t: 'result', test: id, phases, xfail: Boolean(d.todo) });

    n += 1;
    const verdict = failed ? 'not ok' : 'ok';
    const suffix = d.skip ? ' # SKIP' : d.todo ? ' # TODO' : '';
    yield `${verdict} ${n} - ${id}${suffix}\n`;
    if (failed) yield `  # ${message(d)}\n`;
  }
}
