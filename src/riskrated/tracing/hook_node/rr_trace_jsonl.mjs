// riskrated trace runtime for Node (TypeScript), part 1 of 3: the JSON-lines evidence writer.
//
// Standard library only. No network, no dependencies. This file is pinned by SHA-256 together with
// rr_trace_reporter.mjs and rr_trace_runtime.mjs (see src/riskrated/tracing/langs/typescript.py);
// the runner refuses to run a modified copy.
//
// Every process that takes part in a traced run (the `node --test` controller that carries the test
// results, and each test-file child that carries the observations) opens its own file
// `process-<role>-<worker>-<pid>.jsonl` in RR_TRACE_DIR. Lines are written synchronously, one
// write per line, so a crash leaves a truncated file; the last line is `end` with a SHA-256 of every
// byte before it, and a file without a valid `end` is rejected by the reader (fail closed).

import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const SCHEMA = 'rr-trace-jsonl-v1';
export const TRACER_ID = 'typescript-node-test-v1';
export const RUNTIME_FILES = ['rr_trace_jsonl.mjs', 'rr_trace_reporter.mjs', 'rr_trace_runtime.mjs'];

export function runtimeDir() {
  return path.dirname(fileURLToPath(import.meta.url));
}

// Same algorithm as riskrated.tracing.hookpin.RuntimeArtifact.digest.
export function runtimeVersion() {
  const dir = runtimeDir();
  const h = crypto.createHash('sha256');
  for (const name of RUNTIME_FILES) {
    h.update(Buffer.concat([
      Buffer.from(name),
      Buffer.from([0]),
      fs.readFileSync(path.join(dir, name)),
      Buffer.from([0]),
    ]));
  }
  return h.digest('hex');
}

// json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True), the plan hash input.
export function canonicalJson(value) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') return JSON.stringify(value);
  if (typeof value === 'string') {
    return JSON.stringify(value).replace(
      /[\u007f-\uffff]/g,
      (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'),
    );
  }
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => canonicalJson(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function realOr(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

// The test id every part of the runtime and the Python side agree on:
// `<path of the test file relative to the sandbox, POSIX>::<names joined by " > ">` (what
// node:test calls `fullName`). A file outside the sandbox keeps its absolute path.
export function relToSandbox(sandbox, file) {
  const real = realOr(file);
  const rel = sandbox ? path.relative(sandbox, real) : real;
  const out = rel === '' || rel.startsWith('..') || path.isAbsolute(rel) ? real : rel;
  return out.split(path.sep).join('/');
}

export function testId(sandbox, file, fullName) {
  return `${relToSandbox(sandbox, file)}::${fullName}`;
}

export function traceEnv() {
  const e = process.env;
  return {
    dir: e.RR_TRACE_DIR || '',
    runId: e.RR_TRACE_RUN_ID || '',
    role: e.RR_TRACE_ROLE || '',
    mode: e.RR_TRACE_MODE || '',
    planPath: e.RR_TRACE_PLAN || '',
    planHash: e.RR_TRACE_PLAN_HASH || '',
    manifestPath: e.RR_TRACE_MANIFEST || '',
    sandbox: e.RR_TRACE_SANDBOX ? realOr(e.RR_TRACE_SANDBOX) : '',
  };
}

// Open `process-<role>-<worker>-<pid>.jsonl`, write the header, return {emit, close}.
export function openTraceFile(worker, env, planHash) {
  if (!env.dir || !env.runId || !env.role) {
    throw new Error('riskrated trace runtime: RR_TRACE_DIR / RR_TRACE_RUN_ID / RR_TRACE_ROLE not set');
  }
  const file = path.join(env.dir, `process-${env.role}-${worker}-${process.pid}.jsonl`);
  const fd = fs.openSync(file, 'wx');
  const digest = crypto.createHash('sha256');
  let lines = 0;
  let closed = false;
  const encode = (rec) => Buffer.from(JSON.stringify(rec) + '\n', 'utf8');
  const emit = (rec) => {
    if (closed) return;
    const buf = encode(rec);
    fs.writeSync(fd, buf);
    digest.update(buf);
    lines += 1;
  };
  emit({
    t: 'header',
    schema: SCHEMA,
    run_id: env.runId,
    role: env.role,
    tracer_id: TRACER_ID,
    runtime_version: runtimeVersion(),
    plan_hash: planHash,
    worker,
    pid: process.pid,
  });
  const close = (exitStatus) => {
    if (closed) return;
    const last = encode({ t: 'end', exit_status: exitStatus, lines, digest: digest.digest('hex') });
    fs.writeSync(fd, last);
    closed = true;
    fs.closeSync(fd);
  };
  return { emit, close };
}
