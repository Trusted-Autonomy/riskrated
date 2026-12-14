// riskrated trace runtime for Node (TypeScript), part 3 of 3: the probes and the per-test-file hooks.
//
// Preloaded into every `node --test` child with `node --import=<this file> --test ...`. It does
// nothing unless the process is a test-runner child (NODE_TEST_CONTEXT is set) of a traced run
// (RR_TRACE_MODE=trace). Standard library only; pinned by SHA-256 with its two siblings.
//
// What the rewritten source calls (all three return what they were given, unchanged):
//
//   __rr.s(k, fam, (h) => (EXPR with __rr.c(h, pos, (LEAF)) around each condition))
//       one evaluation of decision k; fam 0 = truthiness (&&, ||, !), 1 = nullish (??)
//   (await __rr.a(k, fam, async (h) => [(EXPR ...)]))[0]
//       the same for a decision whose operands contain `await` (the value travels in a one-element
//       array so that a promise-valued decision is not unwrapped by the async function)
//
// An evaluation is a handle `h` created by `s`/`a` and passed to the probes, so nested, recursive,
// interleaved and awaited evaluations never mix up their records. The thunk is run by `s`/`a`
// inside try/finally bookkeeping: an exception leaves no half-recorded evaluation.
//
// Which test an observation belongs to is decided by root-level `beforeEach`/`afterEach` hooks of
// node:test. Observations made while no test is running (module load, setup between tests) are
// filed under a pseudo test that never has a passing result, so they never count.

import fs from 'node:fs';
import path from 'node:path';
import * as nodeModule from 'node:module';
import { fileURLToPath } from 'node:url';
import {
  traceEnv, openTraceFile, canonicalJson, sha256, realOr, testId,
} from './rr_trace_jsonl.mjs';

const env = traceEnv();

if (process.env.NODE_TEST_CONTEXT && env.mode === 'trace') {
  await install();
}

async function install() {
  if (typeof nodeModule.registerHooks !== 'function') {
    throw new Error('riskrated trace runtime: needs node:module registerHooks (Node 23.5 or newer)');
  }
  const planText = fs.readFileSync(env.planPath, 'utf8');
  const plan = JSON.parse(planText);
  if (!env.planHash || sha256(canonicalJson(plan)) !== env.planHash) {
    throw new Error('riskrated trace runtime: plan.json does not match RR_TRACE_PLAN_HASH');
  }
  const manifest = JSON.parse(fs.readFileSync(env.manifestPath, 'utf8')).files;
  const out = openTraceFile('w', env, env.planHash);

  // ---- allowed probe sites, from the plan -------------------------------------------------------
  const specs = new Map();
  for (const d of plan.decisions) {
    specs.set(d.k, {
      file: d.file,
      lo: d.line_start,
      hi: d.line_end,
      leaves: d.leaves.length,
      fam: d.context === 'nullish' ? 1 : 0,
      real: null,
    });
  }

  // ---- anomalies and observations ---------------------------------------------------------------
  const anomalies = new Map();
  const anomaly = (name) => anomalies.set(name, (anomalies.get(name) || 0) + 1);
  const counts = new Map(); // test -> k -> token -> n

  const COLLECTION = '<collection>';
  const OUTSIDE = '<outside-test>';
  const AMBIGUOUS = '<ambiguous>';
  let current = COLLECTION;
  const active = new Set();
  const mainFile = process.argv[1] || '';

  const record = (test, k, token) => {
    let byK = counts.get(test);
    if (!byK) counts.set(test, (byK = new Map()));
    let byToken = byK.get(k);
    if (!byToken) byK.set(k, (byToken = new Map()));
    byToken.set(token, (byToken.get(token) || 0) + 1);
  };

  const flush = (only) => {
    for (const test of [...counts.keys()].sort()) {
      if (only !== undefined && test !== only) continue;
      const byK = counts.get(test);
      for (const k of [...byK.keys()].sort((x, y) => x - y)) {
        const byToken = byK.get(k);
        for (const token of [...byToken.keys()].sort()) {
          out.emit({ t: 'obs', test, k, token, count: byToken.get(token) });
        }
      }
      counts.delete(test);
    }
  };

  // ---- the call-site check ----------------------------------------------------------------------
  function callerSite(skipAbove) {
    const prepare = Error.prepareStackTrace;
    const limit = Error.stackTraceLimit;
    const holder = {};
    try {
      Error.stackTraceLimit = 1;
      Error.prepareStackTrace = (_error, sites) => sites;
      Error.captureStackTrace(holder, skipAbove);
      const sites = holder.stack;
      const site = Array.isArray(sites) ? sites[0] : undefined;
      if (!site) return null;
      let file = site.getFileName();
      const line = site.getLineNumber();
      if (typeof file === 'string' && file.startsWith('file:')) file = fileURLToPath(file);
      return typeof file === 'string' && typeof line === 'number' ? { file, line } : null;
    } catch {
      return null;
    } finally {
      Error.prepareStackTrace = prepare;
      Error.stackTraceLimit = limit;
    }
  }

  function siteAllowed(spec, site) {
    if (!site) return false;
    if (spec.real === null) spec.real = realOr(path.join(env.sandbox, spec.file));
    return site.line >= spec.lo && site.line <= spec.hi && realOr(site.file) === spec.real;
  }

  // ---- evaluations -------------------------------------------------------------------------------
  class Handle {
    constructor(spec, k, fam, test) {
      this.spec = spec;
      this.k = k;
      this.fam = fam;
      this.test = test;
      this.seq = [];
      this.seen = new Set();
      this.done = spec === null;
    }
  }
  const DEAD = new Handle(null, -1, 0, '');

  const truth = (fam, v) => (fam === 0 ? Boolean(v) : v !== null && v !== undefined);

  function open(k, fam, skipAbove) {
    const spec = specs.get(k);
    if (!spec || spec.fam !== fam || !siteAllowed(spec, callerSite(skipAbove))) {
      anomaly('probe-from-unexpected-site');
      return DEAD;
    }
    return new Handle(spec, k, fam, current);
  }

  function commit(h, v) {
    if (h === DEAD) return;
    if (h.done) {
      anomaly('outcome-without-start');
      return;
    }
    h.done = true;
    if (h.seq.length === 0) {
      anomaly('outcome-without-start');
      return;
    }
    if (current !== h.test) {
      anomaly('interrupted-evaluation'); // the evaluation straddled a test boundary: not filed
      return;
    }
    const head = h.seq.map(([pos, value]) => `${pos}${value ? 'T' : 'F'}`).join(',');
    record(h.test, h.k, `${head}>${truth(h.fam, v) ? 'T' : 'F'}`);
  }

  function abort(h) {
    if (h === DEAD || h.done) return;
    h.done = true;
    anomaly('interrupted-evaluation');
  }

  function s(k, fam, fn) {
    const h = open(k, fam, s);
    let v;
    try {
      v = fn(h);
    } catch (error) {
      abort(h);
      throw error;
    }
    commit(h, v);
    return v;
  }

  function a(k, fam, fn) {
    return settle(open(k, fam, a), fn);
  }

  async function settle(h, fn) {
    let box;
    try {
      box = await fn(h);
    } catch (error) {
      abort(h);
      throw error;
    }
    commit(h, box[0]);
    return box;
  }

  function c(h, pos, v) {
    if (!(h instanceof Handle)) {
      anomaly('probe-without-start');
      return v;
    }
    if (h === DEAD) return v;
    if (h.done) {
      anomaly('probe-without-start');
      return v;
    }
    if (!Number.isInteger(pos) || pos < 0 || pos >= h.spec.leaves || h.seen.has(pos)) {
      anomaly('probe-from-unexpected-site');
      return v;
    }
    h.seen.add(pos);
    h.seq.push([pos, truth(h.fam, v)]);
    return v;
  }

  Object.defineProperty(globalThis, '__rr', {
    value: Object.freeze({ s, a, c }),
    writable: false,
    configurable: false,
    enumerable: false,
  });

  // ---- loaded files and modification -------------------------------------------------------------
  const loaded = new Map(); // sandbox-relative path -> real path
  const modified = new Set();

  const hashOf = (file) => sha256(fs.readFileSync(file));

  nodeModule.registerHooks({
    load(url, context, nextLoad) {
      const result = nextLoad(url, context);
      if (typeof url === 'string' && url.startsWith('file:')) {
        const real = realOr(fileURLToPath(url));
        const rel = path.relative(env.sandbox, real).split(path.sep).join('/');
        if (Object.hasOwn(manifest, rel) && !loaded.has(rel)) {
          loaded.set(rel, real);
          out.emit({ t: 'loaded', files: [rel] });
          if (hashOf(real) !== manifest[rel]) modified.add(rel);
        }
      }
      return result;
    },
  });

  // ---- which test is running ---------------------------------------------------------------------
  const { before, beforeEach, afterEach } = await import('node:test');
  const idOf = (t) => {
    if (typeof t.fullName !== 'string') {
      throw new Error('riskrated trace runtime: this node:test has no TestContext.fullName');
    }
    return testId(env.sandbox, mainFile, t.fullName);
  };
  const settleCurrent = () => {
    if (active.size === 0) current = OUTSIDE;
    else if (active.size === 1) current = [...active][0];
    else current = AMBIGUOUS;
  };
  before(() => {
    if (active.size === 0) current = OUTSIDE;
  });
  beforeEach((t) => {
    active.add(idOf(t));
    if (active.size > 1) anomaly('concurrent-tests');
    settleCurrent();
  });
  afterEach((t) => {
    const id = idOf(t);
    flush(id);
    active.delete(id);
    settleCurrent();
  });

  process.on('exit', (code) => {
    flush();
    for (const [rel, real] of loaded) {
      let now = null;
      try {
        now = hashOf(real);
      } catch {
        now = null;
      }
      if (now !== manifest[rel]) modified.add(rel);
    }
    if (modified.size > 0) out.emit({ t: 'modified', files: [...modified].sort() });
    for (const name of [...anomalies.keys()].sort()) {
      out.emit({ t: 'anomaly', name, count: anomalies.get(name) });
    }
    out.close(typeof code === 'number' ? code : 1);
  });
}
