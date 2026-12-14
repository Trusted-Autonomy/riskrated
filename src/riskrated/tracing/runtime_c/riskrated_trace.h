/* RiskRated C/C++ trace runtime: the test protocol (public header).
 *
 * A test harness that wants its tests tagged for the RiskRated MC/DC tracer calls
 *
 *     if (RR_TRACE_TEST_BEGIN("name")) {   // returns 0 when the test is filtered out; skip it
 *         rr_trace_test_tag("REQ-1");      // optional, repeatable: requirement ids this test checks
 *         ... run the test ...
 *         rr_trace_test_end(passed);       // nonzero: the test passed
 *     }
 *
 * Outside a RiskRated run (no RR_TRACE_DIR in the environment) every call does nothing and
 * rr_trace_test_begin returns 1, so a harness linked against this runtime behaves as before.
 *
 * This file is part of the pinned runtime: the SHA-256 of the three runtime files is recorded in
 * riskrated.tracing.langs._cfamily and checked before every build. Do not edit a copy.
 * POSIX only (pthreads, fork, open(2)); needs GCC or Clang (GNU attributes, __thread).
 */
#ifndef RISKRATED_TRACE_H
#define RISKRATED_TRACE_H

#ifdef __cplusplus
extern "C" {
#endif

/* Start a test. Returns 1 to run it, 0 to skip it (the run selected other tests). */
int rr_trace_test_begin(const char *name);
/* As above, and records `file` (normally __FILE__) as the test's source file. */
int rr_trace_test_begin_in(const char *name, const char *file);
/* Attach a requirement id to the open test. */
void rr_trace_test_tag(const char *requirement_id);
/* Finish the open test; `passed` is nonzero for a pass. A call with no open test is ignored. */
void rr_trace_test_end(int passed);
/* Write the end of this process's evidence file. Idempotent; also runs at normal exit. A child
 * that leaves through _exit() must call it first or its file stays unfinished (and is rejected). */
void rr_trace_finish(void);

#ifdef __cplusplus
}
#endif

#define RR_TRACE_TEST_BEGIN(name) rr_trace_test_begin_in((name), __FILE__)

#endif /* RISKRATED_TRACE_H */
