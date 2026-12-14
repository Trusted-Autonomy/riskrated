/* RiskRated C/C++ trace runtime: the probe interface (included by instrumented sources only).
 *
 * The tracer rewrites a decision `a && b` into
 *
 *     (RRP_BEGIN(7), RRP_END(7, 12, (RRP_C(7, 0, 12, (a)) && RRP_C(7, 1, 12, (b)))))
 *
 * Every operator stays where it was, so short-circuit order is untouched. RRP_C evaluates its
 * operand exactly once and returns its truth value; RRP_END returns the decision's own value.
 * In C++ the begin marker is an object whose destructor closes an evaluation abandoned by an
 * exception. Test code does not include this header.
 *
 * Pinned with riskrated_trace.h and riskrated_trace.c; see that file.
 */
#ifndef RISKRATED_PROBE_H
#define RISKRATED_PROBE_H

#include "riskrated_trace.h"

#ifdef __cplusplus
extern "C" {
#endif

int rrp_start(int k);
int rrp_cond(int k, int pos, int line, int value);
int rrp_taint(int k, int pos, int line, int value);
int rrp_end(int k, int line, int value);
void rrp_leave(int k, int serial);
void rrp_loaded(const int *ks, int n);

#ifdef __cplusplus
}

extern "C++" {
template <class T>
inline T rrp_de(int k, T v, int line)
{
    rrp_end(k, line, static_cast<bool>(v) ? 1 : 0);
    return v;
}

struct rrp_scope {
    int k_;
    int serial_;
    explicit rrp_scope(int k) : k_(k), serial_(rrp_start(k)) {}
    ~rrp_scope() { rrp_leave(k_, serial_); }
    rrp_scope(const rrp_scope &);
    rrp_scope &operator=(const rrp_scope &);
};
}

#define RRP_BEGIN(k) rrp_scope(k)
#define RRP_END(k, line, e) rrp_de((k), e, (line))
#define RRP_C(k, pos, line, x) rrp_cond((k), (pos), (line), static_cast<bool>(x))
#define RRP_T(k, pos, line, x) rrp_taint((k), (pos), (line), static_cast<bool>(x))
#else
#define RRP_BEGIN(k) rrp_start(k)
#define RRP_END(k, line, e) rrp_end((k), (line), (e))
#define RRP_C(k, pos, line, x) rrp_cond((k), (pos), (line), !!(x))
#define RRP_T(k, pos, line, x) rrp_taint((k), (pos), (line), !!(x))
#endif

/* One constructor per instrumented file: reports which decisions' code was linked in. */
#define RRP_LOADED(h, ...)                                                                \
    static void __attribute__((constructor)) rrp_ld_##h(void)                             \
    {                                                                                     \
        static const int rrp_ks_##h[] = {__VA_ARGS__};                                    \
        rrp_loaded(rrp_ks_##h, (int)(sizeof rrp_ks_##h / sizeof rrp_ks_##h[0]));          \
    }                                                                                     \
    extern int rrp_ld_end_##h

#endif /* RISKRATED_PROBE_H */
