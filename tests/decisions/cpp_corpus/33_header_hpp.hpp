// expect: clamp_ok::1 ## return ## A and B ## v >= 0 ;; v <= 10 ## ok
#pragma once

inline bool clamp_ok(int v) {
    return v >= 0 && v <= 10;
}
