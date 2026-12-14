// expect: rules.allow::1 ## return ## A and B ## a ;; b ## ok
// expect: rules.deny::1 ## return ## A or B ## a ;; b ## ok
export const rules = {
  allow(a: boolean, b: boolean) {
    return a && b;
  },
  deny: (a: boolean, b: boolean) => a || b,
};
