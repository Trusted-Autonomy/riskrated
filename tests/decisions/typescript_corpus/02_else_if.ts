// expect: grade::1 ## if ## A or B ## s > 90 ;; bonus ## ok
// expect: grade::2 ## if ## A and not B ## s > 80 ;; bonus ## ok
export function grade(s: number, bonus: boolean): string {
  if (s > 90 || bonus) {
    return "A";
  } else if (s > 80 && !bonus) {
    return "B";
  }
  return "C";
}
