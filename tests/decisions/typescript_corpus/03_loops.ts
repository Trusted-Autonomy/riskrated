// expect: loops::1 ## while ## not A and B ## done ;; i < n ## ok
// expect: loops::2 ## while ## A or B ## i > 0 ;; done ## ok
// expect: loops::3 ## while ## A and B ## j < n ;; j < i ## ok
export function loops(n: number, done: boolean): number {
  let i = 0;
  while (!done && i < n) {
    i++;
  }
  do {
    i--;
  } while (i > 0 || done);
  for (let j = 0; j < n && j < i; j++) {
    i += j;
  }
  return i;
}
