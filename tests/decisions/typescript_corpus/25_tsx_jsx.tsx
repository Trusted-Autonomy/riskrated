// expect: Banner::1 ## ternary ## A and B ## p.admin ;; p.user ## ok
// expect: Banner::2 ## jsx-child ## A and B and C ## p.user ;; p.admin ;; <b>hi</b> ## ok ## notes: value
declare global {
  namespace JSX {
    interface IntrinsicElements {
      [tag: string]: unknown;
    }
  }
}
export function Banner(p: { user?: string; admin: boolean }) {
  return (
    <div title={p.admin && p.user ? "a" : "b"}>
      {p.user && p.admin && <b>hi</b>}
    </div>
  );
}
