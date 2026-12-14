// expect: Show::1 ## jsx-child ## A or B ## p.on ;; p.v ## ok
declare global {
  namespace JSX {
    interface IntrinsicElements {
      [tag: string]: unknown;
    }
  }
}
export const Show = <T,>(p: { v?: T; on: boolean }) => <>{p.on || p.v}</>;
