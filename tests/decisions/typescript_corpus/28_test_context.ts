// expect: <module>::closure1 ## argument ## A and B ## a ;; b ## ok ## notes: test
declare function describe(name: string, fn: () => void): void;
declare function it(name: string, fn: () => void): void;
declare function expect(v: unknown): { toBe(x: unknown): void };
describe("gate", () => {
  // vv: P1
  it("opens", () => {
    const a = true;
    const b = false;
    expect(a && b).toBe(false);
  });
});
export {};
