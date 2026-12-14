// expect: gate::1 ## return ## A and B ## a ;; b ## ok
declare function describe(name: string, fn: () => void): void;
declare function test(name: string, fn: () => void): void;
declare const it: {
  (name: string, fn: () => void): void;
  each(rows: number[]): (name: string, fn: () => void) => void;
};
export function gate(a: boolean, b: boolean): boolean {
  return a && b;
}
describe("gate", () => {
  // vv: row:R1, dec:src/x.ts::gate::1#v1
  it("both true", () => {
    gate(true, true);
  });
  // vv: P2
  test("mixed", () => {
    gate(true, false);
  });
  // vv: P3
  it.each([1, 2])("rows", () => {
    gate(false, true);
  });
});
