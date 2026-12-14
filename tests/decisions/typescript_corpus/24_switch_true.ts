// expect: sw::1 ## switch ## A ## switch (true) x > 1 && y > 1 ; x > 1 ## unanalyzable: switch (true)
export function sw(x: number, y: number): string {
  switch (true) {
    case x > 1 && y > 1:
      return "both";
    case x > 1:
      return "x";
    default:
      return "none";
  }
}
