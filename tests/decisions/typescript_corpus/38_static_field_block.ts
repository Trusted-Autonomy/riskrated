// expect: Cfg.ok::1 ## assign ## A and B ## ENV.A === "1" ;; ENV.B === "1" ## unanalyzable: class field
// expect: Cfg.flag::1 ## assign ## A or B ## this.check() ;; Cfg.ok ## unanalyzable: class field
// expect: Cfg.<static>::1 ## if ## A and not B ## Cfg.ok ;; Cfg.name ## ok
declare const ENV: Record<string, string | undefined>;
export class Cfg {
  static ok = ENV.A === "1" && ENV.B === "1";
  flag = this.check() || Cfg.ok;
  static {
    if (Cfg.ok && !Cfg.name) {
      console.log("x");
    }
  }
  check() {
    return true;
  }
}
