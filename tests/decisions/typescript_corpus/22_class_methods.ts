// expect: Account.canWithdraw::1 ## return ## (A and not B) or C ## amount <= this.balance ;; this.frozen ;; override ## ok
// expect: Account.get:usable::1 ## return ## A and not B ## this.balance > 0 ;; this.frozen ## ok
// expect: Account.set:limit::1 ## if ## A or B ## v < 0 ;; v > 100 ## ok
// expect: Account.private:secret::1 ## return ## A and B ## a ;; b ## ok
export class Account {
  private frozen = false;
  static #count = 0;
  constructor(private balance: number) {}
  canWithdraw(amount: number, override: boolean): boolean {
    return (amount <= this.balance && !this.frozen) || override;
  }
  get usable(): boolean {
    return this.balance > 0 && !this.frozen;
  }
  set limit(v: number) {
    if (v < 0 || v > 100) {
      throw new Error("bad");
    }
  }
  #secret(a: boolean, b: boolean): boolean {
    return a && b;
  }
}
