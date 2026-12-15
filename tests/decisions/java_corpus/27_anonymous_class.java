// expect: Anon.make::1 ## if ## A or B ## a ;; b ## ok
// expect: Anon.make.<anon1>.run::1 ## if ## A and B ## a ;; b ## ok
class Anon {
    Runnable make(boolean a, boolean b) {
        if (a || b) {
            return null;
        }
        return new Runnable() {
            public void run() {
                if (a && b) {
                    System.out.println("both");
                }
            }
        };
    }
}
