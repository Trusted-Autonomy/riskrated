// expect: Unmerged.twice::1 ## assign ## A and B ## a ;; b ## unanalyzable: is read 2 times
// expect: Unmerged.rebound::1 ## assign ## A or B ## a ;; b ## unanalyzable: is bound 2 times
// expect: Unmerged.captured::1 ## assign ## A and B ## a ;; b ## unanalyzable: inside a lambda
// expect: Unmerged.unused::1 ## assign ## A and B ## a ;; b ## unanalyzable: never read
class Unmerged {
    int twice(boolean a, boolean b) {
        boolean ok = a && b;
        if (ok) {
            return 1;
        }
        return ok ? 2 : 3;
    }

    int rebound(boolean a, boolean b, boolean c) {
        boolean ok = a || b;
        ok = c;
        if (ok) {
            return 1;
        }
        return 0;
    }

    int captured(boolean a, boolean b) {
        boolean ok = a && b;
        Runnable r = () -> {
            if (ok) {
                System.out.println();
            }
        };
        r.run();
        return 0;
    }

    int unused(boolean a, boolean b) {
        boolean ok = a && b;
        return 0;
    }
}
