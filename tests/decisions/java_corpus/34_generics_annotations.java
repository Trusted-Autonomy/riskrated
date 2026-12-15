// expect: Generic.between::1 ## if ## (A and B) or (not C and D) ## open ;; x.compareTo(bounds.get(0)) > 0 ;; bounds.isEmpty() ;; x == null ## ok
import java.util.List;

class Generic<T extends Comparable<T>> {
    @SuppressWarnings("unchecked")
    <U extends T> boolean between(T x, List<? extends T> bounds, boolean open) {
        if (open && x.compareTo(bounds.get(0)) > 0 || !bounds.isEmpty() && x == null) {
            return true;
        }
        return false;
    }
}
