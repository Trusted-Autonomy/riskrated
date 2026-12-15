// expect: Lambdas.any::closure1 ## return ## A and B ## s.length() > min ;; strict ## ok
// expect: Lambdas.any::1 ## return ## A and B ## xs.stream().anyMatch(x -> x.isEmpty() || x.length() > 9) ;; strict ## ok
// expect: Lambdas.any::closure2 ## return ## A or B ## x.isEmpty() ;; x.length() > 9 ## ok
import java.util.List;
import java.util.function.Predicate;

class Lambdas {
    boolean any(List<String> xs, boolean strict, int min) {
        Predicate<String> p = s -> s.length() > min && strict;
        return xs.stream().anyMatch(x -> x.isEmpty() || x.length() > 9) && strict;
    }
}
