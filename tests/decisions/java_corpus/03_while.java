// expect: Drain.find::1 ## while ## A and B ## i < v.length ;; v[i] != limit ## ok
class Drain {
    int find(int[] v, int limit) {
        int i = 0;
        while (i < v.length && v[i] != limit) {
            i++;
        }
        return i;
    }
}
