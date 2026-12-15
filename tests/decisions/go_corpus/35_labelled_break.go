// expect: find::1 ## while ## A and B ## i < len(rows) ;; strict ## ok
// expect: find::2 ## if ## A or B ## rows[i][j] == want ;; rows[i][j] < 0 ## ok
package corpus

func find(rows [][]int, want int, strict bool) int {
outer:
	for i := 0; i < len(rows) && strict; i++ {
		for j := range rows[i] {
			if rows[i][j] == want || rows[i][j] < 0 {
				break outer
			}
		}
	}
	return 0
}
