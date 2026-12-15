// expect: tag::1 ## if ## A or B ## v == "a && b" ;; v == `x || y` ## ok
package corpus

type Rec struct {
	A string `json:"a&&b" db:"x||y"`
	B bool   `json:"-"`
}

func tag(v string) int {
	msg := "a && b || c"
	raw := `d && e`
	if v == "a && b" || v == `x || y` {
		return len(msg) + len(raw)
	}
	return 0
}
