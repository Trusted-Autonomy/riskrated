// Package rr_trace_rt is the riskrated trace runtime for Go (tracer id "go-test-v1").
//
// Standard library only. The tracer adds this module to the go.mod of the sandbox copy of the
// project (a `require` and a `replace` to the directory this file is in), and the instrumented
// source calls it as `rr_trace_rt.<name>(...)`:
//
//	rr_trace_rt.E(k, func(rr_f *rr_trace_rt.F) bool { return <decision with each condition
//	    wrapped in rr_trace_rt.C(rr_f, pos, <condition>)> })
//	var _ = rr_trace_rt.Loaded(k, ...)   // once per instrumented file: "this file was compiled in"
//
// E starts one evaluation of decision k, runs the closure and returns its result unchanged. C /
// CT record that condition pos evaluated to v and return v unchanged (CT marks the observation
// tainted: the condition looks like it has side effects). The evaluation state is the *F passed
// down explicitly, never a goroutine or thread local, so evaluations on different goroutines,
// nested ones and recursive ones can never be merged.
//
// Observations are filed under the test the process is running: the tracer runs every top-level
// test in a process of its own and names it in RR_GO_TEST. Evaluations before the flags are
// parsed (package initialisation, init functions, the start of a TestMain) are filed under
// "<outside-test>", which is never evidence.
//
// The runtime does nothing unless RR_TRACE_MODE=trace and the other RR_TRACE_* variables are set,
// so an instrumented copy that is built and run by hand behaves as the original does.
//
// It writes one file per process in the rr-trace-jsonl-v1 format: the header at start, then one
// line per fact, each written with a single write call so a crash leaves only whole lines. Go
// has no exit hook (os.Exit does not run deferred calls), so the process cannot write the closing
// "end" line itself: the tracer adds it after the process has exited normally. A process that is
// killed leaves a file without "end", which the reader reports as truncated.
package rr_trace_rt

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const (
	schema   = "rr-trace-jsonl-v1"
	tracerID = "go-test-v1"
	outside  = "<outside-test>"
	// Anomaly lines are capped so a loop cannot fill the disk.
	maxAnomalyLines = 1000
)

// The runtime's own files, hashed into runtime_version the way the tracer pins them: for each
// file (go.mod, then this one), its name, a NUL, its bytes, a NUL. go.mod is a constant here
// (a test keeps it equal to the file) because a vendored copy of this package has no go.mod.
//
//go:embed rr_trace_rt.go
var ownSource string

const ownGoMod = "module rr.invalid/rt\n\ngo 1.16\n"

type site struct {
	file  string
	start int
	end   int
}

type key struct {
	test  string
	k     int
	token string
}

type tally struct{ seen, written int }

type state struct {
	mu        sync.Mutex
	out       *os.File
	test      string
	sites     map[int]site
	files     map[int]string
	counts    map[key]*tally
	anomalies int
	loaded    map[string]bool
	broken    bool
}

var st *state

// F is the state of one evaluation of one decision.
type F struct {
	k       int
	pos     []int
	val     []bool
	tainted bool
	bad     bool
}

func init() {
	st = setup()
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "rr_trace_rt: "+msg)
}

func runtimeVersion() string {
	h := sha256.New()
	for _, f := range [][2]string{{"go.mod", ownGoMod}, {"rr_trace_rt.go", ownSource}} {
		h.Write([]byte(f[0]))
		h.Write([]byte{0})
		h.Write([]byte(f[1]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func setup() *state {
	if os.Getenv("RR_TRACE_MODE") != "trace" {
		return nil
	}
	dir := os.Getenv("RR_TRACE_DIR")
	runID := os.Getenv("RR_TRACE_RUN_ID")
	role := os.Getenv("RR_TRACE_ROLE")
	planPath := os.Getenv("RR_TRACE_PLAN")
	planHash := os.Getenv("RR_TRACE_PLAN_HASH")
	if dir == "" || runID == "" || role == "" || planPath == "" || planHash == "" {
		fail("RR_TRACE_MODE=trace but RR_TRACE_DIR, RR_TRACE_RUN_ID, RR_TRACE_ROLE, RR_TRACE_PLAN or RR_TRACE_PLAN_HASH is missing: recording nothing")
		return nil
	}
	raw, err := os.ReadFile(planPath)
	if err != nil {
		fail("cannot read the plan: " + err.Error())
		return nil
	}
	var plan struct {
		Decisions []struct {
			K         int    `json:"k"`
			File      string `json:"file"`
			LineStart int    `json:"line_start"`
			LineEnd   int    `json:"line_end"`
		} `json:"decisions"`
	}
	if err := json.Unmarshal(raw, &plan); err != nil {
		fail("cannot parse the plan: " + err.Error())
		return nil
	}
	s := &state{
		test:   os.Getenv("RR_GO_TEST"),
		sites:  map[int]site{},
		files:  map[int]string{},
		counts: map[key]*tally{},
		loaded: map[string]bool{},
	}
	for _, d := range plan.Decisions {
		s.sites[d.K] = site{file: filepath.ToSlash(d.File), start: d.LineStart, end: d.LineEnd}
		s.files[d.K] = d.File
	}
	// One file per process; the counter keeps a reused process id from colliding with an earlier
	// process's file.
	var f *os.File
	var openErr error
	for n := 0; n < 1000; n++ {
		name := fmt.Sprintf("process-%s-go-%d-%d.jsonl", role, os.Getpid(), n)
		f, openErr = os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o644)
		if openErr == nil || !os.IsExist(openErr) {
			break
		}
	}
	if openErr != nil {
		fail("cannot create the trace file: " + openErr.Error())
		return nil
	}
	s.out = f
	s.line(map[string]interface{}{
		"t":               "header",
		"schema":          schema,
		"run_id":          runID,
		"role":            role,
		"tracer_id":       tracerID,
		"runtime_version": runtimeVersion(),
		"plan_hash":       planHash,
		"worker":          "go",
		"pid":             os.Getpid(),
	})
	return s
}

// line writes one JSON line with one write call. The caller holds s.mu (or is single-threaded).
func (s *state) line(rec map[string]interface{}) {
	if s.broken {
		return
	}
	b, err := json.Marshal(rec)
	if err != nil {
		s.broken = true
		return
	}
	b = append(b, '\n')
	if _, err := s.out.Write(b); err != nil {
		s.broken = true
	}
}

func (s *state) anomaly(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.anomalies >= maxAnomalyLines {
		return
	}
	s.anomalies++
	s.line(map[string]interface{}{"t": "anomaly", "name": name, "count": 1})
}

// where reports whether the caller `skip` frames above its caller sits inside the lines of
// decision k in the file the plan names. skip counts from the function that called where.
func (s *state) where(k int, skip int) bool {
	want, ok := s.sites[k]
	if !ok {
		return false
	}
	_, file, line, ok := runtime.Caller(skip + 1)
	if !ok {
		return false
	}
	file = filepath.ToSlash(file)
	if file != want.file && !strings.HasSuffix(file, "/"+want.file) {
		return false
	}
	return line >= want.start && line <= want.end
}

func (s *state) currentTest() string {
	if !flag.Parsed() || s.test == "" {
		return outside
	}
	return s.test
}

func (s *state) record(f *F, outcome bool) {
	var b strings.Builder
	for i, p := range f.pos {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d", p)
		if f.val[i] {
			b.WriteByte('T')
		} else {
			b.WriteByte('F')
		}
	}
	b.WriteByte('>')
	if outcome {
		b.WriteByte('T')
	} else {
		b.WriteByte('F')
	}
	if f.tainted {
		b.WriteString("!side-effect")
	}
	test := s.currentTest()
	kk := key{test, f.k, b.String()}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.counts[kk]
	if t == nil {
		t = &tally{}
		s.counts[kk] = t
	}
	t.seen++
	// Written on the first sight and each time the count doubles, so a hot loop writes
	// O(log n) lines; a count in the evidence is a lower bound within a factor of two.
	if t.written == 0 || t.seen >= 2*t.written {
		s.line(map[string]interface{}{"t": "obs", "test": test, "k": f.k, "token": kk.token, "count": t.seen - t.written})
		t.written = t.seen
	}
}

// E runs one evaluation of decision k: fn is the decision with its conditions wrapped in C
// calls. It returns fn's result unchanged. If fn panics or leaves its goroutine
// (runtime.Goexit, for example t.Fatal inside a condition) the evaluation is dropped and
// counted as interrupted-evaluation.
func E(k int, fn func(*F) bool) bool {
	s := st
	if s == nil {
		return fn(nil)
	}
	f := &F{k: k}
	if !s.where(k, 1) {
		f.bad = true
		s.anomaly("probe-from-unexpected-site")
	}
	done := false
	defer func() {
		if !done {
			s.anomaly("interrupted-evaluation")
		}
	}()
	out := fn(f)
	done = true
	if !f.bad {
		s.record(f, out)
	}
	return out
}

func cond(f *F, pos int, v bool, taint bool) {
	s := st
	if s == nil {
		return
	}
	if f == nil {
		s.anomaly("probe-without-start")
		return
	}
	if f.bad {
		return
	}
	if !s.where(f.k, 2) {
		f.bad = true
		s.anomaly("probe-from-unexpected-site")
		return
	}
	for _, p := range f.pos {
		if p == pos {
			// one condition seen twice in one evaluation: the vector would be ambiguous
			f.bad = true
			s.anomaly("interrupted-evaluation")
			return
		}
	}
	f.pos = append(f.pos, pos)
	f.val = append(f.val, v)
	if taint {
		f.tainted = true
	}
}

// C records that condition pos of the evaluation f was v and returns v.
func C(f *F, pos int, v bool) bool {
	cond(f, pos, v, false)
	return v
}

// CT is C for a condition that looks like it has side effects: the observation is tainted.
func CT(f *F, pos int, v bool) bool {
	cond(f, pos, v, true)
	return v
}

// Loaded says that the instrumented decisions ks were compiled into this program (the package
// initialisation of an instrumented file calls it). It returns true so it can initialise a
// blank package variable.
func Loaded(ks ...int) bool {
	s := st
	if s == nil {
		return true
	}
	var files []string
	s.mu.Lock()
	for _, k := range ks {
		file, ok := s.files[k]
		if !ok {
			s.mu.Unlock()
			s.anomaly("probe-from-unexpected-site")
			s.mu.Lock()
			continue
		}
		if !s.loaded[file] {
			s.loaded[file] = true
			files = append(files, file)
		}
	}
	if len(files) > 0 {
		s.line(map[string]interface{}{"t": "loaded", "files": files})
	}
	s.mu.Unlock()
	return true
}
