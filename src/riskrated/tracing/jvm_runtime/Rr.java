// riskrated trace runtime for the JVM (Java and Kotlin), part 1 of 2: probes and the evidence writer.
//
// Standard library only. No network, no dependencies, Java 8 source level. This file is pinned by
// SHA-256 together with RrExtension.java (see src/riskrated/tracing/langs/_jvm.py); the runner
// refuses to run a modified copy.
//
// Instrumented code calls three static methods and nothing else:
//   rrtrace.Rr.e(rrtrace.Rr.s(K), <decision>)   the whole decision, K is its number in the plan
//   rrtrace.Rr.c(K, POS, <leaf>)                each leaf condition inside the decision
//   rrtrace.Rr.n(rrtrace.Rr.s(K), <decision>)   as e, but records the negated outcome (a merged
//                                               boolean that is read as !ok)
// All of them return their last argument unchanged. Java evaluates arguments left to right, so s
// runs before any leaf, a leaf that is not evaluated (short circuit) is never reported, and a leaf
// that throws unwinds through the probe exactly as it did before.
//
// One file per JVM, process-<role>-jvm[N]-<pid>.jsonl in RR_TRACE_DIR, written one line at a time;
// the last line is `end` with the SHA-256 of every byte before it. A JVM that is killed leaves no
// end line and the reader rejects the file (fail closed).
package rrtrace;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

public final class Rr {
    private Rr() {}

    public static final String SCHEMA = "rr-trace-jsonl-v1";
    public static final String OUTSIDE = "<outside-test>";
    /** The pinned files, in the order the digest is taken (same as RuntimeArtifact.files). */
    static final String[] RUNTIME_FILES = {"Rr.java", "RrExtension.java"};
    /** Stack traces are capped by the JVM (MaxJavaStackTraceDepth, 1024): beyond this, depth is not trusted. */
    private static final int SATURATED = 1000;

    // ---- configuration (read once; an error here fails every probe and every test: fail closed) ----
    private static final boolean INERT;
    private static final boolean TRACING;
    private static final Throwable INIT_ERROR;
    private static final String RUN_ID;
    private static final String ROLE;
    private static final String TRACER_ID;
    private static final String PLAN_HASH;
    private static final String RUNTIME_VERSION;
    private static final String[] SPEC_FILE;
    private static final String[] SPEC_BASE;
    private static final int[] SPEC_LO;
    private static final int[] SPEC_HI;
    private static final Path TRACE_DIR;
    private static final Map<String, String[]> TEST_META = new HashMap<String, String[]>();
    private static final Map<String, String> CLASS_FILE = new HashMap<String, String>();

    static {
        boolean inert = true;
        boolean tracing = false;
        Throwable error = null;
        String runId = "", role = "", tracerId = "", planHash = "", version = "";
        String[] specFile = new String[0], specBase = new String[0];
        int[] lo = new int[0], hi = new int[0];
        Path dir = null;
        try {
            String mode = System.getenv("RR_TRACE_MODE");
            if (mode != null && !mode.isEmpty()) {
                inert = false;
                if (!mode.equals("plain") && !mode.equals("trace")) {
                    throw new IllegalStateException("RR_TRACE_MODE must be plain or trace, not " + mode);
                }
                tracing = mode.equals("trace");
                runId = need("RR_TRACE_RUN_ID");
                role = need("RR_TRACE_ROLE");
                tracerId = need("RR_TRACE_TRACER_ID");
                dir = Paths.get(need("RR_TRACE_DIR"));
                version = runtimeVersion(Paths.get(need("RR_TRACE_RUNTIME_DIR")));
                if (tracing) {
                    planHash = need("RR_TRACE_PLAN_HASH");
                    byte[] raw = Files.readAllBytes(Paths.get(need("RR_TRACE_PLAN")));
                    Object doc = new Json(new String(raw, StandardCharsets.UTF_8)).parse();
                    if (!sha256Hex(canonical(doc).getBytes(StandardCharsets.US_ASCII)).equals(planHash)) {
                        throw new IllegalStateException("the plan file does not match RR_TRACE_PLAN_HASH");
                    }
                    List<?> decisions = (List<?>) ((Map<?, ?>) doc).get("decisions");
                    int max = -1;
                    for (Object d : decisions) {
                        max = Math.max(max, (int) (long) (Long) ((Map<?, ?>) d).get("k"));
                    }
                    specFile = new String[max + 1];
                    specBase = new String[max + 1];
                    lo = new int[max + 1];
                    hi = new int[max + 1];
                    for (Object d : decisions) {
                        Map<?, ?> m = (Map<?, ?>) d;
                        int k = (int) (long) (Long) m.get("k");
                        String file = (String) m.get("file");
                        specFile[k] = file;
                        specBase[k] = file.substring(file.lastIndexOf('/') + 1);
                        lo[k] = (int) (long) (Long) m.get("line_start");
                        hi[k] = (int) (long) (Long) m.get("line_end");
                    }
                }
                loadTestMeta(System.getenv("RR_JVM_TESTS"));
            }
        } catch (Throwable t) {
            error = t;
        }
        INERT = inert;
        TRACING = tracing;
        INIT_ERROR = error;
        RUN_ID = runId;
        ROLE = role;
        TRACER_ID = tracerId;
        PLAN_HASH = planHash;
        RUNTIME_VERSION = version;
        SPEC_FILE = specFile;
        SPEC_BASE = specBase;
        SPEC_LO = lo;
        SPEC_HI = hi;
        TRACE_DIR = dir;
    }

    private static String need(String name) {
        String v = System.getenv(name);
        if (v == null || v.isEmpty()) {
            throw new IllegalStateException(name + " is not set");
        }
        return v;
    }

    // ---- per-thread state ----
    private static final class Frame {
        int k;
        int depth;
        boolean dup;
        boolean dead;
        StringBuilder token = new StringBuilder();
        long seen; // bitmask of leaf positions already reported in this evaluation
    }

    private static final class State {
        Frame[] frames = new Frame[16];
        int n;
        String test; // null: not inside a test
    }

    private static final ThreadLocal<State> STATE = new ThreadLocal<State>() {
        @Override
        protected State initialValue() {
            return new State();
        }
    };

    private static StackTraceElement[] stack() {
        return new Throwable().getStackTrace();
    }

    // ---- probes ----
    /** Start of an evaluation of decision k. Returns k. */
    public static int s(int k) {
        if (INERT) {
            return k;
        }
        ready();
        State t = STATE.get();
        StackTraceElement[] st = stack(); // [0]=stack, [1]=s, [2]=the instrumented code
        int depth = st.length;
        // Frames that are deeper than this call, or the same decision at this depth, were left open
        // by an exception: they can never complete.
        while (t.n > 0) {
            Frame f = t.frames[t.n - 1];
            if (f.depth > depth || (f.depth == depth && f.k == k)) {
                t.frames[--t.n] = null;
                anomaly("interrupted-evaluation");
            } else {
                break;
            }
        }
        Frame f = new Frame();
        f.k = k;
        f.depth = depth;
        boolean ok = TRACING && k >= 0 && k < SPEC_FILE.length && SPEC_FILE[k] != null;
        if (ok) {
            StackTraceElement caller = st[2];
            ok = SPEC_BASE[k].equals(caller.getFileName())
                    && caller.getLineNumber() >= SPEC_LO[k]
                    && caller.getLineNumber() <= SPEC_HI[k];
        }
        if (!ok) {
            f.dead = true;
            anomaly("probe-from-unexpected-site");
        } else if (depth >= SATURATED && t.n > 0 && t.frames[t.n - 1].depth >= SATURATED) {
            // Cannot tell a nested evaluation from an abandoned one: drop this one, fail the gate.
            f.dead = true;
            anomaly("probe-without-start");
        } else {
            loaded(SPEC_FILE[k]);
        }
        for (int i = 0; i < t.n; i++) {
            if (t.frames[i].k == k) {
                f.dup = true;
                t.frames[i].dup = true;
            }
        }
        if (t.n == t.frames.length) {
            Frame[] bigger = new Frame[t.n * 2];
            System.arraycopy(t.frames, 0, bigger, 0, t.n);
            t.frames = bigger;
        }
        t.frames[t.n++] = f;
        return k;
    }

    /** Leaf `pos` of decision k evaluated to v. Returns v. */
    public static boolean c(int k, int pos, boolean v) {
        if (INERT) {
            return v;
        }
        State t = STATE.get();
        Frame f = find(t, k, 1);
        if (f == null) {
            anomaly("probe-without-start");
            return v;
        }
        if (!f.dead) {
            if (pos < 0 || pos > 62 || (f.seen & (1L << pos)) != 0) {
                f.dead = true;
                anomaly("probe-without-start");
            } else {
                f.seen |= 1L << pos;
                if (f.token.length() > 0) {
                    f.token.append(',');
                }
                f.token.append(pos).append(v ? 'T' : 'F');
            }
        }
        return v;
    }

    /** End of the evaluation of decision k with outcome v. Returns v. */
    public static boolean e(int k, boolean v) {
        return end(k, v, false);
    }

    /** As e, but the recorded outcome is !v (the decision is read as !ok). Returns v. */
    public static boolean n(int k, boolean v) {
        return end(k, v, true);
    }

    private static boolean end(int k, boolean v, boolean negate) {
        if (INERT) {
            return v;
        }
        State t = STATE.get();
        Frame f = find(t, k, 2);
        if (f == null) {
            anomaly("outcome-without-start");
            return v;
        }
        // find() leaves f on top of the stack (frames above it were abandoned and are dropped).
        t.frames[--t.n] = null;
        if (!f.dead) {
            String name = t.test == null ? OUTSIDE : t.test;
            observe(name, k, f.token.append('>').append((v != negate) ? 'T' : 'F').toString());
        }
        return v;
    }

    /** The open frame of decision k that belongs to the caller; frames above it are dropped. */
    private static Frame find(State t, int k, int skip) {
        int top = t.n - 1;
        if (top >= 0 && t.frames[top].k == k && !t.frames[top].dup) {
            return t.frames[top];
        }
        // [0]=stack, [1]=find, then `skip` more runtime frames (c: 1; e|n and end: 2), then the
        // instrumented code; `s` has [0]=stack, [1]=s, so both count the frames from the code up.
        int depth = stack().length - skip;
        for (int i = top; i >= 0; i--) {
            Frame f = t.frames[i];
            if (f.k == k && f.depth == depth) {
                while (t.n - 1 > i) {
                    t.frames[--t.n] = null;
                    anomaly("interrupted-evaluation");
                }
                return f;
            }
        }
        if (depth >= SATURATED && top >= 0 && t.frames[top].k == k) {
            return t.frames[top];
        }
        return null;
    }

    // ---- test attribution (called by RrExtension) ----
    /** The thread's current test id, or null. Frames left open by the previous test are dropped. */
    public static void setTest(String id) {
        if (INERT) {
            return;
        }
        ready();
        State t = STATE.get();
        while (t.n > 0) {
            t.frames[--t.n] = null;
            anomaly("interrupted-evaluation");
        }
        t.test = id;
    }

    public static boolean inert() {
        return INERT;
    }

    // ---- aggregation and output ----
    private static final Object LOCK = new Object();
    private static final Map<String, Map<Integer, Map<String, long[]>>> OBS =
            new HashMap<String, Map<Integer, Map<String, long[]>>>();
    private static final Map<String, long[]> ANOMALIES = new TreeMap<String, long[]>();
    private static final Set<String> LOADED = new HashSet<String>();
    private static final Set<String> TESTS_SEEN = new HashSet<String>();
    private static Out out;
    private static boolean closed;
    private static int failed;

    private static void observe(String test, int k, String token) {
        synchronized (LOCK) {
            Map<Integer, Map<String, long[]>> byK = OBS.get(test);
            if (byK == null) {
                byK = new HashMap<Integer, Map<String, long[]>>();
                OBS.put(test, byK);
            }
            Map<String, long[]> byToken = byK.get(k);
            if (byToken == null) {
                byToken = new HashMap<String, long[]>();
                byK.put(k, byToken);
            }
            long[] count = byToken.get(token);
            if (count == null) {
                byToken.put(token, new long[] {1});
            } else {
                count[0]++;
            }
        }
    }

    private static void anomaly(String name) {
        synchronized (LOCK) {
            long[] c = ANOMALIES.get(name);
            if (c == null) {
                ANOMALIES.put(name, new long[] {1});
            } else {
                c[0]++;
            }
        }
    }

    private static void loaded(String file) {
        synchronized (LOCK) {
            if (LOADED.add(file)) {
                writer().line("{\"t\":\"loaded\",\"files\":[" + quote(file) + "]}");
            }
        }
    }

    /** Write the observations of one test (and its @setup / @teardown phases) now. */
    public static void flush(String test) {
        if (INERT) {
            return;
        }
        synchronized (LOCK) {
            flushLocked(test);
        }
    }

    private static void flushLocked(String test) {
        Map<Integer, Map<String, long[]>> byK = OBS.remove(test);
        if (byK == null) {
            return;
        }
        Out w = writer();
        List<Integer> ks = new ArrayList<Integer>(byK.keySet());
        java.util.Collections.sort(ks);
        for (int k : ks) {
            List<String> tokens = new ArrayList<String>(byK.get(k).keySet());
            java.util.Collections.sort(tokens);
            for (String token : tokens) {
                w.line("{\"t\":\"obs\",\"test\":" + quote(test) + ",\"k\":" + k + ",\"token\":"
                        + quote(token) + ",\"count\":" + byK.get(k).get(token)[0] + "}");
            }
        }
    }

    /** Announce a test once: its file and tags come from the table the tracer wrote. */
    public static void testSeen(String id, String topClass, String method) {
        if (INERT) {
            return;
        }
        ready();
        synchronized (LOCK) {
            if (!TESTS_SEEN.add(id)) {
                return;
            }
            String[] meta = TEST_META.get(topClass + "#" + method);
            String file = CLASS_FILE.get(topClass);
            if (file == null) {
                file = "";
            }
            String req = "", mcdc = "";
            boolean marker = false, sentinel = false;
            if (meta != null) {
                req = meta[0];
                mcdc = meta[1];
                marker = meta[2].equals("1");
                sentinel = meta[3].equals("1");
            }
            writer().line("{\"t\":\"test\",\"test\":" + quote(id) + ",\"file\":" + quote(file)
                    + ",\"req\":" + strings(req) + ",\"mcdc\":" + strings(mcdc)
                    + ",\"scaffold_marker\":" + marker + ",\"scaffold_sentinel\":" + sentinel + "}");
        }
    }

    public static void result(String id, String setup, String call, String teardown) {
        if (INERT) {
            return;
        }
        ready();
        synchronized (LOCK) {
            if (!(setup.equals("passed") && call.equals("passed") && teardown.equals("passed"))
                    && !(setup.equals("skipped") && call.equals("skipped") && teardown.equals("skipped"))) {
                failed++;
            }
            writer().line("{\"t\":\"result\",\"test\":" + quote(id) + ",\"phases\":{\"setup\":"
                    + quote(setup) + ",\"call\":" + quote(call) + ",\"teardown\":" + quote(teardown)
                    + "},\"xfail\":false}");
        }
    }

    private static void ready() {
        if (INIT_ERROR != null) {
            throw new IllegalStateException("the riskrated trace runtime failed to start: " + INIT_ERROR, INIT_ERROR);
        }
    }

    private static Out writer() {
        // called with LOCK held
        if (out == null) {
            out = new Out();
            Runtime.getRuntime().addShutdownHook(new Thread("rr-trace-end") {
                @Override
                public void run() {
                    finish();
                }
            });
        }
        return out;
    }

    private static void finish() {
        synchronized (LOCK) {
            if (closed || out == null) {
                return;
            }
            for (String test : new ArrayList<String>(OBS.keySet())) {
                flushLocked(test);
            }
            for (Map.Entry<String, long[]> e : ANOMALIES.entrySet()) {
                out.line("{\"t\":\"anomaly\",\"name\":" + quote(e.getKey()) + ",\"count\":" + e.getValue()[0] + "}");
            }
            ANOMALIES.clear();
            out.end(failed == 0 ? 0 : 1);
            closed = true;
        }
    }

    private static final class Out {
        private final OutputStream os;
        private final MessageDigest digest;
        private int lines;

        Out() {
            try {
                Files.createDirectories(TRACE_DIR);
                String pid = ManagementFactory.getRuntimeMXBean().getName();
                int at = pid.indexOf('@');
                if (at > 0) {
                    pid = pid.substring(0, at);
                }
                OutputStream stream = null;
                for (int n = 0; stream == null; n++) {
                    Path p = TRACE_DIR.resolve("process-" + ROLE + "-jvm" + (n == 0 ? "" : String.valueOf(n))
                            + "-" + pid + ".jsonl");
                    try {
                        stream = Files.newOutputStream(p, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                    } catch (FileAlreadyExistsException exists) {
                        if (n > 1000) {
                            throw exists;
                        }
                    }
                }
                os = stream;
                digest = MessageDigest.getInstance("SHA-256");
            } catch (Exception e) {
                throw new IllegalStateException("cannot open the trace file: " + e, e);
            }
            line("{\"t\":\"header\",\"schema\":\"" + SCHEMA + "\",\"run_id\":" + quote(RUN_ID)
                    + ",\"role\":" + quote(ROLE) + ",\"tracer_id\":" + quote(TRACER_ID)
                    + ",\"runtime_version\":" + quote(RUNTIME_VERSION) + ",\"plan_hash\":" + quote(PLAN_HASH) + "}");
        }

        void line(String text) {
            byte[] b = (text + "\n").getBytes(StandardCharsets.UTF_8);
            try {
                os.write(b);
                os.flush();
            } catch (IOException e) {
                throw new IllegalStateException("cannot write the trace file: " + e, e);
            }
            digest.update(b);
            lines++;
        }

        void end(int status) {
            String body = "{\"t\":\"end\",\"exit_status\":" + status + ",\"lines\":" + lines + ",\"digest\":\""
                    + hex(digest.digest()) + "\"}\n";
            try {
                os.write(body.getBytes(StandardCharsets.UTF_8));
                os.flush();
                os.close();
            } catch (IOException e) {
                throw new IllegalStateException("cannot finish the trace file: " + e, e);
            }
        }
    }

    // ---- test table: C\t<top class>\t<file>  and  M\t<top class>\t<method>\t<req>\t<mcdc>\t<marker>\t<sentinel>
    private static void loadTestMeta(String path) throws IOException {
        if (path == null || path.isEmpty()) {
            return;
        }
        for (String row : new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8).split("\n")) {
            String[] f = row.split("\t", -1);
            if (f.length == 3 && f[0].equals("C")) {
                CLASS_FILE.put(f[1], f[2]);
            } else if (f.length == 7 && f[0].equals("M")) {
                TEST_META.put(f[1] + "#" + f[2], new String[] {f[3], f[4], f[5], f[6]});
            }
        }
    }

    /** A list of strings separated by the unit separator (0x1f), as a JSON array. */
    private static String strings(String joined) {
        if (joined.isEmpty()) {
            return "[]";
        }
        StringBuilder sb = new StringBuilder("[");
        String[] parts = joined.split("\u001f", -1);
        for (int i = 0; i < parts.length; i++) {
            sb.append(i == 0 ? "" : ",").append(quote(parts[i]));
        }
        return sb.append(']').toString();
    }

    // ---- digests and JSON (the plan is verified against the hash the runner computed) ----
    private static String runtimeVersion(Path dir) throws Exception {
        MessageDigest h = MessageDigest.getInstance("SHA-256");
        for (String name : RUNTIME_FILES) {
            h.update(name.getBytes(StandardCharsets.UTF_8));
            h.update((byte) 0);
            h.update(Files.readAllBytes(dir.resolve(name)));
            h.update((byte) 0);
        }
        return hex(h.digest());
    }

    private static String sha256Hex(byte[] data) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
        }
        return sb.toString();
    }

    /** JSON string as Python's json.dumps(ensure_ascii=True) writes it. */
    static String quote(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                case '\b':
                    sb.append("\\b");
                    break;
                case '\f':
                    sb.append("\\f");
                    break;
                default:
                    if (c < ' ' || c > '~') {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.append('"').toString();
    }

    /** json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True). */
    private static String canonical(Object o) {
        StringBuilder sb = new StringBuilder();
        canonical(o, sb);
        return sb.toString();
    }

    private static void canonical(Object o, StringBuilder sb) {
        if (o == null) {
            sb.append("null");
        } else if (o instanceof String) {
            sb.append(quote((String) o));
        } else if (o instanceof Map) {
            TreeMap<String, Object> sorted = new TreeMap<String, Object>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet()) {
                sorted.put((String) e.getKey(), e.getValue());
            }
            sb.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                sb.append(first ? "" : ",").append(quote(e.getKey())).append(':');
                canonical(e.getValue(), sb);
                first = false;
            }
            sb.append('}');
        } else if (o instanceof List) {
            sb.append('[');
            boolean first = true;
            for (Object x : (List<?>) o) {
                sb.append(first ? "" : ",");
                canonical(x, sb);
                first = false;
            }
            sb.append(']');
        } else {
            sb.append(o.toString()); // Long, Boolean
        }
    }

    /** A strict, small JSON reader: objects, arrays, strings, integers, true, false, null. */
    private static final class Json {
        private final String s;
        private int i;

        Json(String s) {
            this.s = s;
        }

        Object parse() {
            Object v = value();
            ws();
            if (i != s.length()) {
                throw new IllegalStateException("trailing data in the plan");
            }
            return v;
        }

        private void ws() {
            while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) {
                i++;
            }
        }

        private Object value() {
            ws();
            char c = s.charAt(i);
            if (c == '{') {
                i++;
                Map<String, Object> m = new HashMap<String, Object>();
                ws();
                if (s.charAt(i) == '}') {
                    i++;
                    return m;
                }
                while (true) {
                    ws();
                    String key = string();
                    ws();
                    expect(':');
                    m.put(key, value());
                    ws();
                    if (s.charAt(i) == ',') {
                        i++;
                    } else {
                        expect('}');
                        return m;
                    }
                }
            }
            if (c == '[') {
                i++;
                List<Object> l = new ArrayList<Object>();
                ws();
                if (s.charAt(i) == ']') {
                    i++;
                    return l;
                }
                while (true) {
                    l.add(value());
                    ws();
                    if (s.charAt(i) == ',') {
                        i++;
                    } else {
                        expect(']');
                        return l;
                    }
                }
            }
            if (c == '"') {
                return string();
            }
            if (s.startsWith("true", i)) {
                i += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", i)) {
                i += 5;
                return Boolean.FALSE;
            }
            if (s.startsWith("null", i)) {
                i += 4;
                return null;
            }
            int start = i;
            if (c == '-') {
                i++;
            }
            while (i < s.length() && Character.isDigit(s.charAt(i))) {
                i++;
            }
            if (i == start || (i < s.length() && ".eE".indexOf(s.charAt(i)) >= 0)) {
                throw new IllegalStateException("the plan holds a value this reader does not accept");
            }
            return Long.valueOf(s.substring(start, i));
        }

        private void expect(char c) {
            if (s.charAt(i) != c) {
                throw new IllegalStateException("malformed plan: expected " + c);
            }
            i++;
        }

        private String string() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (true) {
                char c = s.charAt(i++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c != '\\') {
                    sb.append(c);
                    continue;
                }
                char e = s.charAt(i++);
                switch (e) {
                    case 'n':
                        sb.append('\n');
                        break;
                    case 'r':
                        sb.append('\r');
                        break;
                    case 't':
                        sb.append('\t');
                        break;
                    case 'b':
                        sb.append('\b');
                        break;
                    case 'f':
                        sb.append('\f');
                        break;
                    case 'u':
                        sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        i += 4;
                        break;
                    default:
                        sb.append(e); // \" \\ \/
                }
            }
        }
    }
}
