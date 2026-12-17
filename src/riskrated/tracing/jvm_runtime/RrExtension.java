// riskrated trace runtime for the JVM (Java and Kotlin), part 2 of 2: the JUnit Jupiter extension that
// tells Rr which test is running and reports each test's outcome per phase.
//
// Standard library and JUnit Jupiter (5.5 or newer) only. Pinned together with Rr.java. It is
// found by Jupiter's extension auto-detection (a ServiceLoader entry the tracer adds to the test
// resources; the tracer turns auto-detection on with a system property), so no test source is
// edited. Without RR_TRACE_MODE in the environment it does nothing.
package rrtrace;

import java.lang.reflect.Method;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.AfterTestExecutionCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.BeforeTestExecutionCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.LifecycleMethodExecutionExceptionHandler;
import org.junit.jupiter.api.extension.TestExecutionExceptionHandler;
import org.junit.jupiter.api.extension.TestWatcher;

public final class RrExtension
        implements BeforeEachCallback,
                BeforeTestExecutionCallback,
                AfterTestExecutionCallback,
                AfterEachCallback,
                TestWatcher,
                TestExecutionExceptionHandler,
                LifecycleMethodExecutionExceptionHandler {

    private static final Pattern METHOD = Pattern.compile("\\[(?:method|test-template):([^\\]]*)\\]");
    private static final Pattern INVOCATION = Pattern.compile("\\[test-template-invocation:(#\\d+)\\]");

    private static final class Run {
        String phase = "setup";
        String failedPhase;
    }

    private final Map<String, Run> runs = new ConcurrentHashMap<String, Run>();

    /** pkg.Class$Nested::method(paramTypes)[::#n]: stable across runs, and enough to select the test again. */
    static String idOf(ExtensionContext ctx) {
        String unique = ctx.getUniqueId();
        Matcher m = METHOD.matcher(unique);
        String method = null;
        while (m.find()) {
            method = m.group(1);
        }
        if (method == null) {
            Optional<Method> real = ctx.getTestMethod();
            method = real.isPresent() ? real.get().getName() + "()" : "?";
        }
        Matcher inv = INVOCATION.matcher(unique);
        String suffix = "";
        while (inv.find()) {
            suffix = "::" + inv.group(1);
        }
        String cls = ctx.getTestClass().isPresent() ? ctx.getTestClass().get().getName() : "?";
        return cls + "::" + method + suffix;
    }

    private static String topClass(ExtensionContext ctx) {
        String cls = ctx.getTestClass().isPresent() ? ctx.getTestClass().get().getName() : "?";
        int nested = cls.indexOf('$');
        return nested < 0 ? cls : cls.substring(0, nested);
    }

    private static String methodName(ExtensionContext ctx) {
        return ctx.getTestMethod().isPresent() ? ctx.getTestMethod().get().getName() : "?";
    }

    private Run run(ExtensionContext ctx) {
        Run r = runs.get(idOf(ctx));
        return r != null ? r : new Run();
    }

    @Override
    public void beforeEach(ExtensionContext ctx) {
        if (Rr.inert()) {
            return;
        }
        String id = idOf(ctx);
        runs.put(id, new Run());
        Rr.testSeen(id, topClass(ctx), methodName(ctx));
        Rr.setTest(id + "@setup");
    }

    @Override
    public void beforeTestExecution(ExtensionContext ctx) {
        if (Rr.inert()) {
            return;
        }
        run(ctx).phase = "call";
        Rr.setTest(idOf(ctx));
    }

    @Override
    public void afterTestExecution(ExtensionContext ctx) {
        if (Rr.inert()) {
            return;
        }
        run(ctx).phase = "teardown";
        Rr.setTest(idOf(ctx) + "@teardown");
    }

    @Override
    public void afterEach(ExtensionContext ctx) {
        if (Rr.inert()) {
            return;
        }
        Rr.setTest(null);
        String id = idOf(ctx);
        Run r = run(ctx);
        if (r.phase.equals("setup")) {
            r.phase = "teardown"; // the test body never started
        }
        Rr.flush(id + "@setup");
        Rr.flush(id);
        Rr.flush(id + "@teardown");
    }

    @Override
    public void handleTestExecutionException(ExtensionContext ctx, Throwable t) throws Throwable {
        if (!Rr.inert()) {
            run(ctx).failedPhase = "call";
        }
        throw t;
    }

    @Override
    public void handleBeforeEachMethodExecutionException(ExtensionContext ctx, Throwable t) throws Throwable {
        if (!Rr.inert()) {
            run(ctx).failedPhase = "setup";
        }
        throw t;
    }

    @Override
    public void handleAfterEachMethodExecutionException(ExtensionContext ctx, Throwable t) throws Throwable {
        if (!Rr.inert()) {
            run(ctx).failedPhase = "teardown";
        }
        throw t;
    }

    @Override
    public void testSuccessful(ExtensionContext ctx) {
        finish(ctx, "passed", "passed", "passed");
    }

    @Override
    public void testAborted(ExtensionContext ctx, Throwable cause) {
        finish(ctx, "skipped", "skipped", "skipped");
    }

    @Override
    public void testDisabled(ExtensionContext ctx, Optional<String> reason) {
        if (Rr.inert()) {
            return;
        }
        Rr.testSeen(idOf(ctx), topClass(ctx), methodName(ctx));
        finish(ctx, "skipped", "skipped", "skipped");
    }

    @Override
    public void testFailed(ExtensionContext ctx, Throwable cause) {
        if (Rr.inert()) {
            return;
        }
        Run r = run(ctx);
        String phase = r.failedPhase != null ? r.failedPhase : r.phase;
        if (phase.equals("setup")) {
            finish(ctx, "failed", "skipped", "skipped");
        } else if (phase.equals("call")) {
            finish(ctx, "passed", "failed", "passed");
        } else {
            finish(ctx, "passed", "passed", "failed");
        }
    }

    private void finish(ExtensionContext ctx, String setup, String call, String teardown) {
        if (Rr.inert()) {
            return;
        }
        String id = idOf(ctx);
        runs.remove(id);
        Rr.result(id, setup, call, teardown);
    }
}
