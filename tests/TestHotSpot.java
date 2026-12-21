// SPDX-License-Identifier: GPL-2.0-only
import java.lang.management.ManagementFactory;
import javax.management.ObjectName;

public final class TestHotSpot {
    private static native int capture(int doCapture);
    private static volatile boolean sample;
    private static volatile long sink;
    private static volatile int status = 1;

    static long hot(int depth, long x) {
        if (depth != 0)
            return x ^ hot(depth - 1, x * 31 + depth);
        status = capture(sample ? 1 : 0);
        return x + 1;
    }

    public static void main(String[] args) throws Exception {
        System.loadLibrary("cuwtest");
        for (int i = 0; i < 20000; ++i)
            sink += hot(12, i);
        // Ask HotSpot for its own native method map after compilation.
        var mbeans = ManagementFactory.getPlatformMBeanServer();
        var cmd = new ObjectName("com.sun.management:type=DiagnosticCommand");
        mbeans.invoke(cmd, "compilerPerfmap", new Object[0], new String[0]);
        sample = true;
        sink += hot(12, sink);
        System.exit(status);
    }
}
