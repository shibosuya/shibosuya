package de.robv.android.xposed;

/** Compile-time stub for the legacy Xposed API. */
public final class XposedBridge {
    private XposedBridge() {}

    public static int getXposedVersion() { return 93; }

    public static void log(String text) {}
    public static void log(Throwable t) {}

    public static XC_MethodHook.Unhook hookAllMethods(Class<?> hookClass, String methodName,
            XC_MethodHook callback) {
        return new XC_MethodHook.Unhook();
    }
}
