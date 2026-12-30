package de.robv.android.xposed.callbacks;

/** Compile-time stub for the legacy Xposed API. */
public abstract class XC_LoadPackage {
    public static class LoadPackageParam {
        public String packageName;
        public String processName;
        public ClassLoader classLoader;
        public android.content.pm.ApplicationInfo appInfo;
        public boolean isFirstApplication;
        public LoadPackageParam() {}
    }
}
