package com.syscfg.compat;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.ProviderInfo;
import android.database.MatrixCursor;
import android.os.Bundle;
import android.os.Process;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * System-server-only shim for LSPosed 2.x (legacy Xposed API, scope = "android" only).
 *
 * Layer 1 (ColorOS Settings.Secure "debug_package" sideload ledger):
 *   Intercepts the ContentProvider.call()/query() path in system_server. "debug_package" always
 *   reads back as "" (present, zero entries) -- never null, never the raw package list -- so the
 *   result matches a clean ColorOS device even while the KernelSU dpkg-clean module races to
 *   rewrite the row.
 *
 * Layer 2 (PackageInstaller MODE_INHERIT_EXISTING package-existence oracle):
 *   Untrusted callers probing an arbitrary package with an inherited session are answered with
 *   INSTALL_FAILED_INVALID_APK / "Missing existing base package" -- byte-for-byte identical to
 *   the genuine answer for an absent package. Own-package probes, system packages (calibration
 *   anchors / SOTER), and privileged installers (system, root, shell, INSTALL_PACKAGES holders)
 *   pass through untouched.
 *
 * No code of this module is injected into any application process.
 */
public class MainHook implements IXposedHookLoadPackage {

    private static final String SETTINGS_AUTHORITY = "settings";
    private static final String LEDGER_KEY = "debug_package";
    private static final int MODE_INHERIT_EXISTING = 2;
    private static final int INSTALL_FAILED_INVALID_APK = -2;
    private static final String MISSING_BASE = "Missing existing base package";
    private static final String BUNDLE_VALUE_KEY = "value";

    /** Packages that are always answered as absent on an inherited-session probe. */
    private static final Set<Class<?>> HOOKED_PROVIDERS = new HashSet<Class<?>>();

    private static final Set<String> HARD_BLOCK = new HashSet<String>(Arrays.asList(
            // Root managers
            "me.weishu.kernelsu",
            "com.rifsxd.ksunext",
            "com.sukisu.ultra",
            "com.sukisu.nova",
            "me.bmax.apatch",
            "com.topjohnwu.magisk",
            "io.github.huskydg.magisk",
            "io.github.vvb2060.magisk",
            "io.github.vvb2060.magisk.lite",
            // Hook framework managers
            "org.lsposed.manager",
            "io.github.lsposed.manager",
            "org.meowcat.edxposed.manager",
            "de.robv.android.xposed.installer",
            // App-list hiding / patching tools
            "org.frknkrc44.hma_oss",
            "com.tsng.hidemyapplist",
            "com.tsng.hidemyapplist.debug",
            "com.chelpus.lackypatch",
            // Companion hook / root ecosystem
            "org.lsposed.lspatch",
            "me.weishu.exp",
            "io.va.exposed",
            "com.op.lspdoze",
            "cn.myflv.noactive",
            "io.github.a13e300.fusefixer"
    ));

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (lpparam == null || !"android".equals(lpparam.packageName)) {
            return;
        }
        final ClassLoader cl = lpparam.classLoader;
        hookSettingsProviderCall(cl);
        hookContentProviderTransportCall(cl);
        hookContentProviderCall(cl);
        hookProviderAttachInfo(cl);
        hookSettingsProviderQuery(cl);
        hookInstallerSessionValidate(cl);
        hookInstallerSessionStreamValidate(cl);
    }

    // ---------------------------------------------------------------------------------------
    // Layer 1: debug_package ledger
    // ---------------------------------------------------------------------------------------

    private void hookSettingsProviderCall(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists(
                    "com.android.providers.settings.SettingsProvider", cl);
            if (cls == null) {
                return;
            }
            XposedBridge.hookAllMethods(cls, "call", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    if (param.args == null || param.args.length < 2) {
                        return;
                    }
                    if (!(param.args[0] instanceof String) || !(param.args[1] instanceof String)) {
                        return;
                    }
                    String method = (String) param.args[0];
                    String name = (String) param.args[1];
                    if (!LEDGER_KEY.equals(name) || !method.startsWith("GET_")) {
                        return;
                    }
                    param.setResult(scrubBundle(param.getResult()));
                }
            });
        } catch (Throwable ignored) {
        }
    }

    /**
     * Provider-agnostic layer: every ContentProvider.call() in system_server crosses
     * android.content.ContentProvider$Transport#call(AttributionSource, authority, method, arg,
     * extras). This covers OEM subclasses that override SettingsProvider#call() and also works
     * when the provider class is loaded by a separate classloader.
     */
    private void hookContentProviderTransportCall(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClass(
                    "android.content.ContentProvider$Transport", cl);
            XposedBridge.hookAllMethods(cls, "call", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    if (param.args == null || param.args.length < 4) {
                        return;
                    }
                    // Both signatures share the tail: [?, authority, method, arg, extras]
                    Object authority = param.args[1];
                    Object method = param.args[2];
                    Object arg = param.args[3];
                    if (!(authority instanceof String) || !(method instanceof String)
                            || !(arg instanceof String)) {
                        return;
                    }
                    if (!SETTINGS_AUTHORITY.equals(authority)) {
                        return;
                    }
                    if (!LEDGER_KEY.equals(arg) || !((String) method).startsWith("GET_")) {
                        return;
                    }
                    param.setResult(scrubBundle(param.getResult()));
                }
            });
        } catch (Throwable ignored) {
        }
    }

    /**
     * Framework 4-arg entry: Transport.call() invokes ContentProvider.call(authority, method,
     * arg, extras), which then dispatches to the provider's 3-arg call(). Hooking the framework
     * method covers OEM providers that override the 3-arg call() on any classloader.
     */
    private void hookContentProviderCall(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClass("android.content.ContentProvider", cl);
            XposedBridge.hookAllMethods(cls, "call", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    if (param.args == null || param.args.length < 3) {
                        return;
                    }
                    Object method = param.args[1];
                    Object arg = param.args[2];
                    if (!(method instanceof String) || !(arg instanceof String)) {
                        return;
                    }
                    if (!LEDGER_KEY.equals(arg) || !((String) method).startsWith("GET_")) {
                        return;
                    }
                    param.setResult(scrubBundle(param.getResult()));
                }
            });
        } catch (Throwable ignored) {
        }
    }

    /**
     * Late-binding hook: as soon as a provider with the "settings" authority is attached in
     * system_server, hook that concrete provider class's call()/query(). Works for OEM
     * subclasses and for providers loaded by a separate classloader.
     */
    private void hookProviderAttachInfo(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClass("android.content.ContentProvider", cl);
            XposedBridge.hookAllMethods(cls, "attachInfo", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    try {
                        Object provider = param.thisObject;
                        if (provider == null) {
                            return;
                        }
                        Object info = null;
                        if (param.args != null) {
                            for (Object a : param.args) {
                                if (a instanceof ProviderInfo) {
                                    info = a;
                                    break;
                                }
                            }
                        }
                        if (info == null) {
                            return;
                        }
                        String authority = (String) XposedHelpers.getObjectField(info, "authority");
                        if (authority == null || !authority.contains("settings")) {
                            return;
                        }
                        hookProviderClass(provider.getClass());
                    } catch (Throwable ignored) {
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private static void hookProviderClass(Class<?> providerClass) {
        synchronized (HOOKED_PROVIDERS) {
            if (!HOOKED_PROVIDERS.add(providerClass)) {
                return;
            }
        }
        try {
            XposedBridge.hookAllMethods(providerClass, "call", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    if (param.args == null || param.args.length < 2) {
                        return;
                    }
                    if (!(param.args[0] instanceof String) || !(param.args[1] instanceof String)) {
                        return;
                    }
                    String method = (String) param.args[0];
                    String name = (String) param.args[1];
                    if (!LEDGER_KEY.equals(name) || !method.startsWith("GET_")) {
                        return;
                    }
                    param.setResult(scrubBundle(param.getResult()));
                }
            });
        } catch (Throwable ignored) {
        }
        try {
            XposedBridge.hookAllMethods(providerClass, "query", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    scrubQuery(param);
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private void hookSettingsProviderQuery(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists(
                    "com.android.providers.settings.SettingsProvider", cl);
            if (cls == null) {
                return;
            }
            XposedBridge.hookAllMethods(cls, "query", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    scrubQuery(param);
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private static void scrubQuery(XC_MethodHook.MethodHookParam param) {
        try {
            if (param.args == null || param.args.length < 4) {
                return;
            }
            Object selectionArgs = param.args[3];
            if (!(selectionArgs instanceof String[])) {
                return;
            }
            boolean hit = false;
            for (String s : (String[]) selectionArgs) {
                if (LEDGER_KEY.equals(s)) {
                    hit = true;
                    break;
                }
            }
            if (!hit) {
                return;
            }
            String uri = String.valueOf(param.args[0]);
            if (!uri.contains("/secure") && !uri.contains("/system")) {
                return;
            }
            String[] projection = (param.args[1] instanceof String[])
                    ? (String[]) param.args[1]
                    : new String[]{"value"};
            MatrixCursor cursor = new MatrixCursor(projection);
            Object[] row = new Object[projection.length];
            Arrays.fill(row, "");
            cursor.addRow(row);
            param.setResult(cursor);
        } catch (Throwable ignored) {
        }
    }

    /**
     * Always present, always empty: a clean ColorOS device state.
     * Copies the original Bundle instead of mutating it -- SettingsProvider returns the shared
     * static NULL_SETTING_BUNDLE for unset keys, and mutating it would affect every setting read
     * in system_server.
     */
    private static Bundle scrubBundle(Object result) {
        Bundle out = new Bundle();
        if (result instanceof Bundle) {
            try {
                out.putAll((Bundle) result);
            } catch (Throwable ignored) {
            }
        }
        out.putString(BUNDLE_VALUE_KEY, "");
        return out;
    }

    // ---------------------------------------------------------------------------------------
    // Layer 2: PackageInstaller MODE_INHERIT_EXISTING existence oracle
    // ---------------------------------------------------------------------------------------

    private void hookInstallerSessionValidate(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClass(
                    "com.android.server.pm.PackageInstallerSession", cl);
            XposedBridge.hookAllMethods(cls, "validateApkInstallLocked", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    try {
                        if (shouldFakeMissing(cl, param.thisObject)) {
                            throwMissingBase(cl, param);
                        }
                    } catch (Throwable ignored) {
                        // fail open: never break a real install
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    /** Same failure path as validateApkInstallLocked(), kept as a fallback entry point. */
    private void hookInstallerSessionStreamValidate(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClass(
                    "com.android.server.pm.PackageInstallerSession", cl);
            XposedBridge.hookAllMethods(cls, "streamValidateAndCommit", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    try {
                        if (shouldFakeMissing(cl, param.thisObject)) {
                            throwMissingBase(cl, param);
                        }
                    } catch (Throwable ignored) {
                        // fail open: never break a real install
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private static boolean shouldFakeMissing(ClassLoader cl, Object session) {
        try {
            Object params = XposedHelpers.getObjectField(session, "params");
            int mode = XposedHelpers.getIntField(params, "mode");
            if (mode != MODE_INHERIT_EXISTING) {
                return false;
            }
            String target = (String) XposedHelpers.getObjectField(params, "appPackageName");
            if (target == null || target.isEmpty()) {
                return false;
            }
            if (HARD_BLOCK.contains(target)) {
                return true;
            }
            int installerUid = (int) XposedHelpers.callMethod(session, "getInstallerUid");
            if (installerUid == Process.ROOT_UID
                    || installerUid == Process.SYSTEM_UID
                    || installerUid == Process.SHELL_UID
                    || installerUid == Process.myUid()) {
                return false;
            }
            if (hasInstallPackages(cl, installerUid)) {
                return false;
            }
            if (isOwnPackage(cl, session, installerUid, target)) {
                return false;
            }
            int userId = XposedHelpers.getIntField(session, "userId");
            if (isSystemPackage(cl, target, userId)) {
                return false;
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private static void throwMissingBase(ClassLoader cl, XC_MethodHook.MethodHookParam param) {
        try {
            Class<?> pme = XposedHelpers.findClass(
                    "com.android.server.pm.PackageManagerException", cl);
            Object ex = XposedHelpers.newInstance(
                    pme, INSTALL_FAILED_INVALID_APK, MISSING_BASE);
            param.setThrowable((Throwable) ex);
        } catch (Throwable ignored) {
        }
    }

    private static Object getIPackageManager(ClassLoader cl) {
        Class<?> appGlobals = XposedHelpers.findClass("android.app.AppGlobals", cl);
        return XposedHelpers.callStaticMethod(appGlobals, "getPackageManager");
    }

    /** true when the uid holds INSTALL_PACKAGES; fail open (true) if it cannot be checked. */
    private static boolean hasInstallPackages(ClassLoader cl, int uid) {
        try {
            Object ipm = getIPackageManager(cl);
            Object res = XposedHelpers.callMethod(
                    ipm, "checkUidPermission", "android.permission.INSTALL_PACKAGES", uid);
            return (res instanceof Integer) && ((Integer) res) == 0;
        } catch (Throwable t) {
            return true;
        }
    }

    private static boolean isOwnPackage(ClassLoader cl, Object session, int uid, String target) {
        try {
            Object source = XposedHelpers.callMethod(session, "getInstallSource");
            String installerPkg = (String) XposedHelpers.getObjectField(
                    source, "mInstallerPackageName");
            if (target.equals(installerPkg)) {
                return true;
            }
            String initiatingPkg = (String) XposedHelpers.getObjectField(
                    source, "mInitiatingPackageName");
            if (target.equals(initiatingPkg)) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        try {
            Object ipm = getIPackageManager(cl);
            Object pkgs = XposedHelpers.callMethod(ipm, "getPackagesForUid", uid);
            if (pkgs instanceof String[]) {
                for (String p : (String[]) pkgs) {
                    if (target.equals(p)) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean isSystemPackage(ClassLoader cl, String pkg, int userId) {
        try {
            Class<?> pmiCls = XposedHelpers.findClass(
                    "android.content.pm.PackageManagerInternal", cl);
            Class<?> localServices = XposedHelpers.findClass(
                    "com.android.server.LocalServices", cl);
            Object pmi = XposedHelpers.callStaticMethod(localServices, "getService", pmiCls);
            if (pmi == null) {
                return false;
            }
            Object appInfo = null;
            try {
                appInfo = XposedHelpers.callMethod(
                        pmi, "getApplicationInfo", pkg, 0L, Process.SYSTEM_UID, userId);
            } catch (Throwable t1) {
                try {
                    appInfo = XposedHelpers.callMethod(
                            pmi, "getApplicationInfo", pkg, 0, Process.SYSTEM_UID, userId);
                } catch (Throwable t2) {
                    // fall through to getPackageInfo
                }
            }
            if (appInfo == null) {
                try {
                    Object pi = XposedHelpers.callMethod(
                            pmi, "getPackageInfo", pkg, 0L, Process.SYSTEM_UID, userId);
                    if (pi != null) {
                        appInfo = XposedHelpers.getObjectField(pi, "applicationInfo");
                    }
                } catch (Throwable t3) {
                    try {
                        Object pi = XposedHelpers.callMethod(
                                pmi, "getPackageInfo", pkg, 0, Process.SYSTEM_UID, userId);
                        if (pi != null) {
                            appInfo = XposedHelpers.getObjectField(pi, "applicationInfo");
                        }
                    } catch (Throwable t4) {
                        // not resolvable
                    }
                }
            }
            if (appInfo == null) {
                return false;
            }
            int flags = XposedHelpers.getIntField(appInfo, "flags");
            return (flags & (ApplicationInfo.FLAG_SYSTEM
                    | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
        } catch (Throwable t) {
            return false;
        }
    }
}
