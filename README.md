# SysCfgCompat v1.2 — 双通道侧载审计阻断模块（LSPosed，仅系统框架作用域）

针对 Honeypot Detector v2.6.0 `B16 pkg_installer_oracle` 的两个通道，在 system_server 内做等价行为替换，不注入任何应用进程。

## 适配环境（来自 SukiSU Nova bugreport 2026-12-30）

| 项 | 值 |
| :--- | :--- |
| 设备 / 系统 | OnePlus PYB110，Android 16 (SDK 36)，ColorOS 17.0.0.104，安全补丁 2025-12-01 |
| Root | KernelSU 35207（SukiSU Nova，LKM） |
| Zygisk | Zygisk Next 1.5.4（`zygisk_running=true`） |
| 框架 | LSPosed v2.2.3 (7993)，支持 Classic Xposed API + libxposed 101/102；本模块走 legacy API 93 |
| 已有相关模块 | `dpkg-clean` v1.3（debug_package Cleaner，root 轮询清理）、HMA-OSS Zygisk、Shamiko_Service 补全、RCQ 环境 |
| 已装检测类应用 | `com.chunqiuzygiskdetector`（Zygisk 检测器）；本模块不增加任何应用进程注入面 |

> `dpkg-clean` 用 shell 轮询清理 `debug_package`，存在写入→读取的竞态窗口；本模块的 Layer 1 在 provider 层确定性返回空值，与 `dpkg-clean` 并存不冲突。

## 拦截内容

| 通道 | 检测手段 | 模块行为 |
| :--- | :--- | :--- |
| 通道 2 | `Settings.Secure.getString(cr, "debug_package")` 零权限读取 ColorOS 侧载包名账本 | system_server 内 `ContentProvider$Transport.call`（所有 provider 的 call 入口）+ `SettingsProvider.call/query` 拦截：`debug_package` 恒返回 `""`（present、0 条）——即使 `dpkg-clean` 删除了数据库行也返回 `""`，保持报告里干净设备 `dbg(avail=true,total=0)` 的形态 |
| 通道 1 | `PackageInstaller` `MODE_INHERIT_EXISTING` 安装会话探测目标包是否存在（系统服务侧 oracle，绕过 `<queries>`/HMA） | `PackageInstallerSession.validateApkInstallLocked()` 与 `streamValidateAndCommit()` 双入口前置钩子：非特权调用者探测非自身、非系统包时抛出 `PackageManagerException(INSTALL_FAILED_INVALID_APK, "Missing existing base package")`，与包确实不存在时的回调逐字节一致；自身包、系统包（校准锚点 `com.android.settings` / `com.tencent.soter.soterserver`）、系统/root/shell/持有 `INSTALL_PACKAGES` 的安装器原样放行 |

## 隐蔽设计

- 作用域只有 **系统框架 (`android`)**：LSPosed 只向 system_server 注入，检测 App 进程里没有 `liblspd`、没有模块类、没有任何注入痕迹。
- 模块 APK 无 Activity / Service / Receiver / Provider、无权限、无图标、无日志、不写任何文件或 SharedPreferences。
- 返回值与干净设备一致：`debug_package` 可读且为空列表；安装会话失败码 `4:-2:true:false` 与消息与真实缺包完全相同。
- 模块包名 `com.syscfg.compat` 不在检测器任何名单中；可再加入 HMA 隐藏模板（HMA-OSS Zygisk 已在运行）。

## 安装

1. 安装 `SysCfgCompat-1.2.apk`（`adb install -r` 或文件管理器）。
2. 在 LSPosed 管理器中启用「System Config Compatibility」→ 作用域**只勾选「系统框架」**，不要勾选任何应用（尤其不要勾 `com.chunqiuzygiskdetector` 或 Honeypot Detector）。
3. 重启手机。
   > LSPosed 2.x 作用域里请选「系统框架（System Framework，包名 `system`）」，不要选「Android System（`android`）」。
4. 运行 Honeypot Detector，`B16` 应变为 CLEAN，原始证据类似：
   `pi(cal=true,ok,pos=4:-100:false:true,neg=4:-2:true:false,scanned=23/23,sess=29,soter=INSTALLED(4:-100:false:true)) | dbg(avail=true,total=0,t1=0,t2=0,staleT1=0,staleT2=0)`

### 排查 `dbg(avail=false)`

若报告仍是 `avail=false`（键被隐藏/删除），在 root 终端核对：

```sh
su -c '/system/bin/settings get secure debug_package'    # 空行=键存在为空；null=行被删
su -c 'export PATH=/system/bin:$PATH; tail -n 80 $(ls -t /data/adb/lspd/log/modules_*.log | head -1)'
```

> 在 MT 管理器终端里 `su -c 'settings ...'` 报 `command not found`，是因为 root shell 的 PATH 没有 `/system/bin`，写全路径即可。

- HMA-OSS 的「设置模板」若给检测器配了 `debug_package -> null`，请改为空字符串 `""` 或直接删除该条（交给本模块处理）。
- `dpkg-clean` 建议用 `settings put secure debug_package ""` 而不是 delete，保持「键存在、值为空」的干净设备形态。

## 版本变更

- **v1.2**：静态作用域提示改为 `system`（LSPosed 1.9+/2.x 的「系统框架」；`android` 是「Android System」，不会注入 system_server）；`scrubBundle` 改为复制 Bundle，不再原地修改（避免污染 SettingsProvider 的静态 `NULL_SETTING_BUNDLE`）；新增 `ContentProvider.call` 4 参框架钩子与 `ContentProvider.attachInfo` 晚绑定（按 settings authority 钩具体 provider 类），覆盖 OEM 子类与独立 ClassLoader；query 钩子复用统一逻辑。
- **v1.1**：`debug_package` 恒返回 `""`（含 provider 返回 null Bundle 的情况）；query 返回单行空值游标；新增 `streamValidateAndCommit` 兜底钩子；适配 LSPosed 2.2.3 legacy API。
- **v1.0**：初始版本，双通道拦截。

## 重新构建

```bash
cd SysCfgCompat
./build.sh
```

依赖：`/root/build/sdk/platforms/android-34/android.jar`、`/root/build/sdk/build-tools/36.0.0/lib/{d8,apksigner}.jar`、系统 `aapt2`/`zipalign`/`javac`/`keytool`。旧版 Xposed API 仅以 `stubs/` 编译期占位，不打进 APK。

## 代码

- `src/com/syscfg/compat/MainHook.java` — 全部钩子逻辑
- `AndroidManifest.xml` — 仅 `xposedmodule` 元数据与静态作用域 `android`
