# KSU SELinux Oracle Filter（`ksu_sf_core`）

面向官方 KernelSU 的 **SELinux 动态差异过滤内核模块（LKM）+ 用户态策略差异引擎**。

- 作者：`shibosuya`
- 最新版本：**v2.1.17**
- 支持环境：官方 KernelSU 及衍生分支（如 FinaSU），Android 12 ~ 17 全系列 GKI KMI 自动匹配（arm64-v8a）
  - 9 个 KMI：`android12-5.10` / `android13-5.10` / `android13-5.15` / `android14-5.15` / `android14-6.1` / `android15-6.6` / `android16-6.12` / `android17-6.18-kg5` / `android17-6.18-kg6`

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `ksu-selinux-filter/src/sf_core.c` | 内核模块源码：kprobe/kretprobe 14 路无锁探针（10 基础 + 4 反检测，ID 64-69） |
| `ksu-selinux-filter/tools/sepolicy_diff.c` | 用户态策略差异引擎源码（freestanding arm64 静态，编译为 `bin/sepolicy-diff`） |
| `ksu-selinux-filter/module/` | KernelSU 模块脚本：`module.prop` / `customize.sh` / `post-fs-data.sh` / `service.sh` / `action.sh` / `uninstall.sh` |
| `ksu-selinux-filter/README.md` | 完整文档（特性说明、编译、安装、逐版本变更） |

## 一句话说明

开机自动对比出厂二进制策略与内核实时策略，把「新增自定义类型 / 新增脏权限边」动态注入内核模块；
14 路无锁原生透传探针只对普通应用 UID 生效（`uid % 100000 >= 10000`），对 root 与系统守护进程零影响。
支持 KernelSU Manager Action 一键热开关、按 `uname -r` 自动匹配 9 个 GKI KMI。

## 安装

在 KernelSU / FinaSU 管理器中刷入 Release 的 `ksu-selinux-filter-v2.1.17-universal.zip`，重启生效。

- 最新 Release: <https://github.com/shibosuya/shibosuya/releases/tag/v2.1.17>
- 完整文档: [`ksu-selinux-filter/README.md`](ksu-selinux-filter/README.md)
- 协议: GPL-2.0（`ksu-selinux-filter/LICENSE`）
