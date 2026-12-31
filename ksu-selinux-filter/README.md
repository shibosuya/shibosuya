# KSU SELinux Oracle Filter (`ksu_sf_core`)

- **作者 / Author**: `shibosuya`
- **版本 / Version**: `v2.1.17` (`versionCode=2117`)
- **适用环境**: 官方 KernelSU 及衍生分支（如 FinaSU），支持 Android 12~17 全系列 GKI KMI 自动匹配加载（arm64-v8a）

## 模块简介

面向官方 KernelSU 的**无锁原生透传 + 动态策略差异驱动** SELinux 过滤模块，以独立内核模块（LKM）+ 9 KB 静态差异引擎形式运行，无需人工预设黑名单，支持随时安装、卸载及 KernelSU Manager Action 一键热开关：

1. **零预设自动策略差异引擎（`bin/sepolicy-diff`，v2.0.0 新增，v2.0.3 加固）**：
   - 开机 `post-fs-data.sh` 与 `service.sh` 阶段自动对比系统只读分区出厂二进制策略（`/{odm,vendor,system,system_ext,product}/etc/selinux/precompiled_sepolicy` 及 `/sepolicy`，无则自动回退扫描 `/data/adb/modules/*/sepolicy.rule` 并保底保留 `system_server execmem` 脏边遮罩）与内核实时 `/sys/fs/selinux/policy`；
   - `service.sh` 在 `late_start` 立即同步后，后台等待 `sys.boot_completed=1` 并延迟二次复扫（+3s / +10s 后自然退出，无常驻进程），兜住晚注入策略的 Zygisk / LSPosed 模块；
   - **自动提取全部新增自定义类型**（`T_live - T_stock`）：使用 `CLEAR_ALL` 精确差异模式，仅屏蔽确实不存在于出厂策略的新增类型（无论 KernelSU、Magisk、APatch、任意 LSPosed / Zygisk / 第三方魔改模块），保留 OEM 原厂自带类型（如部分 ROM 出厂内置的 `su`），避免误返 `-EINVAL` 触发检测器 oracle 不可信判定（`ACCESS_UNAVAILABLE`），同时仍通过脏边规则过滤针对原生类型的全部新增权限（如 `zygote -> su`）；
   - **自动提取全部原生类型间新增脏规则**（`AVTAB_live - AVTAB_stock` + `type_attr_map` 等效展开）：支持 ver 20~34（含 ver 33 压缩 filename_trans），自动展开通过 attribute 或 `typeattribute` 授权的新增权限位并消除原厂属性授权导致的误报，内核规则表扩容至 256 类型 / 512 边，且关键检测域（`system_server`、`zygote`、`shell`、`su` 等）优先排序防止被截断；
   - 通过 root 只读/只写接口 `/sys/module/sf_core/parameters/rules`（`0600`）双缓冲原子切换进内核，热路径 100% 无锁零等待，支持随时在线重算同步而无需卸载 `.ko`。
2. **14 路无锁原生透传探针（10 路基础 + 4 路反检测，仅对普通应用 UID `uid % 100000 >= 10000` 生效）**：
   - `sel_write_context` / `sel_write_create` / `sel_write_relabel` / `sel_write_user` / `sel_write_member`：原地等长替换动态类型表中的所有新增类型并交由原生内核返回 `-EINVAL`；
   - `sel_write_access`（`kretprobe`）：入口净化新增类型，返回时按动态脏边表清除新增权限位，并将 App 可见的 `avd.seqno` 同步归一化为 `1`；
   - `selinux_setprocattr`（覆盖 `/proc/self/attr/{current,exec,fscreate,sockcreate,keycreate}`）；
   - `selinux_inode_setxattr`（校验 `name == "security.selinux"`，自动兼容 Linux 5.10 与 5.15+ 的参数偏移）；
   - `selinux_setselfattr`（覆盖 Linux 6.8+ 的 `lsm_set_self_attr` 系统调用）；
   - `sel_read_handle_status` + `sel_mmap_handle_status`（无状态 kprobe 对）：完全放行原生 `sel_open_handle_status`（保留原生 `status_lock`、`wchan` 与全部原生 `read`/`mmap` ABI 校验），在每次 read/mmap 进入时把 `filp->private_data` 指向预分配的只读初始状态页（按内核版本精确对齐原厂值：Linux `< 6.10` 为 `sequence=0, policyload=0`，Linux `>= 6.10` 为 `sequence=4, policyload=1`，其余 `version=1, enforcing=1, deny_unknown=1`），完全不动内核全局状态、对 root 与系统守护进程零影响。
   - **反检测探针（IDs 64-69，v2.1.5 新增）**：`sel_write_access` 入口追加**跨进程域探测拦截**（ID 64：App UID 探测 `system_server`/`zygote`/`su` 等 20 个敏感域时目标改写为伪不存在类型，avc 查询返回 `-EINVAL`，与"类型不存在"不可区分）；`kgsl_ioctl`（`kretprobe`，ID 65：KGSL 属性 ioctl `0x81/0x83/0x84` 的 GPU 槽位计数/对象信息/中断计数对 App 清零）；`show_map_vma`（`kretprobe`，ID 66：App 读取 `/proc/PID/maps` 时匿名可执行段 `r-xp`/`rwxp` 降为 `r--p`/`rw-p`）；`proc_tgid_io_accounting`（`kretprobe`，ID 67/69：App 读取 zygote 族 `/proc/PID/io` 时 `read_bytes`/`write_bytes` 数字清零）；`proc_pid_smaps_show`（`kretprobe`，ID 69：`smaps` 中 Scudo 区域名左移改写为 `malloc` 形态，抹除分配器篡改残渣）；`oem_worker` 家族（ID 68：oem_worker/oem_worker_exec/oem_worker_prop/oem_worker_service/oem_service/oem_prop/oem_fsck 七个私有域名加入探测拦截名单与兜底净化表，防硬格机残留域对 App 可见）。五项全部仅对 App UID 生效、root/系统进程零影响，探针注册失败自动降级为被动模式不致命。
3. **自动解除冲突**：针对内置 PR#4094 `selinux_hide` 的衍生版（如 FinaSU），启动与 Action 加载前自动执行 `/data/adb/ksud feature set 4 0` 关闭冲突特性；纯官方版本自动忽略。
4. **多 GKI KMI 自动匹配**：按 `uname -r` 自动匹配 `ko/<kmi>.ko`（支持 `android12-5.10` 至 `android17-6.18-kg6` 共 9 个 KMI），优先使用 `ksud insmod` 自动适配小版本 `vermagic`。
5. **反检测特性热开关（IDs 64-69）**：`/sys/module/sf_core/parameters/features`（`0600`）接受十六进制位掩码 `1=proc_domain_guard(64) 2=kgsl_slot_hide(65) 4=anon_maps_hide(66) 8=zygote_acct_clean(67/69) 16=oem_worker_invisible(68)`，默认 `0x1d`（KGSL ID 65 默认关，其余四位开），可单独关闭某项排查误报；`cat` 读取当前值。

## 全系列 GKI 一键云编译（GitHub Actions）

仓库根 `.github/workflows/build-sf-core.yml` 内置 9 个 KMI 的矩阵构建，直接复用 KernelSU 官方同款 `ghcr.io/ylarod/ddk-min` 轻量容器矩阵：

## 本地单版本编译

- 标准 GKI 内核目录编译：`make -C src KDIR=<kernel_build_dir> CC=clang`
- 静态差异工具编译：`clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -static -Os -ffreestanding -fno-builtin -fno-stack-protector tools/sepolicy_diff.c -o module/bin/sepolicy-diff`
- Android 17 GKI `6.18.21`（KG5）零头文件快速编译：`./build_gki618.sh`

## 安装与使用

- **安装**：在 KernelSU / FinaSU 管理器中直接刷入 `ksu-selinux-filter-v2.1.14-universal.zip`，重启生效，或点击模块卡片 **Action** 即时热加载并同步策略差异。
- **热开关**：点击 **Action** 在「热卸载 / 热加载并同步」间切换，模块描述栏实时显示匹配的 KMI 及生效的动态规则数量（`types=N edges=M`）。
- **查看当前动态规则（root）**：`cat /sys/module/sf_core/parameters/rules`
- **反检测特性开关（root）**：`cat /sys/module/sf_core/parameters/features`（读取）；`echo 0x1f > /sys/module/sf_core/parameters/features`（写入，十六进制位掩码：`1`=proc_domain_guard、`2`=kgsl_slot_hide、`4`=anon_maps_hide、`8`=zygote_acct_clean、`16`=oem_worker_invisible(68)，默认 `0x1d`（KGSL 关，全开为 `0x1f`），可单项关闭排查误报）
- **手动在线重同步规则（root）**：`/data/adb/modules/ksu_sf_core/bin/sepolicy-diff --apply /sys/module/sf_core/parameters/rules`
- **只读自检（root）**：`/data/adb/modules/ksu_sf_core/bin/sepolicy-diff --stats`（打印 stock/live 策略版本、类型数、avtab 条目等结构计数）
- **卸载**：在管理器点击卸载，`uninstall.sh` 自动执行 `rmmod sf_core` 清理钩子。

## 致谢与协议

- **上游基线**：[wqhlgr888/ksu-selinux-filter](https://github.com/wqhlgr888/ksu-selinux-filter)（v2.0.4：零预设动态策略差异引擎 + 10 路无锁原生透传探针）。
- 本项目 = 上游基线 + shibosuya 的 `ksu_sf_core`（v2.1.5：+4 路反检测探针，共 14 路，ID 64-69）合并后进行重构优化、增强隐蔽性（v2.1.6 → v2.1.17）。
- 感谢 [Lun-OS](https://github.com/Lun-OS) 的启发与相关工作支持。
- 多版本 GKI 云编译环境基于 [Ylarod/ddk](https://github.com/Ylarod/ddk)（`ghcr.io/ylarod/ddk-min`）。
- 本项目采用 [GPL-2.0](LICENSE) 开源协议。

## v2.1.17 变更

- `sepolicy-diff`：`xalloc` 失败前先向 stderr 打印原因（arena mmap 失败 / 96 MB arena 耗尽），不再无声退出。
- `sepolicy-diff`：`str_ht_put` / `av_ht_or` 表满时计数（`g_str_drop` / `g_av_drop`），退出时在 stderr 报告，不再静默丢键。
- `sepolicy-diff`：新增 `--stats` 只读自检（`sepolicy-diff --stats [stock live]`），输出两份策略的 ver / max_type / max_class / av_nel / ocon_num / type_attr / t2a_total，用于确认包与策略解析是否正常。
- `sf_core`：`sp_self_pre` 增加指针/尺寸守卫（非空、8 字节对齐、`0x20 < size <= 65536`）；`streq_sec_selinux` 增加低地址拒绝。
- `sf_core`：`MODULE_INFO(build_rev, "v2.1.17")`，`modinfo sf_core` 可确认重编版本。

## v2.1.16 变更

- **修 `avd.seqno` 归一化定位错位**（P1，v2.1.8 引入）：内核 `sel_write_access` 输出为 `"%x %x %x %x %u %x"` 六字段（allowed、0xffffffff、auditallow、auditdeny、seqno、flags），seqno 是**第 5 个字段**，边界是第 4/5 个空格。v2.1.8 误改为 3/4（改写的是 auditdeny），本版恢复上游原版的 `spaces==4/5`。
- `sf_io_scrub` 标签扫描边界 `i+8 < count` → `i+22 < count`（最长标签 `cancelled_write_bytes:` 22 字节）。
- `sf_features_set` 写入超出 `0x1f` 的位时打 rate-limited 告警（不再静默截断），日志值改用截断后的实际值。
- `.rules.lock` 加 stale 兜底：15s 超时后若 lock 目录龄 ≥30s 则清除重试一次，仍失败打日志退出（不再静默跳过 apply）。
- `parse_post_avtab_type_attr_map`：ver 上限 34 → 36（接纳新 policy 版本尝试），`r.p != r.len` 与 ver 过界时输出 stderr 原因（不再静默放弃属性展开）。
- `tools/sepolicy_diff.c` 头注释旧模块名 `selinux_filter.ko` → `sf_core.ko`。

## v2.1.15 变更

- **修 xperms 判定掩码**（P0）：`AVTAB_XPERMS` = `AVTAB_XPERMS_ALLOWED|AVTAB_XPERMS_AUDITALLOW|AVTAB_XPERMS_DONTAUDIT` = `0x0100|0x0200|0x0400` = **`0x0700`**（Linux avtab.h 原文；`0x8000` 只是 `AVTAB_ENABLED`）。上一版写的 `0xE000` 是错的。
- **修 xperms 跳过长度**（P0）：磁盘上的 xperms 记录 = `u8 specified` + `u8 driver` + `struct extended_perms_data { u32 p[8]; }` = 1 + 1 + 32 = **34 字节**（`avtab_read_item`：next_entry 1B,1B, sizeof(u32)*8）。上一版写 2+256*4=1026 是错的（`extended_perms_data.p` 是 u32[8] 不是 256）。
- 修 `build_gki618.sh` 改名残留：`module/selinux_filter.ko` → `module/sf_core.ko`，并补 `mkdir -p module`。
- 打包补回 `update.json`（在线更新元数据），并带 `src/`、`tools/`、`build_gki618.sh`、`LICENSE` 便于复现。
- 文档：README `versionCode` 对齐、features 权限改 0600、位掩码表补 `16=oem_worker_invisible(68)`。

## v2.1.14 变更

- 删除仓库根误提交的陈旧 `ksu-selinux-filter-v2.1.5-universal.zip`（旧 .ko；被 release 通配符一并挂出，是「.ko hash 未变」误判的来源）。
- workflow 打包产物改到 `dist/`，`upload-artifact` 与 release 附件只取 `dist/` 新包。
- 重写 update.json changelog；版本 v2.1.14 / 2114。

## v2.1.13 变更

- 修 5.10/5.15 编译失败：`copy_to_user_nofault` 是 Linux 5.19+ API（5.10/5.15 无此符号）→ 加 `LINUX_VERSION_CODE >= KERNEL_VERSION(5,19,0)` 版本守卫；`long __nf` 声明前移消 C90 混合声明报错。
- CI 全量重编 9 个 .ko 成功。

## v2.1.12 变更

- xperms 跳过改为定长（当时取 1026 字节，**尺寸错了，2.1.15 已纠正为 34 字节**）。
- 修 workflow 位置：移到仓库根 `.github/workflows/`（GitHub Actions 只认根目录）。
- 去掉 `pr_info_ratelimited` 手写 `\n` 尾。

## v2.1.11 变更

- **修 xperms 变长跳过**（P0）：`r_skip_avtab_item` 不再硬编码跳 34 字节，改为读 `u8 specified + u8 driver + u32 len` 后按 `6 + 4*len` 变长跳过（含 `len > 32` 上限校验）。此前硬编码 34 字节与任何真实 xperms 长度都不匹配，只要策略含一条 allowxperm（ioctl 白名单），avtab 游标即错位、后续规则全部错读。
- **修 `pr_info_ratelimited` 字符串裸换行**（编译错误）：字符串字面量内误嵌字面换行（ISO C 约束违例），会把 STD/CI 路径的 9 个 .ko 编译搞崩；改为单行 `\n` 转义。
- **触发 CI 全量重编 9 个 .ko**：此前 v2.1.8/v2.1.9/v2.1.10 的内核侧修复均停留在源码层、未重编进二进制；本版随 tag 推送重跑 DDK 矩阵，产出含全部内核侧修复的 .ko。

## v2.1.10 变更

- **修 xperms 判定掩码**（P1）：`r_skip_avtab_item` 的 xperms 标记位在 `spec` 高位（`AVTAB_XPERMS = 0xE000`），原 `0x0700`→`0x0f00` 均错位；改为 `spec & 0xE000U`。否则真实策略中的 allowxperm（ioctl 白名单）条目被按 4 字节 datum 读、游标每条约少跳 30 字节，整个 avtab 遍历错位、属性展开静默退化、边高估。
- **修 cred 字段名错误**（P2）：`get_current_uid_val` 原把 0x0c 当 euid、0x10 当 gid，实为 gid、suid；改为读 uid/gid/suid 做金丝雀上界校验。
- **KGSL 默认关的文档统一 + 失败日志**（P3）：`copy_to_user_nofault` 返回非 0 时打 rate-limited 日志，不再静默失败；README 默认值改为「0x1d（KGSL 关），0x1f 全开」。
- **删除无效的 `: > "$PARAM"` 空操作**（P4）：sysfs 参数写入是 echo 语义，`.set` 对空串不做事，清表由 diff 输出首行 `CLEAR_ALL` 完成。

## v2.1.9 变更

- **修 `avd.seqno` 归一化死代码**（A1，本版已核对为修复态）。
- **修 `proc_domain_guard` 短域名失效**（A2）：`pa->l2 < 5` 闸门挡掉 `su`/`init`/`adbd`/`artd`，下限改 `2`。
- **默认关闭 KGSL 反检测 ID 65**（B1）：`sf_kgsl_scrub_user()` 在 kretprobe 返回处理中调用可睡眠的 `access_remote_vm`（sleep-in-atomic oops 隐患），`sf_features` 默认去 `SF_FEAT_KGSL_HIDE`（0x1f→0x1d）。
- **修 freestanding 分支假状态页泄漏**（B2）：`sf_free_status_page()` 补 `__free_pages(order=0)`。
- **加 ABI 偏移一致性自检**（B3）：`get_current_uid_val()` 读 uid/euid/gid 做上界校验，偏移失效保守返回非 App。
- **修 EN 行锁外追加竞态**（C1）：`service.sh`/`post-fs-data.sh` 的 `EN:` 追加移入锁内。
- **修文档与实现不一致**（C2）：探针 10 实为 `sel_read_handle_status`+`sel_mmap_handle_status` 无状态 kprobe 对。
- **sepolicy-diff 健壮性**（D1/D2/D3）：`run_binary_diff` 补 munmap；reader 先判 `r->p > r->len`；xperms `0x0700`→`0x0f00`。
- **sf_core 边界修正**（E1/E2）：`sf_io_scrub` 标签后跳过全部空白；`streq_sec_selinux` 只比 16 字节并显式判 `s[i]=='\0'`。

> `sf_core.c` 修复需 CI 重编 9 个 `.ko` 才生效；`bin/sepolicy-diff` 已本地重编。

## v2.1.8 变更

- 修复 `avd.seqno` 归一化死代码：原 `normalize_access_seqno()` 按 6 字段/5 空格计数，但内核 `sel_write_access` 实际输出 `"%x %x %x %x %u"`（5 字段/4 空格：allowed auditallow auditdeny seqno flags），导致 `spaces < 5` 恒真、seqno 从不归一化；改为按 4 空格定位第 4 字段（seqno）归一化为 `1`。
- 修复 KGSL 反检测探针的 sleep-in-atomic：`sf_kgsl_scrub_user()` 原用 `access_remote_vm(FOLL_FORCE)`，会走 get_user_pages 可睡眠，在 kretprobe 原子上下文有 oops 隐患；改用 `copy_to_user_nofault()`（关 pagefault、绝不睡眠，缺页返回 -EFAULT）。
- 修复假状态页泄漏（含 freestanding 分支）：`sf_free_status_page()` 在 `__KERNEL_STD_BUILD__` 外补齐 `__free_pages()` 真正释放，不再只置空指针；接入卸载与 `sf_register_status_probes` 失败路径。
- 修复 `smaps_show` Scudo 改写越界：原 `"scudo" -> "malloc"` 6 字节左移插入会在 `seq_file` 满缓冲时溢出破坏 `m->count`；改为等长 `"scudo" -> "alloc"`（5→5）。
- 重编 `bin/sepolicy-diff`（freestanding arm64 静态）。
- `.ko` 二进制需 CI/DDK 全量重编方含上述内核侧修复（本地仅 6.6 KMI 头文件）。

## v2.1.7 变更

- action 热卸载成功后恢复内置 feature 4（`ksud feature set 4 1`），避免热卸载后模块与内置 selinux_hide 双重失效。
- `rules` 参数写入前加 `mkdir` 原子锁（`.rules.lock`，150 次 × 0.1s 超时），消除后台复扫与手动 Action 并发时互相清空规则。
- 打包强制包含 `customize.sh`（修复 sf_core 合并包缺失该文件导致的安装期无权限/无 KMI 预检）。

## v2.1.6 变更

- 修复 KMI 匹配正则：Android 17 `6.18.21` 的 kg 解析错误与大写 `KG` 失配，改为 `-[kK][gG]` + 兜底前缀匹配。
- 加载失败自动恢复内置 feature 4（`ksud feature set 4 1`），卸载时同步恢复，避免关闭内置 selinux_hide 后模块未装载导致防护归零。
- `description` 写入前对 `\ & |` 转义，防止 `sed` 替换串注入/截断。
- `service.sh` 仅在 sf_core 已加载时才关闭内置 feature 4。

## v2.1.5 变更

- 修复 fallback 模式丢失 boot-default 脏边导致 B9 neverallow 检出。
- rules 参数写入改为先清空再注入（`: > PARAM`）+ EN 行追加（`>>`），避免残留尾巴与规则被截断覆盖。
- 合并上游 wqhlgr888 源码与 shibosuya 14 路探针反检测扩展（ID 64-68）。
