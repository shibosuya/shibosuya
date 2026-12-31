#!/system/bin/sh
# Re-sync dynamic policy diff after boot modules (Zygisk/LSPosed/etc.) inject SELinux rules.
# Performs an immediate late_start sync plus delayed post-boot_completed re-syncs in background
# to catch late-initializing modules without keeping a persistent daemon running.
MODDIR="${0%/*}"
PROP="$MODDIR/module.prop"
MODNAME="sf_core"
PARAM="/sys/module/${MODNAME}/parameters/rules"
DIFFBIN="$MODDIR/bin/sepolicy-diff"
BASE_DESC="无锁原生透传 SELinux 动态差异过滤（by shibosuya）：自动对比出厂与实时策略，14 路探针隔离 App 视图（10 基础 + 4 反检测探针覆盖五项 ID 64-68），已自动关闭内置 feature 4。"

sync_rules() {
  if grep -qE "^${MODNAME} " /proc/modules 2>/dev/null && [ -x "$DIFFBIN" ] && [ -w "$PARAM" ]; then
    # sepolicy-diff --apply 以 O_WRONLY（无 O_TRUNC）写入参数文件：
    # 先清空再注入，避免上一次更长的规则内容残留尾巴被重复解析
    : > "$PARAM" 2>/dev/null || true
    "$DIFFBIN" --apply "$PARAM" 2>/dev/null || true
    # EN 行必须用追加（>>）写入：截断重写（>）会把刚注入的规则全部清掉，
    # 导致 root cat rules 看不到规则、重启后状态栏 types/edges 归零
    if [ -r /sys/fs/selinux/enforce ]; then
      printf 'EN:%s\n' "$(cat /sys/fs/selinux/enforce 2>/dev/null)" >> "$PARAM" 2>/dev/null || true
    fi
    STAT="$(head -n 1 "$PARAM" 2>/dev/null)"
    if [ -n "$STAT" ] && [ -f "$PROP" ]; then
      sed -i "s#^description=.*#description=[已生效 (${STAT})] ${BASE_DESC}#" "$PROP" 2>/dev/null || true
    fi
  fi
}

# 自报告引擎模式：rules 参数可写 = 全量动态差异引擎；不可写 = freestanding 兜底（仅默认表）
report_engine_mode() {
  if [ -w "$PARAM" ] 2>/dev/null; then
    echo "[引擎] 全量动态差异引擎（rules 参数在线，脏边全量注入）" >&2
  else
    echo "[引擎] 兜底模式（.ko 未暴露 rules 参数，仅开机默认类型/脏边表；建议改用 Actions 编译的 std 版 .ko）" >&2
  fi
}

if [ -x /data/adb/ksud ]; then
  /data/adb/ksud feature set 4 0 >/dev/null 2>&1 || true
fi

# 1. Immediate sync at late_start
sync_rules
report_engine_mode

# 2. Delayed post-boot_completed re-syncs (exits cleanly once done)
(
  _i=0
  while [ "$_i" -lt 60 ]; do
    [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && break
    sleep 2
    _i=$((_i + 1))
  done

  sleep 3
  grep -qE "^${MODNAME} " /proc/modules 2>/dev/null || exit 0
  sync_rules

  sleep 10
  grep -qE "^${MODNAME} " /proc/modules 2>/dev/null || exit 0
  sync_rules
) </dev/null >/dev/null 2>&1 &

exit 0
