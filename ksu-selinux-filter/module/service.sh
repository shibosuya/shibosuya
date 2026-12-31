#!/system/bin/sh
MODDIR="${0%/*}"
PROP="$MODDIR/module.prop"
MODNAME="sf_core"
PARAM="/sys/module/${MODNAME}/parameters/rules"
DIFFBIN="$MODDIR/bin/sepolicy-diff"
LOCK="$MODDIR/.rules.lock"
BASE_DESC="无锁原生透传 SELinux 动态差异过滤（by shibosuya）：自动对比出厂与实时策略，14 路探针隔离 App 视图（10 基础 + 4 反检测探针覆盖五项 ID 64-68），已自动关闭内置 feature 4。"

acquire_lock() {
  _n=0
  while ! mkdir "$LOCK" 2>/dev/null; do
    _n=$((_n + 1))
    # stale lock: lockdir older than 30s without a live holder -> remove
    if [ "$_n" -ge 150 ]; then
      _age=$(( $(date +%s) - $(stat -c %Y "$LOCK" 2>/dev/null || date +%s) ))
      if [ "${_age:-0}" -ge 30 ] 2>/dev/null; then
        rmdir "$LOCK" 2>/dev/null && continue
      fi
      echo "sf_core: .rules.lock busy/stale, skip apply" >&2
      return 1
    fi
    sleep 0.1
  done
  return 0
}

release_lock() {
  rmdir "$LOCK" 2>/dev/null
}

update_desc() {
  [ -f "$PROP" ] || return 0
  _d="$(printf '%s' "$1" | sed 's/[\\&|]/\\&/g')"
  sed -i "s|^description=.*|description=${_d}|" "$PROP" 2>/dev/null
}

sync_rules() {
  if grep -qE "^${MODNAME} " /proc/modules 2>/dev/null && [ -x "$DIFFBIN" ] && [ -w "$PARAM" ]; then
    if acquire_lock; then
      "$DIFFBIN" --apply "$PARAM" 2>/dev/null || true
      if [ -r /sys/fs/selinux/enforce ]; then
        printf 'EN:%s\n' "$(cat /sys/fs/selinux/enforce 2>/dev/null)" >> "$PARAM" 2>/dev/null || true
      fi
      release_lock
    fi
    STAT="$(head -n 1 "$PARAM" 2>/dev/null)"
    if [ -n "$STAT" ] && [ -f "$PROP" ]; then
      update_desc "[已生效 (${STAT})] ${BASE_DESC}"
    fi
  fi
}

report_engine_mode() {
  if [ -w "$PARAM" ] 2>/dev/null; then
    echo "[引擎] 全量动态差异引擎（rules 参数在线，脏边全量注入）" >&2
  else
    echo "[引擎] 兜底模式（.ko 未暴露 rules 参数，仅开机默认类型/脏边表；建议改用 Actions 编译的 std 版 .ko）" >&2
  fi
}

# 仅在模块已加载时才关闭内置 feature 4，避免加载失败后用户两头落空
if grep -qE "^${MODNAME} " /proc/modules 2>/dev/null; then
  if [ -x /data/adb/ksud ]; then
    /data/adb/ksud feature set 4 0 >/dev/null 2>&1 || true
  fi
fi

sync_rules
report_engine_mode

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
