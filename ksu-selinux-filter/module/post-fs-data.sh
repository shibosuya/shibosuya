#!/system/bin/sh
MODDIR="${0%/*}"
PROP="$MODDIR/module.prop"
MODNAME="sf_core"
PARAM="/sys/module/${MODNAME}/parameters/rules"
DIFFBIN="$MODDIR/bin/sepolicy-diff"
LOCK="$MODDIR/.rules.lock"
KVER="$(uname -r)"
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

disable_builtin_selinux_hide() {
  if [ -x /data/adb/ksud ]; then
    /data/adb/ksud feature set 4 0 >/dev/null 2>&1 || true
  fi
}

restore_builtin_selinux_hide() {
  if [ -x /data/adb/ksud ]; then
    /data/adb/ksud feature set 4 1 >/dev/null 2>&1 || true
  fi
}

resolve_ko() {
  _mm="$(echo "$KVER" | sed -n 's/^\([0-9]*\.[0-9]*\)\..*/\1/p')"
  _av="$(echo "$KVER" | sed -n 's/.*-\(android[0-9]*\).*/\1/p')"
  _kg="$(echo "$KVER" | sed -n 's/.*-[kK][gG]\([0-9]*\).*/\1/p')"

  if [ -n "$_av" ] && [ -n "$_mm" ]; then
    if [ -n "$_kg" ] && [ -f "$MODDIR/ko/${_av}-${_mm}-kg${_kg}.ko" ]; then
      echo "$MODDIR/ko/${_av}-${_mm}-kg${_kg}.ko"
      return 0
    fi
    if [ -f "$MODDIR/ko/${_av}-${_mm}.ko" ]; then
      echo "$MODDIR/ko/${_av}-${_mm}.ko"
      return 0
    fi
    for _f in "$MODDIR"/ko/${_av}-${_mm}*.ko; do
      [ -f "$_f" ] && { echo "$_f"; return 0; }
    done
  fi
  if [ -f "$MODDIR/sf_core.ko" ]; then
    echo "$MODDIR/sf_core.ko"
    return 0
  fi
  return 1
}

sync_policy_diff() {
  if [ -x "$DIFFBIN" ] && [ -w "$PARAM" ]; then
    if acquire_lock; then
      "$DIFFBIN" --apply "$PARAM" 2>/dev/null || true
      if [ -r /sys/fs/selinux/enforce ]; then
        printf 'EN:%s\n' "$(cat /sys/fs/selinux/enforce 2>/dev/null)" >> "$PARAM" 2>/dev/null || true
      fi
      release_lock
    fi
  fi
  if [ -r "$PARAM" ]; then
    head -n 1 "$PARAM" 2>/dev/null
  fi
}

if grep -qE "^${MODNAME} " /proc/modules 2>/dev/null; then
  STAT="$(sync_policy_diff)"
  update_desc "[已生效${STAT:+ ($STAT)}] ${BASE_DESC}"
  exit 0
fi

KO="$(resolve_ko || true)"
[ -n "$KO" ] && [ -f "$KO" ] || {
  update_desc "[未生效] 未找到匹配当前内核的 .ko（uname -r: ${KVER}）"
  exit 1
}

KMI_TAG="$(basename "$KO" .ko)"

disable_builtin_selinux_hide
if ([ -x /data/adb/ksud ] && /data/adb/ksud insmod "$KO" 2>/dev/null) || insmod "$KO" 2>/dev/null; then
  STAT="$(sync_policy_diff)"
  update_desc "[已生效:${KMI_TAG}${STAT:+ ($STAT)}] ${BASE_DESC}"
  exit 0
fi

restore_builtin_selinux_hide
update_desc "[加载失败:${KMI_TAG}] 内核 vermagic/KMI 不匹配或拒绝加载未签名模块（uname -r: ${KVER}）"
exit 1
