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

apply_rules() {
  if [ -x "$DIFFBIN" ] && [ -w "$PARAM" ]; then
    if acquire_lock; then
      : > "$PARAM" 2>/dev/null || true
      "$DIFFBIN" --apply "$PARAM" 2>&1 || true
      if [ -r /sys/fs/selinux/enforce ]; then
        printf 'EN:%s\n' "$(cat /sys/fs/selinux/enforce 2>/dev/null)" >> "$PARAM" 2>/dev/null || true
      fi
      release_lock
    fi
    head -n 20 "$PARAM" 2>/dev/null
    STAT="$(head -n 1 "$PARAM" 2>/dev/null)"
  fi
}

if grep -qE "^${MODNAME} " /proc/modules 2>/dev/null; then
  echo "- Unloading ${MODNAME}..."
  if rmmod "$MODNAME" 2>&1; then
    echo "- Unloaded successfully."
    restore_builtin_selinux_hide
    update_desc "[已暂停] 模块已通过 Action 热卸载，再次点击可重新加载（by shibosuya）"
  else
    echo "! rmmod failed."
    exit 1
  fi
else
  KO="$(resolve_ko || true)"
  if [ -z "$KO" ] || [ ! -f "$KO" ]; then
    echo "! No matching .ko for kernel: ${KVER}"
    update_desc "[未生效] 未找到匹配当前内核的 .ko（uname -r: ${KVER}）"
    exit 1
  fi
  KMI_TAG="$(basename "$KO" .ko)"
  echo "- Disabling conflicting builtin selinux_hide (feature 4) if present..."
  disable_builtin_selinux_hide
  echo "- Loading ${KO}..."
  if ([ -x /data/adb/ksud ] && /data/adb/ksud insmod "$KO" 2>&1) || insmod "$KO" 2>&1; then
    echo "- Syncing dynamic SELinux policy diff..."
    apply_rules
    FEATURES="$(cat /sys/module/${MODNAME}/parameters/features 2>/dev/null || echo 0x0)"
    echo "- Anti-detection features: ${FEATURES} (1=proc_guard 2=kgsl_hide 4=anon_maps 8=zygote_acct 16=oem_worker)"
    echo "- Loaded successfully."
    update_desc "[已生效:${KMI_TAG}${STAT:+ ($STAT)}] ${BASE_DESC}"
  else
    echo "! insmod failed. Check dmesg for vermagic/CRC details."
    restore_builtin_selinux_hide
    update_desc "[加载失败:${KMI_TAG}] 请检查 dmesg 输出（uname -r: ${KVER}）"
    exit 1
  fi
fi
