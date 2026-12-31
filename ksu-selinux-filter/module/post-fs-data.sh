#!/system/bin/sh
MODDIR="${0%/*}"
PROP="$MODDIR/module.prop"
MODNAME="sf_core"
PARAM="/sys/module/${MODNAME}/parameters/rules"
DIFFBIN="$MODDIR/bin/sepolicy-diff"
KVER="$(uname -r)"
BASE_DESC="无锁原生透传 SELinux 动态差异过滤（by shibosuya）：自动对比出厂与实时策略，14 路探针隔离 App 视图（10 基础 + 4 反检测探针覆盖五项 ID 64-68），已自动关闭内置 feature 4。"

update_desc() {
  [ -f "$PROP" ] || return 0
  sed -i "s#^description=.*#description=$1#" "$PROP" 2>/dev/null
}

disable_builtin_selinux_hide() {
  if [ -x /data/adb/ksud ]; then
    /data/adb/ksud feature set 4 0 >/dev/null 2>&1 || true
  fi
}

resolve_ko() {
  _mm="$(echo "$KVER" | sed -n 's/^\([0-9]*\.[0-9]*\)\..*/\1/p')"
  _av="$(echo "$KVER" | sed -n 's/.*-\(android[0-9]*\)-\([0-9]*\).*/\1/p')"
  _kg="$(echo "$KVER" | sed -n 's/.*-\(android[0-9]*\)-\([0-9]*\).*/\2/p')"

  if [ -n "$_av" ] && [ -n "$_mm" ]; then
    if [ -n "$_kg" ] && [ -f "$MODDIR/ko/${_av}-${_mm}-kg${_kg}.ko" ]; then
      echo "$MODDIR/ko/${_av}-${_mm}-kg${_kg}.ko"
      return 0
    fi
    if [ -f "$MODDIR/ko/${_av}-${_mm}.ko" ]; then
      echo "$MODDIR/ko/${_av}-${_mm}.ko"
      return 0
    fi
  fi
  if [ -f "$MODDIR/sf_core.ko" ]; then
    echo "$MODDIR/sf_core.ko"
    return 0
  fi
  return 1
}

sync_policy_diff() {
  if [ -x "$DIFFBIN" ] && [ -w "$PARAM" ]; then
    # sepolicy-diff --apply 以 O_WRONLY（无 O_TRUNC）写入参数文件：
    # 先清空再注入，避免上一次更长的规则内容残留尾巴被重复解析
    : > "$PARAM" 2>/dev/null || true
    "$DIFFBIN" --apply "$PARAM" 2>/dev/null || true
  fi
  # 注入真实 enforcing 状态，消除假状态页与真实内核的多源矛盾（检测器交叉验证点）。
  # 必须追加（>>）写入：截断重写（>）会把刚由 --apply 注入的规则全部清掉
  if [ -r /sys/fs/selinux/enforce ] && [ -w "$PARAM" ]; then
    printf 'EN:%s\n' "$(cat /sys/fs/selinux/enforce 2>/dev/null)" >> "$PARAM" 2>/dev/null || true
  fi
  if [ -r "$PARAM" ]; then
    head -n 1 "$PARAM" 2>/dev/null
  fi
}

disable_builtin_selinux_hide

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

# 优先使用 ksud insmod（自动解析 kallsyms 与自动适配 vermagic，兼容全系列 GKI 小版本），回退原生 insmod
if ([ -x /data/adb/ksud ] && /data/adb/ksud insmod "$KO" 2>/dev/null) || insmod "$KO" 2>/dev/null; then
  STAT="$(sync_policy_diff)"
  update_desc "[已生效:${KMI_TAG}${STAT:+ ($STAT)}] ${BASE_DESC}"
  exit 0
fi

update_desc "[加载失败:${KMI_TAG}] 内核 vermagic/KMI 不匹配或拒绝加载未签名模块（uname -r: ${KVER}）"
exit 1
