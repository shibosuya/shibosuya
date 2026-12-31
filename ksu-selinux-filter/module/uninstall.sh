#!/system/bin/sh
MODNAME="sf_core"

if grep -qE "^${MODNAME} " /proc/modules 2>/dev/null; then
  if ! rmmod "$MODNAME" 2>/dev/null; then
    echo "! rmmod ${MODNAME} failed (probes still registered? check dmesg)" >&2
    exit 1
  fi
fi

# 卸载后恢复被关闭的内置 feature 4，避免用户失去原有 SELinux 隐藏
if [ -x /data/adb/ksud ]; then
  /data/adb/ksud feature set 4 1 >/dev/null 2>&1 || true
fi
exit 0
