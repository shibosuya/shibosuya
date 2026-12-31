#!/system/bin/sh
MODNAME="sf_core"

if grep -qE "^${MODNAME} " /proc/modules 2>/dev/null; then
  if ! rmmod "$MODNAME" 2>/dev/null; then
    echo "! rmmod ${MODNAME} failed (probes still registered? check dmesg)" >&2
    exit 1
  fi
fi
exit 0
