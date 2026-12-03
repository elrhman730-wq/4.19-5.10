#!/usr/bin/env python3
"""Add read-only kernel ABI evidence to the SUSFS LKM Capture Logs report."""
from pathlib import Path
import sys

path = Path(sys.argv[1] if len(sys.argv) > 1 else "susfs-lkm/.susfs-fork/module/capture.sh")
source = path.read_text()
anchor = '  sec "Module status (status.sh)"\n'
if source.count(anchor) != 1:
    raise SystemExit(f"expected one capture insertion point, found {source.count(anchor)}")
if 'sec "Kernel ABI and installed module identity"' in source:
    raise SystemExit("kernel ABI diagnostics are already present")

block = r'''  sec "Kernel ABI and installed module identity"
  echo "kernel_release=$(cat "$PROC/sys/kernel/osrelease" 2>/dev/null)"
  if [ -r /proc/config.gz ]; then
    echo "device_config_sha256=$(zcat /proc/config.gz 2>/dev/null | sha256sum 2>/dev/null | awk '{print $1}')"
    zcat /proc/config.gz 2>/dev/null | grep -E '^CONFIG_(MODULES|MODVERSIONS|KALLSYMS|KALLSYMS_ALL|KPROBES|KPROBE_EVENTS|KSU|LOCALVERSION)='
  else
    echo "device_config=not_exported"
  fi

  KO="$MODDIR/lib/susfs_guard_lkm-android17-4.19.ko"
  if [ -f "$KO" ]; then
    ls -l "$KO"
    sha256sum "$KO" 2>&1
    READELF=$(command -v readelf 2>/dev/null || command -v llvm-readelf 2>/dev/null)
    if [ -n "$READELF" ]; then
      echo "--- module vermagic ---"
      "$READELF" -p .modinfo "$KO" 2>&1 | grep -E 'vermagic|name='
      echo "--- module_layout CRC embedded in installed SUSFS module ---"
      "$READELF" -x __versions "$KO" 2>&1 | grep -E 'module_l|module_layout' | head -n 4
    else
      echo "readelf=not_available"
    fi
  else
    echo "installed_susfs_ko_not_found=$KO"
  fi

  echo "--- data/function symbol availability in /proc/kallsyms ---"
  if [ -r "$PROC/kallsyms" ]; then
    for sym in module_layout param_ops_bool param_ops_int param_ops_string param_ops_ulong init_mm memstart_addr __cpu_online_mask kmalloc_caches system_wq saved_boot_config; do
      count=$(awk -v s="$sym" '$3 == s { n++ } END { print n+0 }' "$PROC/kallsyms" 2>/dev/null)
      echo "$sym=$count"
    done
  else
    echo "kallsyms=not_readable"
  fi

  echo "--- module_layout CRC from vendor modules (reference only) ---"
  READELF=$(command -v readelf 2>/dev/null || command -v llvm-readelf 2>/dev/null)
  if [ -n "$READELF" ]; then
    seen=0
    for f in /vendor/lib/modules/*.ko /system/vendor/lib/modules/*.ko /odm/lib/modules/*.ko; do
      [ -f "$f" ] || continue
      line=$("$READELF" -x __versions "$f" 2>/dev/null | grep 'module_l' | head -n 1)
      if [ -n "$line" ]; then
        echo "$f: $line"
        seen=$((seen + 1))
        [ "$seen" -lt 20 ] || break
      fi
    done
    [ "$seen" -gt 0 ] || echo "no vendor module_layout CRC rows found"
  else
    echo "readelf=not_available"
  fi

  for f in /data/adb/susfs_guard_lkm-install.log "$MODDIR/load.dmesg.log" /data/adb/susfsload_timeout_dmesg.log; do
    if [ -r "$f" ]; then
      echo "--- $f ---"
      tail -n 160 "$f" 2>&1
    fi
  done

'''
source = source.replace(anchor, block + anchor, 1)
old = '  "$DMESG" 2>/dev/null | grep "$NAME:" | tail -n 400'
new = '  "$DMESG" 2>/dev/null | grep -Ei "$NAME|Unknown symbol|disagrees about version|module_layout|unknown symbol" | tail -n 500'
if source.count(old) != 1:
    raise SystemExit("expected one kernel-log filter to update")
source = source.replace(old, new, 1)
path.write_text(source)
print(f"Added config fingerprint, installed KO SHA, module_layout CRC, kallsyms visibility and loader diagnostics to {path}")
