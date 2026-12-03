#!/system/bin/sh
# Read-only A13VE SUSFS LKM ABI report. Run as root from Termux.
set +e
MODDIR=/data/adb/modules/susfs_guard_lkm
KO="$MODDIR/lib/susfs_guard_lkm-android17-4.19.ko"
OUT=/sdcard/Download/SUSFS_A13VE_ABI_REPORT.txt
mkdir -p /sdcard/Download 2>/dev/null
if ! : > "$OUT" 2>/dev/null; then
  OUT=/data/local/tmp/SUSFS_A13VE_ABI_REPORT.txt
fi
exec > "$OUT" 2>&1

section() { printf '\n========== %s ==========\n' "$1"; }
echo "SUSFS A13VE ABI report"
date
section "DEVICE AND KERNEL"
for p in ro.product.model ro.product.device ro.build.version.release ro.build.version.sdk ro.build.fingerprint ro.boot.verifiedbootstate; do
  echo "$p=$(getprop "$p")"
done
uname -a
cat /proc/version
getenforce

section "RUNNING KERNEL CONFIG FINGERPRINT"
if [ -r /proc/config.gz ]; then
  echo -n "DEVICE_CONFIG_SHA256="
  zcat /proc/config.gz 2>/dev/null | sha256sum 2>/dev/null
  zcat /proc/config.gz 2>/dev/null | grep -E '^CONFIG_(MODULES|MODVERSIONS|MODULES_USE_ELF_RELA|MODULE_UNLOAD|KPROBES|KPROBE_EVENTS|KALLSYMS|KALLSYMS_ALL|KSU|LOCALVERSION)='
  echo "--- full config follows ---"
  zcat /proc/config.gz 2>/dev/null
elif [ -r /proc/config ]; then
  sha256sum /proc/config 2>/dev/null
  grep -E '^CONFIG_(MODULES|MODVERSIONS|MODULES_USE_ELF_RELA|MODULE_UNLOAD|KPROBES|KPROBE_EVENTS|KALLSYMS|KALLSYMS_ALL|KSU|LOCALVERSION)=' /proc/config
else
  echo "CONFIG_NOT_EXPORTED"
fi

section "INSTALLED SUSFS MODULE IDENTITY"
cat "$MODDIR/module.prop" 2>&1
ls -lh "$KO" 2>&1
if [ -f "$KO" ]; then
  sha256sum "$KO" 2>&1
  READELF=$(command -v readelf 2>/dev/null || command -v llvm-readelf 2>/dev/null)
  if [ -n "$READELF" ]; then
    "$READELF" -h "$KO" 2>&1
    "$READELF" -p .modinfo "$KO" 2>&1 | grep -E 'vermagic|name='
    echo "--- SUSFS module_layout CRC row ---"
    "$READELF" -x __versions "$KO" 2>&1 | grep -E 'module_l|module_layout' | head -n 5
    echo "--- module undefined symbols ---"
    "$READELF" -Ws "$KO" 2>&1 | awk '$7 == "UND" {print $8}' | sort -u
  else
    echo "READELF_NOT_AVAILABLE"
  fi
else
  echo "SUSFS_KO_NOT_FOUND"
fi

section "KALLSYMS AVAILABILITY FOR PREVIOUSLY UNRESOLVED IMPORTS"
if [ -r /proc/kallsyms ]; then
  for sym in param_ops_bool param_ops_int param_ops_string param_ops_ulong init_mm memstart_addr __cpu_online_mask kmalloc_caches system_wq saved_boot_config module_layout; do
    count=$(awk -v s="$sym" '$3 == s {n++} END {print n+0}' /proc/kallsyms 2>/dev/null)
    echo "$sym=$count"
  done
else
  echo "PROC_KALLSYMS_NOT_READABLE"
fi

section "REFERENCE module_layout CRC FROM VENDOR MODULES"
READELF=$(command -v readelf 2>/dev/null || command -v llvm-readelf 2>/dev/null)
if [ -n "$READELF" ]; then
  seen=0
  for f in /vendor/lib/modules/*.ko /system/vendor/lib/modules/*.ko /odm/lib/modules/*.ko; do
    [ -f "$f" ] || continue
    line=$("$READELF" -x __versions "$f" 2>/dev/null | grep 'module_l' | head -n 1)
    if [ -n "$line" ]; then
      echo "$f: $line"
      seen=$((seen + 1))
      [ "$seen" -lt 30 ] || break
    fi
  done
  [ "$seen" -gt 0 ] || echo "NO_VENDOR_MODULE_LAYOUT_ROWS"
else
  echo "READELF_NOT_AVAILABLE"
fi

section "KERNEL BUILD FILES PRESENT ON DEVICE"
for base in /data/adb /data/local/tmp /vendor /system; do
  find "$base" -type f \( -name Module.symvers -o -name vmlinux -o -name System.map -o -name .config \) 2>/dev/null
done | head -n 150

section "SUSFS INSTALL AND LOAD LOGS"
for f in /data/adb/susfs_guard_lkm-install.log "$MODDIR/load.log" "$MODDIR/load.dmesg.log" "$MODDIR/guard.log" /data/adb/susfsload_timeout.log /data/adb/susfsload_timeout_dmesg.log; do
  if [ -r "$f" ]; then
    echo "--- $f ---"
    tail -n 220 "$f" 2>&1
  fi
done

section "KERNEL LOG: ABI AND MODULE ERRORS"
dmesg 2>&1 | grep -Ei 'susfs|module_layout|unknown symbol|disagrees about version|crc|vermagic|init_module|insmod' | tail -n 500

section "END"
echo "REPORT_PATH=$OUT"
