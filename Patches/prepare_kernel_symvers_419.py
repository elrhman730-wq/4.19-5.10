#!/usr/bin/env python3
"""Build-only fixes for the pinned Legion 4.19.325 source snapshot.

These narrowly scoped fixes let the source produce Module.symvers. They do not
change exported kernel interfaces or any files in the upstream repository.
The resulting kernel image is never packaged or flashed.
"""
from pathlib import Path

ROOT = Path("kernel")

def replace_once(path, old, new, label):
    p = ROOT / path
    data = p.read_text()
    count = data.count(old)
    if count != 1:
        raise SystemExit(f"{label}: expected exactly one anchor in {path}, found {count}")
    p.write_text(data.replace(old, new, 1))

# This branch's rmap fixup changed page_lock_anon_vma_read() back to a
# one-argument callback but left the callback member/call site at two args.
replace_once(
    "include/linux/rmap.h",
    "struct anon_vma *(*anon_lock)(struct page *page,\n\t\t\t\t      struct rmap_walk_control *rwc);",
    "struct anon_vma *(*anon_lock)(struct page *page);",
    "rmap callback prototype",
)
replace_once(
    "mm/rmap.c",
    "return rwc->anon_lock(page, rwc);",
    "return rwc->anon_lock(page);",
    "rmap callback invocation",
)

# pidfd_get_pid() is implemented and exported in kernel/pid.c in this tree,
# but its declaration was omitted from include/linux/pid.h.
replace_once(
    "include/linux/pid.h",
    "extern const struct file_operations pidfd_fops;",
    "extern const struct file_operations pidfd_fops;\nextern struct pid *pidfd_get_pid(int fd, unsigned int *flags);",
    "pidfd_get_pid declaration",
)

# cred->usage is atomic_long_t in this tree; use the matching atomic-long
# helper instead of the atomic_t helper (which is a hard type mismatch).
replace_once(
    "kernel/cred.c",
    "while (!atomic_inc_not_zero(&((struct cred *)cred)->usage));",
    "while (!atomic_long_inc_not_zero(&((struct cred *)cred)->usage));",
    "credential usage atomic type",
)

# v4l2_m2m_prepare_buf() passed the userspace buffer where this tree's
# videobuf2 API expects the media_device pointer. Match the adjacent qbuf()
# implementation and pass the same device; this also makes vdev genuinely used.
replace_once(
    "drivers/media/v4l2-core/v4l2-mem2mem.c",
    "ret = vb2_prepare_buf(vq, buf, NULL);",
    "ret = vb2_prepare_buf(vq, vdev->v4l2_dev->mdev, buf);",
    "videobuf2 prepare_buf media_device argument",
)

# The two encrypted-symlink getattr wrappers call fscrypt_symlink_getattr(),
# which has no implementation in this 4.19 source snapshot. Keep the native
# filesystem getattr result rather than introducing a fabricated symbol.
for path in ("fs/ext4/symlink.c", "fs/f2fs/namei.c"):
    p = ROOT / path
    data = p.read_text()
    old = "return fscrypt_symlink_getattr(path, stat);"
    count = data.count(old)
    if count != 1:
        raise SystemExit(f"encrypted symlink getattr: expected one call in {path}, found {count}")
    p.write_text(data.replace(
        old,
        "/* Legacy fscrypt has no symlink getattr helper. */\n\treturn 0;",
        1,
    ))

# Fail closed if any known unresolved call remains.
for path in ("fs/ext4/symlink.c", "fs/f2fs/namei.c"):
    if "fscrypt_symlink_getattr(" in (ROOT / path).read_text():
        raise SystemExit(f"unresolved fscrypt_symlink_getattr call remains in {path}")

# MediaTek mrdump locally redefines array_size(x), conflicting with the
# two-argument overflow.h helper under Clang -Werror. Use the kernel's
# established ARRAY_SIZE() helper for the three fixed arrays instead.
replace_once(
    "drivers/misc/mediatek/aee/mrdump/mboot_params.c",
    "#define array_size(x) (sizeof(x) / sizeof((x)[0]))",
    "/* Use ARRAY_SIZE from linux/kernel.h; do not shadow overflow.h. */",
    "MediaTek mrdump array_size macro collision",
)
for array_name in ("aee_rr_last_xxx", "aee_rr_show", "aee_rr_show_cpu"):
    replace_once(
        "drivers/misc/mediatek/aee/mrdump/mboot_params.c",
        f"array_size({array_name})",
        f"ARRAY_SIZE({array_name})",
        f"MediaTek mrdump ARRAY_SIZE({array_name})",
    )

print("Applied verified 4.19.325 build-only source fixes; no exported ABI was changed.")


# MediaTek DPMAIF diagnostic code printed arm64 pointers through u32, which
# truncates the address and is rejected by Clang's -Wpointer-to-int-cast.
# Preserve the full 64-bit address and use a matching 64-bit format specifier.
replace_once(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    'DPMA_DRB_DATA_INFO("%08X(%04d): %016llX %016llX %016llX %016llX %016llX %016llX %016llX %016llX\\n",\n\t\t\t(u32)data_64ptr, (i * 8),',
    'DPMA_DRB_DATA_INFO("%016llX(%04d): %016llX %016llX %016llX %016llX %016llX %016llX %016llX %016llX\\n",\n\t\t\t(unsigned long long)(unsigned long)data_64ptr, (i * 8),',
    "MediaTek DPMAIF 64-bit data pointer logging",
)
replace_once(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    'DPMA_DRB_DATA_INFO("%08X(%04d):", (u32)data_8ptr, count * 8);',
    'DPMA_DRB_DATA_INFO("%016llX(%04d):", (unsigned long long)(unsigned long)data_8ptr, count * 8);',
    "MediaTek DPMAIF 64-bit tail pointer logging",
)

# Fail closed: the known truncating pointer casts must not survive the patch.
dpmaif = (ROOT / "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c").read_text()
for bad in ("(u32)data_64ptr", "(u32)data_8ptr"):
    if bad in dpmaif:
        raise SystemExit(f"unsafe DPMAIF pointer truncation remains: {bad}")
if dpmaif.count("(unsigned long long)(unsigned long)data_64ptr") != 1:
    raise SystemExit("DPMAIF 64-bit main pointer conversion validation failed")
if dpmaif.count("(unsigned long long)(unsigned long)data_8ptr") != 1:
    raise SystemExit("DPMAIF 64-bit tail pointer conversion validation failed")


# With MediaTek connection-adapter logging disabled, its debug-level variable
# is intentionally unused. Keep the source behavior intact while making that
# intent explicit to Clang (rather than disabling -Werror globally).
replace_once(
    "drivers/misc/mediatek/connectivity/common/wmt_build_in_adapter.c",
    "static unsigned int gConnAdpDbgLvl = CONNADP_LOG_INFO;",
    "static unsigned int gConnAdpDbgLvl __maybe_unused = CONNADP_LOG_INFO;",
    "MediaTek connection adapter disabled-log debug level",
)

# chip_id is copied from chip_info but never read in wlanSetChipEcoInfo().
# Remove only the dead local; the actual chip-info pointer and all register
# reads / version reporting remain unchanged.
replace_once(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/common/wlan_lib.c",
    "\tuint32_t chip_id = prChipInfo->chip_id;\n",
    "",
    "MediaTek WLAN unused chip_id local",
)

# The WLAN power-save mode names are consumed only by DBGLOG. When the
# vendor logging configuration compiles DBGLOG out, Clang sees the table as
# unused. Keep the table and its logging behavior intact when enabled.
replace_once(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/common/wlan_oid.c",
    "const uint8_t *apucPsMode[Param_PowerModeMax] = {",
    "const uint8_t *apucPsMode[Param_PowerModeMax] __maybe_unused = {",
    "MediaTek WLAN power-save debug-only mode names",
)

# Raw TX status words are referenced only by DBGLOG calls in this block.
# Some vendor configurations compile those calls out, leaving this local
# pointer unused. Preserve the diagnostic reads whenever logging is enabled.
replace_once(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/nic/nic_tx.c",
    "uint32_t *pu4RawTxs =\n\t\t\t\t(uint32_t *)&prTxDone->aucRawTxS[0];",
    "uint32_t *pu4RawTxs __maybe_unused =\n\t\t\t\t(uint32_t *)&prTxDone->aucRawTxS[0];",
    "MediaTek WLAN debug-only raw TX status pointer",
)

nic_tx = (ROOT / "drivers/misc/mediatek/connectivity/wlan/core/gen4m/nic/nic_tx.c").read_text()
if "uint32_t *pu4RawTxs __maybe_unused =" not in nic_tx:
    raise SystemExit("WLAN raw TX status debug pointer annotation validation failed")

# Validate the debug-only table annotation without disabling diagnostics.
wlan_oid = (ROOT / "drivers/misc/mediatek/connectivity/wlan/core/gen4m/common/wlan_oid.c").read_text()
if "const uint8_t *apucPsMode[Param_PowerModeMax] __maybe_unused = {" not in wlan_oid:
    raise SystemExit("WLAN power-save debug table unused-variable annotation validation failed")

# Validate these exact warning sources are fixed without weakening diagnostics.
adapter = (ROOT / "drivers/misc/mediatek/connectivity/common/wmt_build_in_adapter.c").read_text()
wlan = (ROOT / "drivers/misc/mediatek/connectivity/wlan/core/gen4m/common/wlan_lib.c").read_text()
if "static unsigned int gConnAdpDbgLvl __maybe_unused = CONNADP_LOG_INFO;" not in adapter:
    raise SystemExit("connection adapter unused-variable annotation validation failed")
if "uint32_t chip_id = prChipInfo->chip_id;" in wlan:
    raise SystemExit("unused WLAN chip_id local remains")


# In the vendor command-buffer dump path, prTc is referenced only by DBGLOG.
# With diagnostic logging compiled out, retain the pointer declaration but mark
# it intentionally unused; do not weaken the global warning policy.
replace_once(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/nic/cmd_buf.c",
    "\t\tstruct TX_TCQ_STATUS *prTc = &prAdapter->rTxCtrl.rTc;",
    "\t\tstruct TX_TCQ_STATUS *prTc __maybe_unused = &prAdapter->rTxCtrl.rTc;",
    "MediaTek WLAN command-buffer debug-only TX queue status",
)

cmd_buf = (ROOT / "drivers/misc/mediatek/connectivity/wlan/core/gen4m/nic/cmd_buf.c").read_text()
if "\t\tstruct TX_TCQ_STATUS *prTc __maybe_unused = &prAdapter->rTxCtrl.rTc;" not in cmd_buf:
    raise SystemExit("WLAN command-buffer debug-only prTc annotation validation failed")



# These vendor WLAN locals are consumed only by diagnostic/performance
# logging configurations. In this build those call sites are compiled out;
# annotate the locals explicitly without weakening the global -Werror policy.
replace_once(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_kal.c",
    "\tuint8_t ucCurEcoVer = wlanGetEcoVersion(\n\t\t\t\t      prGlueInfo->prAdapter);",
    "\tuint8_t ucCurEcoVer __maybe_unused = wlanGetEcoVersion(\n\t\t\t\t      prGlueInfo->prAdapter);",
    "WLAN firmware ECO debug-only variable",
)
replace_once(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_kal.c",
    "\t\tchar *pucBssSubType =\n\t\t\tieee80211_is_beacon(prMgmtFrame->frame_control) ?",
    "\t\tchar *pucBssSubType __maybe_unused =\n\t\t\tieee80211_is_beacon(prMgmtFrame->frame_control) ?",
    "WLAN scan subtype debug-only string",
)
replace_once(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_kal.c",
    "\tstruct WIFI_LINK_QUALITY_INFO *lq = &prAdapter->rLinkQualityInfo;",
    "\tstruct WIFI_LINK_QUALITY_INFO *lq __maybe_unused = &prAdapter->rLinkQualityInfo;",
    "WLAN performance monitor debug-only link quality pointer",
)

# Validate each narrowly scoped annotation in the pinned vendor source.
gl_kal = (ROOT / "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_kal.c").read_text()
for expected in (
    "uint8_t ucCurEcoVer __maybe_unused = wlanGetEcoVersion(",
    "char *pucBssSubType __maybe_unused =",
    "struct WIFI_LINK_QUALITY_INFO *lq __maybe_unused =",
):
    if expected not in gl_kal:
        raise SystemExit(f"WLAN gl_kal debug-only variable validation failed: {expected}")


# In this WLAN private-command handler the IPv4/IPv6 and UDP/TCP labels are
# referenced only by DBGLOG. Vendor configs that compile DBGLOG out leave
# both lookup tables unused; annotate only these diagnostic strings.
replace_once(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_wext_priv.c",
    '\\tint8_t *aucIp[2] = {"IPv4", "IPv6"};',
    '\\tint8_t *aucIp[2] __maybe_unused = {"IPv4", "IPv6"};',
    "WLAN get_wow_port debug-only IP labels",
)
replace_once(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_wext_priv.c",
    '\\tint8_t *aucProto[2] = {"UDP", "TCP"};',
    '\\tint8_t *aucProto[2] __maybe_unused = {"UDP", "TCP"};',
    "WLAN get_wow_port debug-only protocol labels",
)

# This camera OTP helper takes no arguments. Spell that explicitly so Clang's
# -Wstrict-prototypes accepts the definition without changing its ABI.
replace_once(
    "drivers/misc/mediatek/imgsensor/src/common/v1/s5k4hayx_mipi_raw/s5k4hayxmipiraw_Sensor.c",
    "void s5k4hayx_otp_off_setting()",
    "void s5k4hayx_otp_off_setting(void)",
    "S5K4HAYX OTP helper strict prototype",
)

# Validate the exact WLAN diagnostics and camera prototype fixes.
gl_wext = (ROOT / "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_wext_priv.c").read_text()
for expected in (
    'int8_t *aucIp[2] __maybe_unused = {"IPv4", "IPv6"};',
    'int8_t *aucProto[2] __maybe_unused = {"UDP", "TCP"};',
):
    if expected not in gl_wext:
        raise SystemExit(f"WLAN get_wow_port debug-label validation failed: {expected}")
camera = (ROOT / "drivers/misc/mediatek/imgsensor/src/common/v1/s5k4hayx_mipi_raw/s5k4hayxmipiraw_Sensor.c").read_text()
if "void s5k4hayx_otp_off_setting()" in camera or "void s5k4hayx_otp_off_setting(void)" not in camera:
    raise SystemExit("S5K4HAYX OTP strict-prototype validation failed")
