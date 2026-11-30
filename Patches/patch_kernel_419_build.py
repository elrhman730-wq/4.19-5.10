#!/usr/bin/env python3
"""Apply the missing upstream 4.19 compatibility backports required by the pinned Legion tree."""
from pathlib import Path
import re
import sys

root = Path(sys.argv[1]).resolve()

def edit(path, old, new, label):
    old = old.replace("\\n", "\n").replace("\\t", "\t")
    new = new.replace("\\n", "\n").replace("\\t", "\t")
    p = root / path
    s = p.read_text()
    if new and new in s:
        print("already applied:", label)
        return
    if old not in s:
        if not new:
            print("already applied:", label)
            return
        raise SystemExit("patch anchor missing for " + label + " in " + path)
    p.write_text(s.replace(old, new, 1))
    print("applied:", label)

# The vendor cred struct uses atomic_long_t; upstream atomic_inc_not_zero
# only accepts atomic_t and fails on arm64 Clang with -Werror.
edit("kernel/cred.c",
     "while (!atomic_inc_not_zero(&((struct cred *)cred)->usage));",
     "while (!atomic_long_inc_not_zero(&((struct cred *)cred)->usage));",
     "cred usage atomic_long API")

# Backport the stable 4.19 fscrypt encrypted-symlink getattr helper.
edit("include/linux/fscrypt.h",
     "struct delayed_call *done);\\n#else  /* !CONFIG_FS_ENCRYPTION */",
     "struct delayed_call *done);\\nint fscrypt_symlink_getattr(const struct path *path, struct kstat *stat);\\n#else  /* !CONFIG_FS_ENCRYPTION */",
     "fscrypt declaration")
edit("include/linux/fscrypt.h",
     "\\treturn ERR_PTR(-EOPNOTSUPP);\\n}\\n#endif\\t/* !CONFIG_FS_ENCRYPTION */",
     "\\treturn ERR_PTR(-EOPNOTSUPP);\\n}\\n\\nstatic inline int fscrypt_symlink_getattr(const struct path *path,\\n\\t\\t\\t\\t\\t  struct kstat *stat)\\n{\\n\\treturn -EOPNOTSUPP;\\n}\\n#endif\\t/* !CONFIG_FS_ENCRYPTION */",
     "fscrypt disabled-config stub")

hooks = root / "fs/crypto/hooks.c"
hs = hooks.read_text()
if "int fscrypt_symlink_getattr(const struct path *path, struct kstat *stat)" not in hs:
    helper = r"""

/*
 * Backport of fscrypt_symlink_getattr() from the Linux 4.19 stable series.
 * Report the plaintext/no-key-visible target length, not ciphertext length.
 */
int fscrypt_symlink_getattr(const struct path *path, struct kstat *stat)
{
	struct dentry *dentry = path->dentry;
	struct inode *inode = d_inode(dentry);
	const char *link;
	DEFINE_DELAYED_CALL(done);

	link = READ_ONCE(inode->i_link);
	if (!link) {
		link = inode->i_op->get_link(dentry, inode, &done);
		if (IS_ERR(link))
			return PTR_ERR(link);
	}
	stat->size = strlen(link);
	do_delayed_call(&done);
	return 0;
}
EXPORT_SYMBOL_GPL(fscrypt_symlink_getattr);
"""
    hooks.write_text(hs.rstrip() + helper + "\n")
    print("applied: fscrypt implementation")
else:
    print("already applied: fscrypt implementation")

# Match rmap_walk_control's two-argument callback without changing the
# exported one-argument page_lock_anon_vma_read() API.
rmap = root / "mm/rmap.c"
rs = rmap.read_text()
wrapper = """/* 4.19 callback adapter for rmap_walk_control. */
static struct anon_vma *page_lock_anon_vma_read_compat(
		struct page *page, struct rmap_walk_control *rwc)
{
	return page_lock_anon_vma_read(page);
}

"""
if "page_lock_anon_vma_read_compat(" not in rs:
    anchor = "int page_referenced(struct page *page,"
    if anchor not in rs:
        raise SystemExit("rmap insertion anchor missing")
    rs = rs.replace(anchor, wrapper + anchor, 1)
rs = rs.replace(".anon_lock = page_lock_anon_vma_read,", ".anon_lock = page_lock_anon_vma_read_compat,")
if ".anon_lock = page_lock_anon_vma_read," in rs:
    raise SystemExit("not all rmap callback assignments were converted")
rmap.write_text(rs)
print("applied: rmap callback signature adapter")

# pidfd_get_pid() was added after this tree's pidfd backport. Recreate its
# semantics locally: validate pidfd_fops, take a pid reference, return flags.
bpf = root / "kernel/bpf/bpf_task_storage.c"
bs = bpf.read_text()
if "static struct pid *bpf_pidfd_get_pid(" not in bs:
    anchor = "#include <linux/fdtable.h>\n"
    if anchor not in bs:
        raise SystemExit("bpf pidfd include anchor missing")
    helper = r"""
#include <linux/file.h>

/* Linux 4.19 pidfd compatibility: pidfd file->private_data owns a pid ref. */
static struct pid *bpf_pidfd_get_pid(int fd, unsigned int *flags)
{
	struct fd f = fdget(fd);
	struct pid *pid;

	if (!f.file)
		return ERR_PTR(-EBADF);
	if (f.file->f_op != &pidfd_fops) {
		fdput(f);
		return ERR_PTR(-EBADF);
	}
	*flags = f.file->f_flags;
	pid = get_pid(f.file->private_data);
	fdput(f);
	return pid;
}
"""
    bs = bs.replace(anchor, anchor + helper, 1)
bs = bs.replace("pid = pidfd_get_pid(fd, &f_flags);", "pid = bpf_pidfd_get_pid(fd, &f_flags);")
if "pid = pidfd_get_pid(fd, &f_flags);" in bs:
    raise SystemExit("pidfd call replacement incomplete")
bpf.write_text(bs)
print("applied: BPF pidfd_get_pid compatibility")

def patch_exact(path, old, new, label, *extra_labels):
    if "ccci_hif_dpmaif.c" not in path:
        old = old.replace("\\n", "\n").replace("\\t", "\t")
        new = new.replace("\\n", "\n").replace("\\t", "\t")
    if extra_labels:
        label = extra_labels[-1]
    p = root / path
    s = p.read_text()
    if new and new in s:
        print("already applied:", label)
        return
    if old not in s:
        if not new:
            print("already applied:", label)
            return
        raise SystemExit("patch anchor missing for " + label + " in " + path)
    p.write_text(s.replace(old, new, 1))
    print("applied:", label)

# Strict Clang compatibility fixes for the vendor 4.19 source.
patch_exact(
    "drivers/misc/mediatek/connectivity/common/wmt_build_in_adapter.c",
    "static unsigned int gConnAdpDbgLvl = CONNADP_LOG_INFO;\\n",
    "", "remove unused connectivity adapter debug level")

patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/common/wlan_lib.c",
    "\\tuint32_t chip_id = prChipInfo->chip_id;\\n",
    "", "remove unused WLAN chip_id local")

patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/nic/cmd_buf.c",
    "\\t\\tstruct TX_TCQ_STATUS *prTc = &prAdapter->rTxCtrl.rTc;\\n",
    "\\t\\tstruct TX_TCQ_STATUS *prTc = &prAdapter->rTxCtrl.rTc;\\n\\t\\t(void)prTc;\\n",
    "keep TCQ status variable used when DBGLOG is compiled out")

patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/nic/nic_tx.c",
    "\\t\\t\\tuint32_t *pu4RawTxs =\\n\\t\\t\\t\\t(uint32_t *)&prTxDone->aucRawTxS[0];\\n",
    "", "remove unused WLAN raw TX status pointer")

patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/common/wlan_oid.c",
    r"""\tconst uint8_t *apucPsMode[Param_PowerModeMax] = {
\t\t(uint8_t *) "CAM",
\t\t(uint8_t *) "MAX PS",
\t\t(uint8_t *) "FAST PS"
\t};
""",
    "", "remove unused WLAN power-save labels")

patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    "(u32)data_64ptr", "(u32)(uintptr_t)data_64ptr",
    "temporary DPMAIF descriptor pointer cast")
patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    "(u32)data_8ptr", "(u32)(uintptr_t)data_8ptr",
    "temporary DPMAIF tail pointer cast")
patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    '"%08X(%04d): %016llX %016llX %016llX %016llX %016llX %016llX %016llX %016llX\\n",',
    '"%p(%04d): %016llX %016llX %016llX %016llX %016llX %016llX %016llX %016llX\\n",',
    "print full DPMAIF descriptor pointer")
patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    '"%08X(%04d):",', '"%p(%04d):",',
    "print full DPMAIF tail pointer")
patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    "(u32)(uintptr_t)data_64ptr", "data_64ptr",
    "pass native DPMAIF descriptor pointer to percent-p")
patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    "(u32)(uintptr_t)data_8ptr", "data_8ptr",
    "pass native DPMAIF tail pointer to percent-p")

# Fix the vendor-local array_size macro conflicting with modern kernel headers.
p = root / "drivers/misc/mediatek/aee/mrdump/mboot_params.c"
s = p.read_text()
if "#include <linux/kernel.h>" not in s:
    s = s.replace("#include <linux/init.h>", "#include <linux/init.h>\n#include <linux/kernel.h>", 1)
s = re.sub(r"(?m)^\s*#\s*define\s+array_size\b[^\n]*\n?", "", s)
s = re.sub(r"\barray_size\((aee_rr_[A-Za-z0-9_]+)\)", r"ARRAY_SIZE(\1)", s)
p.write_text(s)
print("applied: replace vendor array_size macro with ARRAY_SIZE")

patch_exact(
    "drivers/media/v4l2-core/v4l2-mem2mem.c",
    "ret = vb2_prepare_buf(vq, buf, NULL);",
    "ret = vb2_prepare_buf(vq, vdev->v4l2_dev->mdev, buf);",
    "pass media_device to vb2_prepare_buf")

patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_kal.c",
    "\\tuint8_t ucCurEcoVer = wlanGetEcoVersion(\\n\\t\\t\\t\\t      prGlueInfo->prAdapter);\\n\\tu_int8_t fgResult = FALSE;\\n\\tint ret;\\n",
    "\\tuint8_t ucCurEcoVer = wlanGetEcoVersion(\\n\\t\\t\\t\\t      prGlueInfo->prAdapter);\\n\\tu_int8_t fgResult = FALSE;\\n\\tint ret;\\n\\t(void)ucCurEcoVer;\\n",
    "place firmware ECO diagnostic use after all declarations (C90)")
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_kal.c",
    '\t\tchar *pucBssSubType =\n\t\t\tieee80211_is_beacon(prMgmtFrame->frame_control) ?\n\t\t\t"beacon" : "probe_resp";\n',
    '\t\tchar *pucBssSubType =\n\t\t\tieee80211_is_beacon(prMgmtFrame->frame_control) ?\n\t\t\t"beacon" : "probe_resp";\n\t\t(void)pucBssSubType;\n',
    "retain scan subtype diagnostic local when log_dbg is disabled")
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_kal.c",
    "\\tstruct WIFI_LINK_QUALITY_INFO *lq = &prAdapter->rLinkQualityInfo;\\n\\tOS_SYSTIME now, last;\\n\\tint32_t period;\\n\\tuint8_t i, j;\\n\\tsigned long txDiffBytes[BSS_DEFAULT_NUM],\\n\\t\\t    rxDiffBytes[BSS_DEFAULT_NUM],\\n\\t\\t    rxDiffPkts[BSS_DEFAULT_NUM],\\n\\t\\t    txDiffPkts[BSS_DEFAULT_NUM];\\n\\tunsigned long lastTxBytes, lastRxBytes, lastTxPkts, lastRxPkts;\\n\\tunsigned long currentTxBytes, currentRxBytes;\\n\\tunsigned long currentTxPkts, currentRxPkts;\\n\\tuint64_t throughput = 0;\\n\\tchar *buf = NULL, *head1, *head2, *head3, *head4;\\n\\tchar *pos = NULL, *end = NULL;\\n\\tuint32_t slen;\\n",
    "\\tstruct WIFI_LINK_QUALITY_INFO *lq = &prAdapter->rLinkQualityInfo;\\n\\tOS_SYSTIME now, last;\\n\\tint32_t period;\\n\\tuint8_t i, j;\\n\\tsigned long txDiffBytes[BSS_DEFAULT_NUM],\\n\\t\\t    rxDiffBytes[BSS_DEFAULT_NUM],\\n\\t\\t    rxDiffPkts[BSS_DEFAULT_NUM],\\n\\t\\t    txDiffPkts[BSS_DEFAULT_NUM];\\n\\tunsigned long lastTxBytes, lastRxBytes, lastTxPkts, lastRxPkts;\\n\\tunsigned long currentTxBytes, currentRxBytes;\\n\\tunsigned long currentTxPkts, currentRxPkts;\\n\\tuint64_t throughput = 0;\\n\\tchar *buf = NULL, *head1, *head2, *head3, *head4;\\n\\tchar *pos = NULL, *end = NULL;\\n\\tuint32_t slen;\\n\\t(void)lq;\\n",
    "place link quality diagnostic use after all declarations (C90)")

# The latest CI failure: these two labels are only used in DBGLOG calls,
# which compile away in the A13VE config. Remove the dead locals.
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_wext_priv.c",
    '\tint8_t *aucIp[2] = {"IPv4", "IPv6"};\n\tint8_t *aucProto[2] = {"UDP", "TCP"};\n',
    "", "remove unused WOW IP/protocol diagnostic label arrays")

# In this vendor driver DBGLOG may compile away, leaving fgResult unused.
# Keep the original control-flow and explicitly consume diagnostic locals.
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_rst.c",
    "\\tint32_t ret;\\n#if CFG_WMT_RESET_API_SUPPORT\\n\\t/* wlanOnAtReset(); */\\n\\tret = wifi_reset_end(rst->rst_data);",
    "\\tint32_t ret;\\n#if CFG_WMT_RESET_API_SUPPORT\\n\\t/* wlanOnAtReset(); */\\n\\tret = wifi_reset_end(rst->rst_data);\\n\\t(void)ret;",
    "mark reset return consumed for conninfra-disabled builds")
# Consume the final diagnostic local even when DBGLOG compiles away.
gl_rst = root / "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_rst.c"
gs = gl_rst.read_text()
if "(void)fgResult;" not in gs:
    lines = gs.splitlines()
    for index, line in enumerate(lines):
        if "DBGLOG" in line and "flow end, fgResult=%d" in line:
            lines.insert(index + 1, "\t(void)fgResult;")
            break
    else:
        raise SystemExit("could not locate final fgResult diagnostic in gl_rst.c")
    gl_rst.write_text("\n".join(lines) + "\n")
    print("applied: retain reset result across compiled-out DBGLOG")
else:
    print("already applied: retain reset result across compiled-out DBGLOG")


# Strict-prototype cleanup in the S5K4HAYX OTP helper. The function takes
# no arguments; spelling (void) preserves its ABI and call behavior.
patch_exact(
    "drivers/misc/mediatek/imgsensor/src/common/v1/s5k4hayx_mipi_raw/s5k4hayxmipiraw_Sensor.c",
    "void s5k4hayx_otp_off_setting()\\n",
    "void s5k4hayx_otp_off_setting(void)\\n",
    "use strict prototype for S5K4HAYX OTP helper")

# rStatus is referenced only by DBGLOG in this testmode error path; DBGLOG
# may compile away in this device config. Keep the original diagnostic and
# explicitly mark the value consumed without changing runtime behavior.
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_cfg80211.c",
    "\\tuint32_t rStatus = WLAN_STATUS_SUCCESS;\\n\\tint32_t READY_TO_BEAM = 0;\\n",
    "\\tuint32_t rStatus = WLAN_STATUS_SUCCESS;\\n\\tint32_t READY_TO_BEAM = 0;\\n",
    "preserve testmode status variable")
# Insert after the function's ASSERTs (after declarations, C90-safe).
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_cfg80211.c",
    "\\tASSERT(wiphy);\\n\\tASSERT(prGlueInfo);\\n\\n\\tskb = cfg80211_testmode_alloc_reply_skb(wiphy,",
    "\\tASSERT(wiphy);\\n\\tASSERT(prGlueInfo);\\n\\t(void)rStatus;\\n\\n\\tskb = cfg80211_testmode_alloc_reply_skb(wiphy,",
    "consume testmode status when DBGLOG is disabled")


# The three statistics label arrays below are consumed only by DBGLOG.
# In the A13VE production config DBGLOG is compiled out, so Clang sees
# them as unused. Keep the diagnostic strings intact and mark the arrays
# as intentionally optional; this changes no runtime behavior.
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_vendor.c",
    "\\tstatic const char * const s[STATS_LLS_WIFI_AC_MAX] = {",
    "\\tstatic const char * const s[STATS_LLS_WIFI_AC_MAX] __maybe_unused = {",
    "preserve optional WLAN AC diagnostic labels")
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_vendor.c",
    "\\tstatic const char * const type[STATS_LLS_WIFI_PEER_INVALID + 1] = {",
    "\\tstatic const char * const type[STATS_LLS_WIFI_PEER_INVALID + 1] __maybe_unused = {",
    "preserve optional WLAN peer diagnostic labels")
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_vendor.c",
    "\\tstatic const char * const preamble[] = {",
    "\\tstatic const char * const preamble[] __maybe_unused = {",
    "preserve optional WLAN rate diagnostic labels")


# This netdev-state string table is referenced only by WLAN debug logging.
# DBGLOG is compiled out in the production configuration, making the table
# unused under Clang -Werror. Preserve all strings and mark it optional.
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/platform.c",
    "static const uint8_t *apucDebugNetdevState[] = {",
    "static const uint8_t *apucDebugNetdevState[] __maybe_unused = {",
    "preserve optional WLAN netdev diagnostic state labels")


# NFC Beam parameters are used only by DBGLOG in this branch. When DBGLOG
# compiles out, retain the pointer declaration and explicitly consume it.
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_p2p_cfg80211.c",
    "\\t\\t\\t\\t(struct NL80211_DRIVER_SET_NFC_PARAMS *)\\n\\t\\t\\t\\tdata;\\n",
    "\\t\\t\\t\\t(struct NL80211_DRIVER_SET_NFC_PARAMS *)\\n\\t\\t\\t\\tdata;\\n\\t\\t\\t\\t(void)prParams;\\n",
    "consume NFC diagnostic parameter when DBGLOG is disabled")
