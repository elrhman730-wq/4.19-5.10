#!/usr/bin/env python3
"""Apply the missing upstream 4.19 compatibility backports required by the pinned Legion tree."""
from pathlib import Path
import re
import sys

root = Path(sys.argv[1]).resolve()

def edit(path, old, new, label):
    p = root / path
    s = p.read_text()
    # An empty replacement is a deletion; testing "" in s is always
    # true, which silently skipped the WLAN unused-variable removal.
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
     "struct delayed_call *done);\n#else  /* !CONFIG_FS_ENCRYPTION */",
     "struct delayed_call *done);\nint fscrypt_symlink_getattr(const struct path *path, struct kstat *stat);\n#else  /* !CONFIG_FS_ENCRYPTION */",
     "fscrypt declaration")
edit("include/linux/fscrypt.h",
     "\treturn ERR_PTR(-EOPNOTSUPP);\n}\n#endif\t/* !CONFIG_FS_ENCRYPTION */",
     "\treturn ERR_PTR(-EOPNOTSUPP);\n}\n\nstatic inline int fscrypt_symlink_getattr(const struct path *path,\n\t\t\t\t\t  struct kstat *stat)\n{\n\treturn -EOPNOTSUPP;\n}\n#endif\t/* !CONFIG_FS_ENCRYPTION */",
     "fscrypt disabled-config stub")

hooks = root / "fs/crypto/hooks.c"
hs = hooks.read_text()
if "int fscrypt_symlink_getattr(const struct path *path, struct kstat *stat)" not in hs:
    helper = r'''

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
'''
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
    helper = r'''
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
'''
    bs = bs.replace(anchor, anchor + helper, 1)
bs = bs.replace("pid = pidfd_get_pid(fd, &f_flags);", "pid = bpf_pidfd_get_pid(fd, &f_flags);")
if "pid = pidfd_get_pid(fd, &f_flags);" in bs:
    raise SystemExit("pidfd call replacement incomplete")
bpf.write_text(bs)
print("applied: BPF pidfd_get_pid compatibility")


# Fix two independent strict-Clang build failures in the vendor 4.19 tree.
def patch_exact(path, old, new, label, *extra_labels):
    if extra_labels:
        label = extra_labels[-1]
    p = root / path
    s = p.read_text()
    # Empty replacement means deletion; never use "" in s as an
    # idempotency test because it is always true.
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

# Strict Clang treats vendor-only diagnostic locals and 32-bit pointer
# formatting as errors on arm64. Preserve the diagnostic output correctly.

# The connectivity adapter exposes a debug-level variable only when its
# optional debug path is enabled. The A13VE defconfig leaves that path off.
patch_exact(
    "drivers/misc/mediatek/connectivity/common/wmt_build_in_adapter.c",
    "static unsigned int gConnAdpDbgLvl = CONNADP_LOG_INFO;\n",
    "",
    "remove unused connectivity adapter debug level"
)

patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/common/wlan_lib.c",
    "\tuint32_t chip_id = prChipInfo->chip_id;\n",
    "",
    "remove unused WLAN chip_id local"
)
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/nic/cmd_buf.c",
    "\t\tstruct TX_TCQ_STATUS *prTc = &prAdapter->rTxCtrl.rTc;\n",
    "\t\tstruct TX_TCQ_STATUS *prTc = &prAdapter->rTxCtrl.rTc;\n\t\t(void)prTc;\n",
    "keep TCQ status variable used when DBGLOG is compiled out"
)

patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/nic/nic_tx.c",
    "\t\t\tuint32_t *pu4RawTxs =\n\t\t\t\t(uint32_t *)&prTxDone->aucRawTxS[0];\n",
    "",
    "remove unused WLAN raw TX status pointer"
)

patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/common/wlan_oid.c",
    "\tconst uint8_t *apucPsMode[Param_PowerModeMax] = {\n\t\t(uint8_t *) \"CAM\",\n\t\t(uint8_t *) \"MAX PS\",\n\t\t(uint8_t *) \"FAST PS\"\n\t};\n",
    "",
    "remove unused WLAN power-save labels"
)
patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    "(u32)data_64ptr",
    "(u32)(uintptr_t)data_64ptr",
    "temporary DPMAIF descriptor pointer cast"
)
patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    "(u32)data_8ptr",
    "(u32)(uintptr_t)data_8ptr",
    "temporary DPMAIF tail pointer cast"
)
patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    '"%08X(%04d): %016llX %016llX %016llX %016llX %016llX %016llX %016llX %016llX\\n",',
    '"%p(%04d): %016llX %016llX %016llX %016llX %016llX %016llX %016llX %016llX\\n",',
    "print full DPMAIF descriptor pointer"
)
patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    '"%08X(%04d):",',
    '"%p(%04d):",',
    "print full DPMAIF tail pointer"
)
patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    "(u32)(uintptr_t)data_64ptr",
    "data_64ptr",
    "pass native DPMAIF descriptor pointer to percent-p"
)
patch_exact(
    "drivers/misc/mediatek/eccci/hif/ccci_hif_dpmaif.c",
    "(u32)(uintptr_t)data_8ptr",
    "data_8ptr",
    "pass native DPMAIF tail pointer to percent-p"
)

patch_exact(
    "drivers/misc/mediatek/aee/mrdump/mboot_params.c",
    "#include <linux/init.h>",
    "#include <linux/init.h>\n#include <linux/kernel.h>",
    "/* Use the kernel's ARRAY_SIZE() macro from linux/kernel.h. */",
    "remove conflicting array_size macro"
)
p = root / "drivers/misc/mediatek/aee/mrdump/mboot_params.c"
s = p.read_text()
if "array_size(aee_rr_" in s:
    s = re.sub(r"array_size\((aee_rr_[A-Za-z0-9_]+)\)", r"ARRAY_SIZE(\1)", s)
# Drop the vendor-local macro that collides with the 4.19 kernel header.
s = re.sub(r"(?m)^#\s*define\s+array_size\b[^\n]*(?:\\\n[^\n]*)*\n?", "", s)
p.write_text(s)
print("applied: normalize AEE array-size macro")

patch_exact(
    "drivers/media/v4l2-core/v4l2-mem2mem.c",
    "ret = vb2_prepare_buf(vq, buf, NULL);",
    "ret = vb2_prepare_buf(vq, vdev->v4l2_dev->mdev, buf);",
    "pass media_device to vb2_prepare_buf"
)

# The vendor WLAN driver's diagnostic locals are referenced only by DBGLOG/log_dbg.
# Those macros compile away in this A13VE configuration, so retain the diagnostics
# while marking the locals intentionally consumed for strict Clang -Werror builds.
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_kal.c",
    "\tuint8_t ucCurEcoVer = wlanGetEcoVersion(\n\t\t\t\t      prGlueInfo->prAdapter);\n\tu_int8_t fgResult = FALSE;\n\tint ret;\n",
    "\tuint8_t ucCurEcoVer = wlanGetEcoVersion(\n\t\t\t\t      prGlueInfo->prAdapter);\n\tu_int8_t fgResult = FALSE;\n\tint ret;\n\t(void)ucCurEcoVer;\n",
    "place firmware ECO diagnostic use after all declarations (C90)"
)
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_kal.c",
    "\t\tchar *pucBssSubType =\n\t\t\tieee80211_is_beacon(prMgmtFrame->frame_control) ?\n\t\t\t\"beacon\" : \"probe_resp\";\n",
    "\t\tchar *pucBssSubType =\n\t\t\tieee80211_is_beacon(prMgmtFrame->frame_control) ?\n\t\t\t\"beacon\" : \"probe_resp\";\n\t\t(void)pucBssSubType;\n",
    "retain scan subtype diagnostic local when log_dbg is disabled"
)
patch_exact(
    "drivers/misc/mediatek/connectivity/wlan/core/gen4m/os/linux/gl_kal.c",
    "\tstruct WIFI_LINK_QUALITY_INFO *lq = &prAdapter->rLinkQualityInfo;\n\tOS_SYSTIME now, last;\n\tint32_t period;\n\tuint8_t i, j;\n\tsigned long txDiffBytes[BSS_DEFAULT_NUM],\n\t\t    rxDiffBytes[BSS_DEFAULT_NUM],\n\t\t    rxDiffPkts[BSS_DEFAULT_NUM],\n\t\t    txDiffPkts[BSS_DEFAULT_NUM];\n\tunsigned long lastTxBytes, lastRxBytes, lastTxPkts, lastRxPkts;\n\tunsigned long currentTxBytes, currentRxBytes;\n\tunsigned long currentTxPkts, currentRxPkts;\n\tuint64_t throughput = 0;\n\tchar *buf = NULL, *head1, *head2, *head3, *head4;\n\tchar *pos = NULL, *end = NULL;\n\tuint32_t slen;\n",
    "\tstruct WIFI_LINK_QUALITY_INFO *lq = &prAdapter->rLinkQualityInfo;\n\tOS_SYSTIME now, last;\n\tint32_t period;\n\tuint8_t i, j;\n\tsigned long txDiffBytes[BSS_DEFAULT_NUM],\n\t\t    rxDiffBytes[BSS_DEFAULT_NUM],\n\t\t    rxDiffPkts[BSS_DEFAULT_NUM],\n\t\t    txDiffPkts[BSS_DEFAULT_NUM];\n\tunsigned long lastTxBytes, lastRxBytes, lastTxPkts, lastRxPkts;\n\tunsigned long currentTxBytes, currentRxBytes;\n\tunsigned long currentTxPkts, currentRxPkts;\n\tuint64_t throughput = 0;\n\tchar *buf = NULL, *head1, *head2, *head3, *head4;\n\tchar *pos = NULL, *end = NULL;\n\tuint32_t slen;\n\t(void)lq;\n",
    "place link quality diagnostic use after all declarations (C90)"
)
