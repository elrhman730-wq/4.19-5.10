#!/usr/bin/env python3
"""Apply narrowly-scoped Linux 4.19 compatibility to SUSFS LKM v1.0.2.

This does not alter the kernel image. It adapts the external module source for
4.19 nofault accessors and resolves arm64 syscall-table addresses from the
4.19 el0_svc_handler call arguments when CONFIG_KALLSYMS_ALL is disabled.
"""
from pathlib import Path
import sys

root = Path(sys.argv[1]).resolve()
makefile = root / "Makefile"
fp = root / "susfs_fp_hook.c"
if not makefile.is_file() or not fp.is_file():
    raise SystemExit(f"not a SUSFS LKM kernel source directory: {root}")

compat = root / "susfs_compat.h"
compat.write_text(r'''/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SUSFS_COMPAT_419_H
#define __SUSFS_COMPAT_419_H

#include <linux/version.h>

#include <linux/slab.h>
#include <linux/rcupdate.h>
#include <linux/types.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#include <linux/uaccess.h>
#ifndef copy_from_kernel_nofault
#define copy_from_kernel_nofault(dst, src, size) probe_kernel_read((dst), (src), (size))
#endif
#ifndef copy_to_kernel_nofault
#define copy_to_kernel_nofault(dst, src, size) probe_kernel_write((dst), (src), (size))
#endif
#endif

/* Linux 4.19 task_work_add() takes a bool notify_resume argument. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
#ifndef TWA_RESUME
#define TWA_RESUME true
#endif
#endif

/* proc_ops was introduced in 5.6; map its fields onto 4.19 file_operations. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 6, 0)
#define proc_ops file_operations
#define proc_open open
#define proc_read read
#define proc_write write
#define proc_lseek llseek
#define proc_release release
#endif

/* kvfree_rcu() is newer than 4.19. The affected call sites run in sleepable
 * control paths (outside spinlocks); wait for readers, then release kvmalloc memory. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
#ifndef kvfree_rcu
#define kvfree_rcu(ptr, rhf) do { synchronize_rcu(); kvfree(ptr); } while (0)
#endif
#endif

#endif
''')

mk = makefile.read_text()
force_include = "ccflags-y += -include $(src)/susfs_compat.h"
if force_include not in mk:
    mk += "\n# A13VE Linux 4.19 nofault API compatibility.\n" + force_include + "\n"
    makefile.write_text(mk)

source = fp.read_text()
kallsyms_include = "#include <linux/kallsyms.h>"
if kallsyms_include not in source:
    include_anchor = "#include <linux/uaccess.h>"
    if source.count(include_anchor) != 1:
        raise SystemExit("linux/uaccess.h include anchor mismatch")
    source = source.replace(include_anchor, include_anchor + "\n" + kallsyms_include, 1)
anchor = "int susfs_fp_init(void)\n{"
helper = r'''
/*
 * Linux 4.19 A13VE compatibility:
 * CONFIG_KALLSYMS_ALL is disabled in the shipping a13ve_defconfig, so the
 * data symbol sys_call_table is not guaranteed to be present in kallsyms.
 * The 4.19 arm64 syscall entry passes sys_call_table directly as the fourth
 * argument to el0_svc_common(). Recover that address from the ADRP+ADD pair
 * in el0_svc_handler instead of guessing a kernel data address.
 */
static bool fp_table_candidate_valid(susfs_syscall_fn_t *table)
{
	static const int nr[] = { __NR_read, __NR_write, __NR_openat, __NR_close };
	int i, valid = 0;

	for (i = 0; i < ARRAY_SIZE(nr); i++) {
		susfs_syscall_fn_t entry;
		char name[KSYM_NAME_LEN];
		char *module = NULL;

		if (nr[i] >= __NR_syscalls)
			continue;
		if (copy_from_kernel_nofault(&entry, &table[nr[i]], sizeof(entry)))
			continue;
		if (!entry || (unsigned long)entry & 3)
			continue;
		if (ksu_symbol_name_of((unsigned long)entry, name, &module) > 0 &&
		    name[0] && !module)
			valid++;
	}
	return valid >= 3;
}

static susfs_syscall_fn_t *fp_resolve_table_from_handler(const char *handler)
{
	unsigned long fn = find_kernel_symbol_exact(handler);
	int i;

	if (!fn)
		return NULL;

	for (i = 0; i < 128; i++) {
		unsigned long pc = fn + i * sizeof(u32), page;
		u32 adrp;
		u32 rd;
		int j;

		if (copy_from_kernel_nofault(&adrp, (void *)pc, sizeof(adrp)))
			break;
		if ((adrp & 0x9f000000u) != 0x90000000u)
			continue;

		rd = adrp & 0x1fu;
		page = (pc & ~0xfffUL) +
		       ((unsigned long)(sign_extend64(((adrp >> 5) & 0x7ffffu) << 2 |
						      ((adrp >> 29) & 3u), 20)) << 12);

		/* The address materialization is adjacent on the 4.19 Clang build.
		 * Limit the look-ahead so unrelated later ADDs cannot be paired. */
		for (j = i + 1; j <= i + 4 && j < 128; j++) {
			u32 add;
			u32 rn, imm12;
			unsigned long candidate;

			if (copy_from_kernel_nofault(&add,
						     (void *)(fn + j * sizeof(u32)),
						     sizeof(add)))
				break;
			/* 64-bit ADD (immediate), without flags or subtraction. */
			if (!(add & 0x80000000u) ||
			    (add & 0x7f000000u) != 0x11000000u)
				continue;
			rn = (add >> 5) & 0x1fu;
			if (rn != rd)
				continue;
			imm12 = (add >> 10) & 0xfffu;
			candidate = page + ((unsigned long)imm12 <<
					    (((add >> 22) & 1u) ? 12 : 0));
			if (!IS_ALIGNED(candidate, sizeof(void *)))
				continue;
			if (fp_table_candidate_valid((susfs_syscall_fn_t *)candidate)) {
				pr_info("susfs_fp: recovered %s from %s ADRP+ADD at %px\n",
					handler, handler, (void *)candidate);
				return (susfs_syscall_fn_t *)candidate;
			}
		}
	}
	pr_warn("susfs_fp: could not recover syscall table from %s\n", handler);
	return NULL;
}

'''
if helper not in source:
    if source.count(anchor) != 1:
        raise SystemExit(f"susfs_fp_init anchor count was {source.count(anchor)}, expected 1")
    source = source.replace(anchor, helper + anchor, 1)

old = '''	if (!sys_call_table_ptr) {
		walked = ksu_resolve_symbol_for_functable_hook("sys_call_table");
		sys_call_table_ptr = (susfs_syscall_fn_t *)walked;
	}

	if (!sys_call_table_ptr) {'''
new = '''	if (!sys_call_table_ptr) {
		walked = ksu_resolve_symbol_for_functable_hook("sys_call_table");
		sys_call_table_ptr = (susfs_syscall_fn_t *)walked;
	}
	if (!sys_call_table_ptr)
		sys_call_table_ptr = fp_resolve_table_from_handler("el0_svc_handler");

	if (!sys_call_table_ptr) {'''
if old in source:
    source = source.replace(old, new, 1)
elif new not in source:
    raise SystemExit("could not find sys_call_table lookup block")

source = source.replace(
    'live = fp_live_table(sys_call_table_ptr, "do_el0_svc");',
    """live = fp_live_table(sys_call_table_ptr,
		find_kernel_symbol_exact("do_el0_svc") ? "do_el0_svc" : "el0_svc_handler");""",
    1
)

old_compat = '''	if (!compat_sys_call_table_ptr)
		compat_sys_call_table_ptr =
			(susfs_syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("compat_sys_call_table");
	if (compat_sys_call_table_ptr) {
		live = fp_live_table(compat_sys_call_table_ptr, "do_el0_svc_compat");'''
new_compat = '''	if (!compat_sys_call_table_ptr)
		compat_sys_call_table_ptr =
			(susfs_syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("compat_sys_call_table");
	if (!compat_sys_call_table_ptr)
		compat_sys_call_table_ptr =
			fp_resolve_table_from_handler("el0_svc_compat_handler");
	if (compat_sys_call_table_ptr) {
		live = fp_live_table(compat_sys_call_table_ptr,
			find_kernel_symbol_exact("do_el0_svc_compat") ?
			"do_el0_svc_compat" : "el0_svc_compat_handler");'''
if old_compat in source:
    source = source.replace(old_compat, new_compat, 1)
elif new_compat not in source:
    raise SystemExit("could not find compat_sys_call_table lookup block")

fp.write_text(source)

# Linux 4.19 predates arm64 BTI PSTATE definitions. Clearing BTYPE is harmless
# on these kernels and keeps the probe-return helper source-compatible.
header = root / "susfs.h"
hs = header.read_text()
mask_guard = """#ifndef PSR_BTYPE_MASK
#define PSR_BTYPE_MASK (0x3UL << 10)
#endif
"""
if "ifndef PSR_BTYPE_MASK" not in hs:
    anchor_h = "#include <linux/"
    pos = hs.find(anchor_h)
    if pos < 0:
        raise SystemExit("could not locate include section in susfs.h")
    line_end = hs.find("\n", pos)
    hs = hs[:line_end + 1] + "\n" + mask_guard + hs[line_end + 1:]
    header.write_text(hs)

# Module symbol namespaces were introduced after Linux 4.19. Keep the import
# on kernels that implement the macro, omit it on older kernels.
main = root / "susfs_main.c"
ms = main.read_text()
ns_start = ms.find("#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)\nMODULE_IMPORT_NS(")
if ns_start >= 0:
    ns_end_token = "MODULE_DESCRIPTION("
    ns_end = ms.find(ns_end_token, ns_start)
    if ns_end < 0:
        raise SystemExit("could not find module description after namespace import")
    ns_block = ms[ns_start:ns_end]
    if "#ifdef MODULE_IMPORT_NS" not in ns_block:
        wrapped = "#ifdef MODULE_IMPORT_NS\n" + ns_block + "#endif /* MODULE_IMPORT_NS */\n"
        ms = ms[:ns_start] + wrapped + ms[ns_end:]
        main.write_text(ms)
elif "MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);" in ms:
    # Handle a source variant with only the pre-6.13 spelling.
    ms = ms.replace(
        "MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);",
        "#ifdef MODULE_IMPORT_NS\nMODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);\n#endif /* MODULE_IMPORT_NS */",
        1)
    main.write_text(ms)
elif "MODULE_IMPORT_NS(" in ms and "#ifdef MODULE_IMPORT_NS" not in ms:
    raise SystemExit("unrecognized MODULE_IMPORT_NS source layout")


# Linux 4.19 arm64 syscall_get_arguments() takes (task, regs, start, count, args).
# Newer kernels accept the compact (task, regs, args) form used by SUSFS v1.0.2.
kstat = root / "susfs_kstat.c"
ks = kstat.read_text()
old_call = "syscall_get_arguments(current, (struct pt_regs *)regs, a);"
new_call = "syscall_get_arguments(current, (struct pt_regs *)regs, 0, 6, a);"
if old_call in ks:
    ks = ks.replace(old_call, new_call)
if old_call in ks:
    raise SystemExit("not all syscall_get_arguments calls were converted for Linux 4.19")
if new_call not in ks:
    raise SystemExit("expected syscall_get_arguments call sites were not found")
ks = ks.replace(
    'static_assert(offsetof(struct statx, stx_mnt_id) == 0x90, "statx.stx_mnt_id");',
    '/* Linux 4.19 statx reserves this offset; stx_mnt_id was added later. */'
)
kstat.write_text(ks)

# Linux 4.19 uses struct file_operations for procfs entries; proc_ops arrived
# in Linux 5.6. Keep both layouts selected by the target kernel version.
proc_old = """static const struct proc_ops kstat_proc_ops = {
\t.proc_open = kstat_proc_open,
\t.proc_read = seq_read,
\t.proc_write = kstat_proc_write,
\t.proc_lseek = seq_lseek,
\t.proc_release = single_release,
};"""
proc_new = """#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static const struct proc_ops kstat_proc_ops = {
\t.proc_open = kstat_proc_open,
\t.proc_read = seq_read,
\t.proc_write = kstat_proc_write,
\t.proc_lseek = seq_lseek,
\t.proc_release = single_release,
};
#else
static const struct file_operations kstat_proc_ops = {
\t.owner = THIS_MODULE,
\t.open = kstat_proc_open,
\t.read = seq_read,
\t.write = kstat_proc_write,
\t.llseek = seq_lseek,
\t.release = single_release,
};
#endif"""
if proc_old in ks:
    ks = ks.replace(proc_old, proc_new, 1)
elif proc_new not in ks:
    raise SystemExit("could not find expected kstat proc_ops definition")
ks = ks.replace("&kstat_proc_ops);", "&kstat_proc_ops);", 1)
kstat.write_text(ks)


# The forced Kbuild include is not reliable in every vendor 4.19 external-module
# invocation. Include this header explicitly in every translation unit so its
# compatibility aliases are active before any SUSFS/kernel declarations.
source_files = sorted(root.glob("*.c"))
if not source_files:
    raise SystemExit("no SUSFS translation units found")
for path in source_files:
    text = path.read_text()
    if '#include "susfs_compat.h"' in text:
        continue
    lines = text.splitlines(keepends=True)
    insert_at = 1 if lines and "SPDX-License-Identifier" in lines[0] else 0
    lines.insert(insert_at, '#include "susfs_compat.h"\n')
    path.write_text("".join(lines))

missing = [p.name for p in source_files if '#include "susfs_compat.h"' not in p.read_text()]
if missing:
    raise SystemExit("compat header not included by: " + ", ".join(missing))

# Fail closed if a future source file adds one of these APIs without a shim.
all_source = "\n".join(p.read_text() for p in source_files)
compat_text = compat.read_text()
for token, required, description in (
    ("kvfree_rcu(", "#define kvfree_rcu", "kvfree_rcu"),
    ("TWA_RESUME", "TWA_RESUME", "task_work notification"),
    ("struct proc_ops", "proc_ops file_operations", "procfs operations"),
):
    if token in all_source and required not in compat_text:
        raise SystemExit(f"{description} call sites exist without compatibility")

print(f"Applied Linux 4.19 compatibility to all {len(source_files)} SUSFS translation units.")

# Linux 4.19 declares kstrto* interfaces from linux/kernel.h; the separate
# linux/kstrtox.h header does not exist in this kernel tree. imports_guard.c
# already includes linux/kernel.h, so drop only the unavailable redundant include.
imports_guard = root / "imports_guard.c"
igs = imports_guard.read_text()
old_kstrtox = "#include <linux/kstrtox.h>"
if old_kstrtox in igs:
    igs = igs.replace(old_kstrtox, "", 1)
    imports_guard.write_text(igs)
elif old_kstrtox not in igs and "#include <linux/kernel.h>" not in igs:
    raise SystemExit("imports_guard has neither kstrtox nor kernel.h include")

# The import guard takes the address of fput; Linux 4.19 declares it in file.h.
if "#include <linux/file.h>" not in igs:
    include_anchor = "#include <linux/fs.h>"
    if igs.count(include_anchor) != 1:
        raise SystemExit("imports_guard fs.h include anchor mismatch")
    igs = igs.replace(include_anchor, include_anchor + "\n#include <linux/file.h>", 1)

# These imports were added after the target 4.19 API surface. They are only
# guard-table entries (not runtime SUSFS call sites), so do not reference names
# that the 4.19 headers cannot declare or that its vmlinux cannot provide.
old_arm64 = "    IMP_DATA(arm64_use_ng_mappings),"
new_arm64 = """#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
    IMP_DATA(arm64_use_ng_mappings),
#endif"""
if old_arm64 in igs:
    igs = igs.replace(old_arm64, new_arm64, 1)
elif new_arm64 not in igs:
    raise SystemExit("arm64_use_ng_mappings import entry not found")

old_nofault = "    IMP(copy_to_kernel_nofault),"
new_nofault = """#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
    IMP(copy_to_kernel_nofault),
#endif"""
if old_nofault in igs:
    igs = igs.replace(old_nofault, new_nofault, 1)
elif new_nofault not in igs:
    raise SystemExit("copy_to_kernel_nofault import entry not found")

imports_guard.write_text(igs)



# ---- structural Linux 4.19 adaptations (based on exact 4.19 source layout) ----
# path_notify is absent from the 4.19 LSM hook table. Guard every declaration,
# assertion, hook object, implementation and registration reference.
path_file = root / "sus_path.c"
ps = path_file.read_text()

def replace_once(text, old, new, label):
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"{label}: expected one exact source match, found {count}")
    return text.replace(old, new, 1)

ps = replace_once(
    ps,
    "static int sus_path_path_notify(const struct path *path, u64 mask,\n\t\t\t\tunsigned int obj_type);\n",
    "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)\nstatic int sus_path_path_notify(const struct path *path, u64 mask,\n\t\t\t\tunsigned int obj_type);\n#endif\n",
    "path_notify prototype")
path_assert = 'static_assert(__builtin_types_compatible_p(LSM_HOOK_FN_TYPE(path_notify),'
path_assert_start = ps.find(path_assert)
path_assert_end_token = '"path_notify hook signature mismatch");'
path_assert_end = ps.find(path_assert_end_token, path_assert_start)
if path_assert_start < 0 or path_assert_end < 0:
    raise SystemExit("path_notify static assertion source anchor mismatch")
path_assert_end += len(path_assert_end_token)
path_assert_block = ps[path_assert_start:path_assert_end]
ps = (ps[:path_assert_start] + "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)\n" +
      path_assert_block + "\n#endif" + ps[path_assert_end:])

ps = replace_once(
    ps,
    '''static struct ksu_lsm_hook sus_path_notify_hook =
\tKSU_LSM_HOOK_INSERT(path_notify, (void *)sus_path_path_notify);''',
    '''#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
static struct ksu_lsm_hook sus_path_notify_hook =
\tKSU_LSM_HOOK_INSERT(path_notify, (void *)sus_path_path_notify);
#endif''',
    "path_notify hook object")
impl = '''static int sus_path_path_notify(const struct path *path, u64 mask, unsigned int obj_type)
{
    /* inotify_add_watch and fanotify_mark arrive here; their callers do not run an
     * inode permission check on the target. */
    if (path && sus_path_dentry_hidden(path->dentry))
        return sus_path_meta_hit();
    SUS_LSM_PASS_ORIG(sus_path_notify_hook, path_notify, path, mask, obj_type);
    return 0;
}'''
ps = replace_once(ps, impl, "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)\n"+impl+"\n#endif", "path_notify implementation")
# Two hook arrays: init and teardown.
ps = ps.replace("            &sus_path_notify_hook,\n",
                "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)\n            &sus_path_notify_hook,\n#endif\n")
if "&sus_path_notify_hook" in ps and ps.count("#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)\n            &sus_path_notify_hook,") != 2:
    raise SystemExit("path_notify init/teardown references not both guarded")
path_file.write_text(ps)

# statx ABI: 4.19 exposes 14 u64 reserved slots beginning at byte 0x90.
# The newer stx_mnt_id occupies the first slot; access it without inventing a
# member in the old public struct.
mount_file = root / "sus_mount.c"
ms = mount_file.read_text()
if "SUS_STATX_MNT_ID_OFFSET" not in ms:
    anchor = '#include <linux/stat.h>     /* struct statx (stx_mnt_id) */'
    if ms.count(anchor) != 1:
        raise SystemExit("statx include anchor mismatch")
    ms = ms.replace(anchor, anchor + '''
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#define SUS_STATX_MNT_ID_OFFSET offsetof(struct statx, __spare2)
#else
#define SUS_STATX_MNT_ID_OFFSET offsetof(struct statx, stx_mnt_id)
#endif''', 1)
ms = ms.replace("offsetof(struct statx, stx_mnt_id)", "SUS_STATX_MNT_ID_OFFSET")
ms = ms.replace("#define SUS_STATX_MNT_ID_OFFSET SUS_STATX_MNT_ID_OFFSET",
                "#define SUS_STATX_MNT_ID_OFFSET offsetof(struct statx, stx_mnt_id)")
statx_compat_block = """#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#define SUS_STATX_MNT_ID_OFFSET offsetof(struct statx, __spare2)
#else
#define SUS_STATX_MNT_ID_OFFSET offsetof(struct statx, stx_mnt_id)
#endif"""
if statx_compat_block not in ms:
    raise SystemExit("statx compatibility member is not correctly version-guarded")
if ms.count("offsetof(struct statx, stx_mnt_id)") != 1:
    raise SystemExit("unexpected raw stx_mnt_id references outside the guarded compatibility definition")

# Linux 4.19 has a list-based namespace but no ns_lock or MNT_CURSOR.
# A module cannot safely walk a live namespace: namespace_sem is static in
# fs/namespace.c. Fail closed for 4.19 so no mount list is traversed or changed.
old_ns = '''#else
static bool sus_mount_ns_walk_begin(void)
{
    return true;\t/* the caller takes ns_lock instead */
}

static void sus_mount_ns_walk_end(void)
{
}

#define SUS_MOUNT_ITER_TYPE\t\tstruct list_head *
#define SUS_MOUNT_ITER_FOR(ns, it)\tfor ((it) = (ns)->list.next; (it) != &(ns)->list; (it) = (it)->next)
#define SUS_MOUNT_ITER_MOUNT(it)\tlist_entry((it), struct mount, mnt_list)
#define SUS_MOUNT_MNT_NOT_IN_NS(r, ns)\t((r)->mnt_ns != (ns) || ((r)->mnt.mnt_flags & MNT_CURSOR))
#endif'''
new_ns = '''#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
static bool sus_mount_ns_walk_begin(void)
{
    return true;\t/* the caller takes ns_lock instead */
}

static void sus_mount_ns_walk_end(void)
{
}

#define SUS_MOUNT_ITER_TYPE\t\tstruct list_head *
#define SUS_MOUNT_ITER_FOR(ns, it)\tfor ((it) = (ns)->list.next; (it) != &(ns)->list; (it) = (it)->next)
#define SUS_MOUNT_ITER_MOUNT(it)\tlist_entry((it), struct mount, mnt_list)
#define SUS_MOUNT_MNT_NOT_IN_NS(r, ns)\t((r)->mnt_ns != (ns) || ((r)->mnt.mnt_flags & MNT_CURSOR))
#else
static bool sus_mount_ns_walk_begin(void)
{
    return false; /* no exported lock protects a live 4.19 namespace walk */
}

static void sus_mount_ns_walk_end(void)
{
}

#define SUS_MOUNT_ITER_TYPE\t\tstruct list_head *
#define SUS_MOUNT_ITER_FOR(ns, it)\tfor ((it) = (ns)->list.next; (it) != &(ns)->list; (it) = (it)->next)
#define SUS_MOUNT_ITER_MOUNT(it)\tlist_entry((it), struct mount, mnt_list)
#define SUS_MOUNT_MNT_NOT_IN_NS(r, ns)\t((r)->mnt_ns != (ns))
#endif'''
ms = replace_once(ms, old_ns, new_ns, "4.19 mount namespace iterator")

# The primary namespace scanner has its own version guard. Linux 4.19 has no
# mnt_namespace::ns_lock at all; retain the lock only where the field exists
# (5.0 through 6.11). The 4.19 walk is already rejected by walk_begin().
old_lock = """#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
    spin_lock(&ns->ns_lock);
#endif"""
new_lock = """#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
    spin_lock(&ns->ns_lock);
#endif"""
old_unlock = """#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
    spin_unlock(&ns->ns_lock);
#endif"""
new_unlock = """#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
    spin_unlock(&ns->ns_lock);
#endif"""
ms = replace_once(ms, old_lock, new_lock, "namespace scanner ns_lock guard")
ms = replace_once(ms, old_unlock, new_unlock, "namespace scanner ns_unlock guard")


# Clone-learning function is also disabled on 4.19; its caller must never
# reach the list traversal without the unavailable namespace lock.
old_learn = '''static void sus_mount_learn_ns(struct mnt_namespace *ns)
{
    SUS_MOUNT_ITER_TYPE pos;'''
new_learn = '''static void sus_mount_learn_ns(struct mnt_namespace *ns)
{
    SUS_MOUNT_ITER_TYPE pos;
    if (!sus_mount_ns_walk_begin())
        return;'''
ms = replace_once(ms, old_learn, new_learn, "mount clone learner fail-closed")
ms = replace_once(ms, '''    spin_lock(&ns->ns_lock);
    SUS_MOUNT_ITER_FOR(ns, pos) {''',
                      '''#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
    spin_lock(&ns->ns_lock);
#endif
    SUS_MOUNT_ITER_FOR(ns, pos) {''',
                      "clone learner ns_lock")
ms = replace_once(ms, '''    spin_unlock(&ns->ns_lock);
    atomic_inc(&n_clone_walks);''',
                      '''#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
    spin_unlock(&ns->ns_lock);
#endif
    atomic_inc(&n_clone_walks);''',
                      "clone learner ns_unlock")
mount_file.write_text(ms)

# Linux 4.19 arm64 predates these pt_regs helpers. Their ABI uses x0
# for the return value and x0..x7 for syscall arguments.
compat = root / "susfs_compat.h"
cs = compat.read_text()
arm64_419 = r"""
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
#include <asm/ptrace.h>
#include <linux/uaccess.h>
#ifndef regs_set_return_value
#define regs_set_return_value(ptregs, value) ((ptregs)->regs[0] = (unsigned long)(value))
#endif
#ifndef regs_get_kernel_argument
#define regs_get_kernel_argument(ptregs, n) ((ptregs)->regs[(n)])
#endif
#ifndef copy_from_user_nofault
static inline long susfs_copy_from_user_nofault_419(void *dst,
                                                     const void __user *src,
                                                     size_t size)
{
    long ret;
    pagefault_disable();
    ret = __copy_from_user_inatomic(dst, src, size);
    pagefault_enable();
    return ret;
}
#define copy_from_user_nofault susfs_copy_from_user_nofault_419
#endif
#endif
"""
if "susfs_copy_from_user_nofault_419" not in cs:
    pos = cs.rfind("#endif")
    if pos < 0:
        raise SystemExit("compat header final guard missing")
    cs = cs[:pos] + arm64_419 + "\n" + cs[pos:]
    compat.write_text(cs)

for token in ("regs_set_return_value", "regs_get_kernel_argument", "copy_from_user_nofault"):
    if token not in compat.read_text():
        raise SystemExit("missing Linux 4.19 compatibility shim: " + token)
print("Completed Linux 4.19 mount guard and arm64 compatibility patch.")


# Linux 4.19 lacks openat2 RESOLVE_* lookup flags. Preserve the original
# syscall behavior instead of redirecting requests with weaker semantics.
or_entry = root / "susfs_or_entry.c"
oe = or_entry.read_text()
lookup_comment = "/* The lookup flags for the source path, translated the way the kernel translates them"
lookup_guard = """/* openat2 RESOLVE_* enforcement is not available on Linux 4.19. */
#if !defined(LOOKUP_NO_XDEV) || !defined(LOOKUP_NO_MAGICLINKS) || \\
    !defined(LOOKUP_NO_SYMLINKS) || !defined(LOOKUP_BENEATH) || \\
    !defined(LOOKUP_IN_ROOT)
#define SUSFS_OR_UNSUPPORTED_LOOKUP_RESOLVE (SUSFS_RESOLVE_NO_XDEV | \\
    SUSFS_RESOLVE_NO_MAGICLINKS | SUSFS_RESOLVE_NO_SYMLINKS | \\
    SUSFS_RESOLVE_BENEATH | SUSFS_RESOLVE_IN_ROOT)
#else
#define SUSFS_OR_UNSUPPORTED_LOOKUP_RESOLVE 0
#endif

"""
if lookup_guard not in oe:
    if oe.count(lookup_comment) != 1:
        raise SystemExit("openat2 lookup-flags comment anchor mismatch")
    oe = oe.replace(lookup_comment, lookup_guard + lookup_comment, 1)

mappings = (
    ("\tif (resolve & SUSFS_RESOLVE_NO_XDEV)\n\t\tlflags |= LOOKUP_NO_XDEV;",
     "#ifdef LOOKUP_NO_XDEV\n\tif (resolve & SUSFS_RESOLVE_NO_XDEV)\n\t\tlflags |= LOOKUP_NO_XDEV;\n#endif"),
    ("\tif (resolve & SUSFS_RESOLVE_NO_MAGICLINKS)\n\t\tlflags |= LOOKUP_NO_MAGICLINKS;",
     "#ifdef LOOKUP_NO_MAGICLINKS\n\tif (resolve & SUSFS_RESOLVE_NO_MAGICLINKS)\n\t\tlflags |= LOOKUP_NO_MAGICLINKS;\n#endif"),
    ("\tif (resolve & SUSFS_RESOLVE_NO_SYMLINKS)\n\t\tlflags |= LOOKUP_NO_SYMLINKS;",
     "#ifdef LOOKUP_NO_SYMLINKS\n\tif (resolve & SUSFS_RESOLVE_NO_SYMLINKS)\n\t\tlflags |= LOOKUP_NO_SYMLINKS;\n#endif"),
    ("\tif (resolve & SUSFS_RESOLVE_BENEATH)\n\t\tlflags |= LOOKUP_BENEATH;",
     "#ifdef LOOKUP_BENEATH\n\tif (resolve & SUSFS_RESOLVE_BENEATH)\n\t\tlflags |= LOOKUP_BENEATH;\n#endif"),
    ("\tif (resolve & SUSFS_RESOLVE_IN_ROOT)\n\t\tlflags |= LOOKUP_IN_ROOT;",
     "#ifdef LOOKUP_IN_ROOT\n\tif (resolve & SUSFS_RESOLVE_IN_ROOT)\n\t\tlflags |= LOOKUP_IN_ROOT;\n#endif"),
)
for old, new in mappings:
    if old in oe:
        oe = oe.replace(old, new, 1)
    elif new not in oe:
        raise SystemExit("openat2 lookup flag mapping anchor mismatch: " + old)

resolve_anchor = "\t\tif (how.resolve & ~SUSFS_OR_KNOWN_RESOLVE)\n\t\t\treturn SUSFS_OR_ENTRY_PASS;"
resolve_guard = resolve_anchor + (
    "\n\t\t/* 4.19 cannot enforce these RESOLVE_* constraints. */"
    "\n\t\tif (how.resolve & SUSFS_OR_UNSUPPORTED_LOOKUP_RESOLVE)"
    "\n\t\t\treturn SUSFS_OR_ENTRY_PASS;"
)
if resolve_guard not in oe:
    if oe.count(resolve_anchor) != 1:
        raise SystemExit("openat2 resolve validation anchor mismatch")
    oe = oe.replace(resolve_anchor, resolve_guard, 1)
or_entry.write_text(oe)
print("Applied openat2 fail-closed compatibility.")
