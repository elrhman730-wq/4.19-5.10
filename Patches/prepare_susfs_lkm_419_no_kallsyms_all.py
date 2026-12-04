#!/usr/bin/env python3
"""Resolve optional SUSFS data-symbol dependencies safely on 4.19.

The A13VE release is built without CONFIG_KALLSYMS_ALL. Data symbols such as
saved_boot_config and init_mm are therefore not reliable loader imports.
Resolve saved_boot_config at runtime and disable only that optional feature if
it is absent. For arm64 kernel mappings, use current->active_mm: TTBR1 kernel
mappings are shared by process address spaces.
"""
from pathlib import Path
import sys

root = Path(sys.argv[1] if len(sys.argv) > 1 else "susfs-lkm/kernel").resolve()

# saved_boot_config: replace a hard undefined data relocation with a runtime
# kallsyms lookup. If it is not present, cmdline/bootconfig spoofing is skipped.
p = root / "spoof_cmdline.c"
s = p.read_text()
if '#include "symbol_resolver.h"' not in s:
    anchor = '#include "susfs.h"'
    if s.count(anchor) != 1:
        raise SystemExit("spoof_cmdline include anchor mismatch")
    s = s.replace(anchor, anchor + '\n#include "symbol_resolver.h"', 1)

old = 'extern char *saved_boot_config;'
if s.count(old) != 1:
    raise SystemExit("saved_boot_config extern anchor mismatch")
s = s.replace(old, 'static char **saved_boot_config_ptr;', 1)

replacements = {
    'orig_boot_config = saved_boot_config;': 'orig_boot_config = *saved_boot_config_ptr;',
    'saved_boot_config = dup;': '*saved_boot_config_ptr = dup;',
    'saved_boot_config = orig_boot_config;': '*saved_boot_config_ptr = orig_boot_config;',
}
for old, new in replacements.items():
    if s.count(old) != 1:
        raise SystemExit(f"spoof_cmdline replacement anchor mismatch: {old}")
    s = s.replace(old, new, 1)

anchor = 'int susfs_spoof_cmdline_init(void)\n{\n\tint rc;'
new = '''int susfs_spoof_cmdline_init(void)
{
\tint rc;

\tsaved_boot_config_ptr = (char **)find_kernel_symbol_exact("saved_boot_config");
\tif (!saved_boot_config_ptr) {
\t\tSUSFS_LOGI("spoof_cmdline: unavailable (saved_boot_config absent from kallsyms)\\n");
\t\treturn 0;
\t}'''
if s.count(anchor) != 1:
    raise SystemExit("spoof_cmdline init anchor mismatch")
s = s.replace(anchor, new, 1)

anchor = '\tinfo = kzalloc(sizeof(*info), GFP_KERNEL);'
new = '''\tif (!saved_boot_config_ptr) {
\t\terr = -EOPNOTSUPP;
\t\tif (arg && *arg &&
\t\t    copy_to_user(&((struct st_susfs_spoof_cmdline_or_bootconfig __user *)*arg)->err,
\t\t\t\t &err, sizeof(err)))
\t\t\tpr_warn("cmdline supercall copy_to_user failed\\n");
\t\treturn;
\t}

\tinfo = kzalloc(sizeof(*info), GFP_KERNEL);'''
if s.count(anchor) != 1:
    raise SystemExit("spoof_cmdline supercall anchor mismatch")
s = s.replace(anchor, new, 1)
p.write_text(s)

# init_mm is not a dependable module import with KALLSYMS_ALL=n. The kernel
# half of the arm64 address space is shared in every active_mm; refuse a walk
# only if the current task has no active address space.
p = root / "patch_memory.c"
s = p.read_text()
if "#include <linux/sched.h>" not in s:
    anchor = "#include <linux/gfp.h>"
    if s.count(anchor) != 1:
        raise SystemExit("patch_memory include anchor mismatch")
    s = s.replace(anchor, anchor + "\n#include <linux/sched.h>", 1)
old = "    struct mm_struct *mm = &init_mm;"
new = """    struct mm_struct *mm = current->active_mm;
    if (!mm) {
        *err = -ESRCH;
        return 0;
    }"""
if s.count(old) != 1:
    raise SystemExit("patch_memory init_mm anchor mismatch")
s = s.replace(old, new, 1)
s = s.replace("walking the init_mm page tables", "walking the shared kernel mappings in active_mm", 1)
p.write_text(s)

# Remove both data relocations from the pre-init import guard.
p = root / "imports_guard.c"
s = p.read_text()
old = "/* The variable the bootconfig spoof republishes; nothing declares it in a header. */\nextern char *saved_boot_config;\n\n"
if s.count(old) != 1:
    raise SystemExit("imports_guard saved_boot_config declaration anchor mismatch")
s = s.replace(old, "", 1)
for line in ("    IMP_DATA(saved_boot_config),\n", "    IMP_DATA(init_mm),\n"):
    if s.count(line) != 1:
        raise SystemExit(f"imports_guard entry mismatch: {line.strip()}")
    s = s.replace(line, "", 1)
p.write_text(s)

# Fail closed if either symbol remains as a link-time import.
guard = (root / "imports_guard.c").read_text()
spoof = (root / "spoof_cmdline.c").read_text()
memory = (root / "patch_memory.c").read_text()
if "IMP_DATA(saved_boot_config)" in guard or "IMP_DATA(init_mm)" in guard:
    raise SystemExit("unavailable data symbol remains in imports_guard")
if "extern char *saved_boot_config;" in spoof or "saved_boot_config =" in spoof:
    raise SystemExit("saved_boot_config still has a direct data relocation")
if "&init_mm" in memory:
    raise SystemExit("init_mm still has a direct data relocation")

print("Applied safe 4.19 adaptation: saved_boot_config is runtime-resolved; bootconfig spoof is skipped if absent; patch_memory uses current->active_mm; no init_mm/saved_boot_config imports remain.")
