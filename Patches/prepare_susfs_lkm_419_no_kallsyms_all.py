#!/usr/bin/env python3
"""A13VE 4.19 adaptation for kernels built without CONFIG_KALLSYMS_ALL.

- Disable only bootconfig spoofing, whose saved_boot_config data pointer is
  intentionally absent from kallsyms when KALLSYMS_ALL=n.
- Walk kernel mappings through current->active_mm instead of importing init_mm.
  On arm64 4.19 the kernel half of the address space is shared by all mms.
"""
from pathlib import Path
import sys

root = Path(sys.argv[1] if len(sys.argv) > 1 else "susfs-lkm/kernel").resolve()

def replace_once(path, old, new, label):
    p = root / path
    data = p.read_text()
    n = data.count(old)
    if n != 1:
        raise SystemExit(f"{label}: expected exactly one anchor in {path}, found {n}")
    p.write_text(data.replace(old, new, 1))

# saved_boot_config is a data symbol. It is not exported and is omitted from
# /proc/kallsyms when CONFIG_KALLSYMS_ALL=n. Keep the ABI handler, but return
# -EOPNOTSUPP for this one optional feature instead of emitting an unresolvable
# strong relocation that prevents the whole LKM from loading.
p = root / "spoof_cmdline.c"
s = p.read_text()
anchor = "/* unexported static var; ksud insmod relocates it via kallsyms */"
if anchor not in s:
    raise SystemExit("spoof_cmdline saved_boot_config anchor missing")
stub = r"""
#ifndef CONFIG_KALLSYMS_ALL
int susfs_spoof_cmdline_init(void)
{
    SUSFS_LOGI("spoof_cmdline: disabled (CONFIG_KALLSYMS_ALL=n; saved_boot_config is not resolvable)\\n");
    return -EOPNOTSUPP;
}

void susfs_spoof_cmdline_exit(void)
{
}

void susfs_spoof_cmdline_supercall(void __user **arg)
{
    int err = -EOPNOTSUPP;
    if (arg && *arg)
        copy_to_user(&((struct st_susfs_spoof_cmdline_or_bootconfig __user *)*arg)->err,
                     &err, sizeof(err));
}
#else
"""
s = s.replace(anchor, stub + "\n" + anchor, 1)
s = s.rstrip() + "\n#endif /* CONFIG_KALLSYMS_ALL */\n"
p.write_text(s)

# init_mm is a non-exported data object. The active mm has the same shared
# TTBR1/kernel mappings on arm64; kernel threads borrow an active_mm as usual.
p = root / "patch_memory.c"
s = p.read_text()
if "#include <linux/sched.h>" not in s:
    inc = "#include <linux/gfp.h>"
    if s.count(inc) != 1:
        raise SystemExit("patch_memory sched include anchor mismatch")
    s = s.replace(inc, inc + "\n#include <linux/sched.h>", 1)
s = s.replace("walking the init_mm page tables", "walking active_mm page tables", 1)
old = "    struct mm_struct *mm = &init_mm;"
new = """    struct mm_struct *mm = current->active_mm;
    if (!mm) {
        *err = -ESRCH;
        return 0;
    }"""
if s.count(old) != 1:
    raise SystemExit("patch_memory init_mm reference anchor mismatch")
s = s.replace(old, new, 1)
p.write_text(s)

# The guard must not take the address of symbols that the compatibility layer
# deliberately no longer imports.
p = root / "imports_guard.c"
s = p.read_text()
s = s.replace("/* The variable the bootconfig spoof republishes; nothing declares it in a header. */\nextern char *saved_boot_config;\n\n", "", 1)
for line in ("    IMP_DATA(saved_boot_config),\n", "    IMP_DATA(init_mm),\n"):
    if s.count(line) != 1:
        raise SystemExit(f"imports_guard entry mismatch: {line.strip()}")
    s = s.replace(line, "", 1)
p.write_text(s)

# Fail closed if either unavailable data symbol remains in a live relocation
# source or import-guard table.
for path in ("spoof_cmdline.c", "patch_memory.c", "imports_guard.c"):
    data = (root / path).read_text()
    if path == "spoof_cmdline.c":
        # The only reference is inside the CONFIG_KALLSYMS_ALL branch.
        if data.count("saved_boot_config") < 3:
            raise SystemExit("bootconfig feature guard did not retain its guarded implementation")
    elif "init_mm" in data or "saved_boot_config" in data:
        raise SystemExit(f"unresolvable data import remains in {path}")

print("Applied KALLSYMS_ALL=n adaptation: bootconfig spoof is explicitly disabled; patch_memory uses current->active_mm.")
