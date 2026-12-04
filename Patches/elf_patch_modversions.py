#!/usr/bin/env python3
"""Patch AArch64 ELF __versions CRCs for a controlled compatibility experiment.

The normal source is the exact build's Module.symvers. Explicit overrides are
allowed only when supplied on the command line and are reported in the log.
This edits ELF metadata only; it does not establish ABI or runtime safety.\n# Experiment target: A13VE Legion 4.19 module_layout CRC 0xc93a54bd.
"""
import argparse
import struct
from pathlib import Path

ENTRY_SIZE = 72
CRC_SIZE = 8
EXPECTED_MODULE_LAYOUT = 0xC93A54BD


def load_symvers(path: Path) -> dict[str, int]:
    result = {}
    for line in path.read_text().splitlines():
        fields = line.split()
        if len(fields) >= 2:
            try:
                result[fields[1]] = int(fields[0], 16) & 0xFFFFFFFF
            except ValueError:
                pass
    if not result:
        raise SystemExit(f"No CRC entries found in {path}")
    return result


def patch(path: Path, symvers: dict[str, int], overrides: dict[str, int]) -> None:
    data = bytearray(path.read_bytes())
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise SystemExit("Expected little-endian ELF64 module")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize = struct.unpack_from("<H", data, 58)[0]
    e_shnum = struct.unpack_from("<H", data, 60)[0]
    e_shstrndx = struct.unpack_from("<H", data, 62)[0]
    if e_shentsize < 64 or e_shstrndx >= e_shnum:
        raise SystemExit("Invalid ELF section-header metadata")

    shstr_hdr = e_shoff + e_shstrndx * e_shentsize
    shstr_off, shstr_size = struct.unpack_from("<QQ", data, shstr_hdr + 24)
    shstr = data[shstr_off:shstr_off + shstr_size]
    section = None
    for i in range(e_shnum):
        sh = e_shoff + i * e_shentsize
        name_off = struct.unpack_from("<I", data, sh)[0]
        if name_off >= len(shstr):
            continue
        end = shstr.find(b"\0", name_off)
        if end >= 0 and shstr[name_off:end] == b"__versions":
            sec_off, sec_size = struct.unpack_from("<QQ", data, sh + 24)
            section = (sec_off, sec_size)
            break
    if section is None:
        raise SystemExit("ELF has no __versions section")

    sec_off, sec_size = section
    if sec_size == 0 or sec_size % ENTRY_SIZE:
        raise SystemExit(f"Unexpected __versions size {sec_size}; expected multiples of {ENTRY_SIZE}")

    updated, absent = [], []
    names = set()
    for off in range(sec_off, sec_off + sec_size, ENTRY_SIZE):
        raw = bytes(data[off + CRC_SIZE:off + ENTRY_SIZE])
        name = raw.split(b"\0", 1)[0].decode("ascii", "strict")
        if not name:
            continue
        names.add(name)
        target = overrides.get(name, symvers.get(name))
        if target is None:
            absent.append(name)
            continue
        old = struct.unpack_from("<Q", data, off)[0] & 0xFFFFFFFF
        if old != target:
            struct.pack_into("<Q", data, off, target)
            updated.append((name, old, target))

    chosen = overrides.get("module_layout", symvers.get("module_layout"))
    if chosen != EXPECTED_MODULE_LAYOUT:
        raise SystemExit(f"Refusing: module_layout source is {chosen!r}, expected 0x{EXPECTED_MODULE_LAYOUT:08x}")
    if "module_layout" not in names:
        raise SystemExit("module_layout is absent from __versions")

    path.write_bytes(data)
    print(f"ELF __versions entries: {sec_size // ENTRY_SIZE}")
    print(f"CRC entries updated: {len(updated)}")
    for name, old, new in updated:
        print(f"  {name}: 0x{old:08x} -> 0x{new:08x}")
    print(f"Symbols absent from Module.symvers and overrides: {sorted(absent)}")
    print("module_layout CRC source:", "explicit override" if "module_layout" in overrides else "Module.symvers", f"0x{chosen:08x}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("module", type=Path)
    parser.add_argument("module_symvers", type=Path)
    parser.add_argument("--override", action="append", default=[], metavar="SYMBOL=CRC")
    args = parser.parse_args()
    overrides = {}
    for item in args.override:
        if "=" not in item:
            raise SystemExit(f"Invalid override: {item}")
        name, value = item.split("=", 1)
        overrides[name] = int(value, 0) & 0xFFFFFFFF
    patch(args.module, load_symvers(args.module_symvers), overrides)


if __name__ == "__main__":
    main()
