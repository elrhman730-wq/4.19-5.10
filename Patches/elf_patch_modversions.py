#!/usr/bin/env python3
"""Patch an AArch64 .ko __versions section from an exact kernel Module.symvers.

This is a post-link ELF metadata repair/experiment, not an ABI generator:
the supplied Module.symvers must already belong to the target kernel build.
It rewrites existing CRCs only; it never invents CRCs or changes vermagic.
"""
import argparse
import struct
from pathlib import Path

ENTRY_SIZE = 8 + 64  # unsigned long CRC + MODULE_NAME_LEN on arm64 Linux 4.19
CRC_SIZE = 8
NAME_SIZE = 64
EXPECTED_MODULE_LAYOUT = 0xC93A54BD


def load_symvers(path: Path) -> dict[str, int]:
    result: dict[str, int] = {}
    for line in path.read_text().splitlines():
        fields = line.split()
        if len(fields) >= 2:
            try:
                result[fields[1]] = int(fields[0], 16) & 0xFFFFFFFF
            except ValueError:
                continue
    if not result:
        raise SystemExit(f"No CRC entries found in {path}")
    return result


def patch(path: Path, symvers: dict[str, int]) -> None:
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
    versions = None
    for i in range(e_shnum):
        sh = e_shoff + i * e_shentsize
        name_off = struct.unpack_from("<I", data, sh)[0]
        if name_off >= len(shstr):
            continue
        end = shstr.find(b"\0", name_off)
        if end < 0:
            continue
        if shstr[name_off:end] == b"__versions":
            sec_off, sec_size = struct.unpack_from("<QQ", data, sh + 24)
            versions = (sh, sec_off, sec_size)
            break
    if versions is None:
        raise SystemExit("ELF has no __versions section")

    _, sec_off, sec_size = versions
    if sec_size == 0 or sec_size % ENTRY_SIZE:
        raise SystemExit(
            f"Unexpected __versions size {sec_size}; expected multiples of {ENTRY_SIZE}"
        )

    updated = []
    missing = []
    for off in range(sec_off, sec_off + sec_size, ENTRY_SIZE):
        crc = struct.unpack_from("<Q", data, off)[0] & 0xFFFFFFFF
        raw_name = bytes(data[off + CRC_SIZE:off + ENTRY_SIZE])
        name = raw_name.split(b"\0", 1)[0].decode("ascii", "strict")
        if not name:
            continue
        if name in symvers:
            new_crc = symvers[name]
            if crc != new_crc:
                struct.pack_into("<Q", data, off, new_crc)
                updated.append((name, crc, new_crc))
        else:
            missing.append(name)

    # Do not permit a "successful" patch if the target ABI CRC isn't in the
    # authoritative symvers file or isn't present in this module's versions.
    if symvers.get("module_layout") != EXPECTED_MODULE_LAYOUT:
        raise SystemExit(
            "Refusing to patch: Module.symvers module_layout CRC is "
            f"{symvers.get('module_layout')!r}, expected 0x{EXPECTED_MODULE_LAYOUT:08x}"
        )
    if not any(
        bytes(data[o + CRC_SIZE:o + ENTRY_SIZE]).split(b"\0", 1)[0] == b"module_layout"
        for o in range(sec_off, sec_off + sec_size, ENTRY_SIZE)
    ):
        raise SystemExit("module_layout is absent from the module __versions section")

    path.write_bytes(data)
    print(f"ELF __versions entries: {sec_size // ENTRY_SIZE}")
    print(f"CRC entries updated from Module.symvers: {len(updated)}")
    for name, old, new in updated:
        print(f"  {name}: 0x{old:08x} -> 0x{new:08x}")
    print(f"Symbols absent from Module.symvers (left unchanged): {sorted(missing)}")
    print("module_layout CRC source:", f"0x{symvers['module_layout']:08x}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("module", type=Path)
    parser.add_argument("module_symvers", type=Path)
    args = parser.parse_args()
    patch(args.module, load_symvers(args.module_symvers))


if __name__ == "__main__":
    main()
