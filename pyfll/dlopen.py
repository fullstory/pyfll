# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Kel Modderman <kelvmod@gmail.com>

"""ELF dlopen metadata, as specified at https://systemd.io/ELF_DLOPEN_METADATA/."""

import json
import os
import struct

NOTE_OWNER = b"FDO"
NOTE_TYPE = 0x407C0C0A
SHT_NOTE = 7

# Directories under the root that hold no ELF dlopen metadata worth reading.
PRUNE = ("usr/share", "usr/src", "usr/include", "usr/lib/modules", "usr/lib/firmware")


def _align4(n: int) -> int:
    return (n + 3) & ~3


def dlopen_notes(path: str) -> list:
    """Return the dlopen metadata entries of an ELF file, or [] for any other
    file, a malformed ELF file included."""
    try:
        with open(path, "rb") as f:
            ident = f.read(16)
            if len(ident) < 16 or ident[:4] != b"\x7fELF":
                return []
            is64 = ident[4] == 2
            end = "<" if ident[5] == 1 else ">"
            hdr = f.read(48 if is64 else 36)
            if is64:
                (shoff,) = struct.unpack(end + "Q", hdr[24:32])
                shentsize, shnum, shstrndx = struct.unpack(end + "HHH", hdr[42:48])
                shfmt, shlen = "IIQQQQ", 40
            else:
                (shoff,) = struct.unpack(end + "I", hdr[16:20])
                shentsize, shnum, shstrndx = struct.unpack(end + "HHH", hdr[30:36])
                shfmt, shlen = "IIIIII", 24
            if not shoff or not shnum or shstrndx >= shnum or shentsize < shlen:
                return []
            f.seek(shoff)
            table = f.read(shentsize * shnum)

            def section(i):
                return struct.unpack(end + shfmt, table[i * shentsize : i * shentsize + shlen])

            _, _, _, _, stroff, strsize = section(shstrndx)
            f.seek(stroff)
            strtab = f.read(strsize)
            entries = []
            for i in range(shnum):
                name, typ, _, _, off, size = section(i)
                if typ != SHT_NOTE or not strtab[name:].startswith(b".note.dlopen\0"):
                    continue
                f.seek(off)
                data = f.read(size)
                pos = 0
                while pos + 12 <= len(data):
                    namesz, descsz, ntype = struct.unpack(end + "III", data[pos : pos + 12])
                    pos += 12
                    owner = data[pos : pos + namesz].rstrip(b"\0")
                    pos += _align4(namesz)
                    desc = data[pos : pos + descsz].rstrip(b"\0")
                    pos += _align4(descsz)
                    if owner == NOTE_OWNER and ntype == NOTE_TYPE:
                        entries.extend(json.loads(desc))
            return entries
    except (OSError, struct.error, ValueError):
        return []


def missing_dlopen(root: str) -> dict:
    """Scan root for dlopen metadata whose required or recommended libraries
    are absent. Return {feature: {"sonames": set, "wanted_by": set}}, each
    soname entry its alternatives joined by '|'."""
    present = set()
    notes = {}
    prune = {os.path.join(root, p) for p in PRUNE}
    for top in ("usr", "lib", "lib64"):
        top = os.path.join(root, top)
        if os.path.islink(top):
            continue
        for dirpath, dirnames, filenames in os.walk(top):
            dirnames[:] = [d for d in dirnames if os.path.join(dirpath, d) not in prune]
            for name in filenames:
                path = os.path.join(dirpath, name)
                if ".so" in name:
                    present.add(name)
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                entries = dlopen_notes(path)
                if entries:
                    notes["/" + os.path.relpath(path, root)] = entries

    missing = {}
    for path, entries in notes.items():
        for entry in entries:
            if entry.get("priority", "recommended") not in ("required", "recommended"):
                continue
            sonames = entry.get("soname", [])
            if not sonames or any(s in present for s in sonames):
                continue
            info = missing.setdefault(
                entry.get("feature", "?"), {"sonames": set(), "wanted_by": set()}
            )
            info["sonames"].add("|".join(sonames))
            info["wanted_by"].add(path)
    return missing
