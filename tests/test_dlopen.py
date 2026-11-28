# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Kel Modderman <kelvmod@gmail.com>

import json
import logging
import os
import struct

from pyfll.dlopen import NOTE_TYPE, SHT_NOTE, dlopen_notes, missing_dlopen
from pyfll.profile import PackageProfileMixin


def _elf(path, entries, is64=True):
    """Write a minimal little-endian ELF file whose only payload is a
    .note.dlopen section carrying entries."""
    shstrtab = b"\0.shstrtab\0.note.dlopen\0"
    desc = json.dumps(entries).encode() + b"\0"
    desc += b"\0" * (-len(desc) % 4)
    note = struct.pack("<III", 4, len(desc), NOTE_TYPE) + b"FDO\0" + desc
    ehsize, shentsize = (64, 64) if is64 else (52, 40)
    stroff = ehsize
    noteoff = stroff + len(shstrtab)
    shoff = noteoff + len(note)
    shoff += -shoff % 8
    if is64:
        ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\0" * 9
        hdr = ident + struct.pack(
            "<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, ehsize, 0, 0, shentsize, 3, 1
        )
        fmt = "<IIQQQQIIQQ"
    else:
        ident = b"\x7fELF" + bytes([1, 1, 1]) + b"\0" * 9
        hdr = ident + struct.pack(
            "<HHIIIIIHHHHHH", 1, 3, 1, 0, 0, shoff, 0, ehsize, 0, 0, shentsize, 3, 1
        )
        fmt = "<IIIIIIIIII"
    sections = [
        struct.pack(fmt, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack(fmt, 1, 3, 0, 0, stroff, len(shstrtab), 0, 0, 1, 0),
        struct.pack(fmt, 11, SHT_NOTE, 0, 0, noteoff, len(note), 0, 0, 4, 0),
    ]
    body = hdr + shstrtab + note
    body += b"\0" * (shoff - len(body))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(body + b"".join(sections))


ENTRIES = [
    {"feature": "fdisk", "priority": "recommended", "soname": ["libfdisk.so.1"]},
    {"feature": "bpf", "soname": ["libbpf.so.1", "libbpf.so.0"]},
    {"feature": "qrencode", "priority": "suggested", "soname": ["libqrencode.so.4"]},
]


def test_dlopen_notes_elf64(tmp_path):
    path = str(tmp_path / "homework")
    _elf(path, ENTRIES)
    assert dlopen_notes(path) == ENTRIES


def test_dlopen_notes_elf32(tmp_path):
    path = str(tmp_path / "homework")
    _elf(path, ENTRIES, is64=False)
    assert dlopen_notes(path) == ENTRIES


def test_dlopen_notes_not_elf(tmp_path):
    path = tmp_path / "script"
    path.write_text("#!/bin/sh\n")
    assert dlopen_notes(str(path)) == []


def test_dlopen_notes_truncated(tmp_path):
    path = str(tmp_path / "homework")
    _elf(path, ENTRIES)
    with open(path, "r+b") as f:
        f.truncate(80)
    assert dlopen_notes(path) == []


def test_missing_dlopen(tmp_path):
    root = str(tmp_path)
    _elf(os.path.join(root, "usr/lib/systemd/systemd-homework"), ENTRIES)
    libdir = os.path.join(root, "usr/lib/x86_64-linux-gnu")
    os.makedirs(libdir)
    open(os.path.join(libdir, "libbpf.so.1.5.0"), "w").close()
    os.symlink("libbpf.so.1.5.0", os.path.join(libdir, "libbpf.so.1"))
    # merged /usr: a /lib symlink must not be walked twice
    os.symlink("usr/lib", os.path.join(root, "lib"))
    assert missing_dlopen(root) == {
        "fdisk": {
            "sonames": {"libfdisk.so.1"},
            "wanted_by": {"/usr/lib/systemd/systemd-homework"},
        }
    }


def test_missing_dlopen_alternative_present(tmp_path):
    root = str(tmp_path)
    _elf(os.path.join(root, "usr/bin/udevadm"), [ENTRIES[1]])
    libdir = os.path.join(root, "usr/lib/x86_64-linux-gnu")
    os.makedirs(libdir)
    open(os.path.join(libdir, "libbpf.so.0"), "w").close()
    assert missing_dlopen(root) == {}


def test_report_missing_dlopen(tmp_path, caplog):
    _elf(str(tmp_path / "chroot/usr/lib/systemd/systemd-homework"), ENTRIES)
    _elf(str(tmp_path / "chroot/usr/lib/systemd/systemd-homed"), ENTRIES[:1])
    p = PackageProfileMixin()
    p.log = logging.getLogger("test_dlopen")
    p.temp = str(tmp_path)
    with caplog.at_level(logging.WARNING, logger="test_dlopen"):
        p.report_missing_dlopen("chroot")
    assert caplog.messages == [
        (
            "chroot - dlopen feature bpf lacks libbpf.so.1|libbpf.so.0 "
            "(wanted by /usr/lib/systemd/systemd-homework)"
        ),
        (
            "chroot - dlopen feature fdisk lacks libfdisk.so.1 "
            "(wanted by /usr/lib/systemd/systemd-homed and 1 more)"
        ),
    ]
