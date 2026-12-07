# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Kel Modderman <kelvmod@gmail.com>

import argparse
import logging
import os
import shutil
import subprocess
import sys

import pytest

from pyfll.builder import FLLBuilder
from pyfll.exceptions import FllError


def _builder(tmp_path, keyfile):
    b = FLLBuilder.__new__(FLLBuilder)
    b.log = logging.getLogger("test_builder")
    b.temp = str(tmp_path)
    b.conf = {"options": {"ssh_authorized_keys": keyfile}}
    os.mkdir(os.path.join(str(tmp_path), "chroot"))
    return b


def test_ssh_authorized_keys_noop_when_unset(tmp_path):
    b = _builder(tmp_path, None)
    b.write_ssh_authorized_keys("chroot")
    assert not os.path.exists(tmp_path / "chroot/var/lib/fll/ssh_authorized_keys")


def test_ssh_authorized_keys_baked_when_set(tmp_path):
    pub = tmp_path / "id_ed25519.pub"
    pub.write_text("ssh-ed25519 AAAAkey dev@host\n")
    b = _builder(tmp_path, str(pub))
    b.write_ssh_authorized_keys("chroot")
    dest = tmp_path / "chroot/var/lib/fll/ssh_authorized_keys"
    assert dest.read_text() == "ssh-ed25519 AAAAkey dev@host\n"
    assert (os.stat(dest).st_mode & 0o777) == 0o644  # public key, world-readable


def test_ssh_authorized_keys_missing_file_raises(tmp_path):
    b = _builder(tmp_path, str(tmp_path / "nonexistent.pub"))
    with pytest.raises(FllError):
        b.write_ssh_authorized_keys("chroot")


def _report_builder(tmp_path, no_report=False):
    b = FLLBuilder.__new__(FLLBuilder)
    b.log = logging.getLogger("test_builder")
    b.run_id = "cafe0123"
    config = tmp_path / "fll.conf"
    config.write_text("[distro]\n")
    b.opts = argparse.Namespace(
        no_report=no_report, config=str(config), output_dir=str(tmp_path)
    )
    (tmp_path / f"distro-202601010000.{b.run_id}.log").write_text("main log\n")
    (tmp_path / f"distro-202601010000.{b.run_id}.log.chroot").write_text("chroot\n")
    (tmp_path / "distro-202601010000.deadbeef.log").write_text("other run\n")
    return b


def _fake_pastebinit(monkeypatch, uploads):
    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/pastebinit")

    def fake_run(cmd, **kwargs):
        uploads.append(cmd[-1])
        return subprocess.CompletedProcess(cmd, 0, stdout="https://paste.debian.net/1\n")

    monkeypatch.setattr(subprocess, "run", fake_run)


def test_report_failure_prompt_accepted(tmp_path, monkeypatch, capsys):
    b = _report_builder(tmp_path)
    uploads = []
    _fake_pastebinit(monkeypatch, uploads)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: "")  # default is yes
    b.report_failure()
    # config first, then this run's logfiles only (not other runs')
    assert uploads == [
        b.opts.config,
        str(tmp_path / f"distro-202601010000.{b.run_id}.log"),
        str(tmp_path / f"distro-202601010000.{b.run_id}.log.chroot"),
    ]
    assert "https://paste.debian.net/1" in capsys.readouterr().out


def test_report_failure_prompt_declined(tmp_path, monkeypatch):
    b = _report_builder(tmp_path)
    uploads = []
    _fake_pastebinit(monkeypatch, uploads)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    b.report_failure()
    assert uploads == []


def test_report_failure_no_report_suppresses(tmp_path, monkeypatch):
    b = _report_builder(tmp_path, no_report=True)
    uploads = []
    _fake_pastebinit(monkeypatch, uploads)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("prompted"))
    b.report_failure()
    assert uploads == []


def test_report_failure_not_a_tty_skips_prompt(tmp_path, monkeypatch):
    b = _report_builder(tmp_path)
    uploads = []
    _fake_pastebinit(monkeypatch, uploads)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("prompted"))
    b.report_failure()
    assert uploads == []


def test_report_failure_missing_pastebinit(tmp_path, monkeypatch, caplog):
    b = _report_builder(tmp_path)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    monkeypatch.setattr(shutil, "which", lambda cmd: None)
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: pytest.fail("ran pastebinit")
    )
    with caplog.at_level(logging.ERROR, logger="test_builder"):
        b.report_failure()
    assert "pastebinit not found" in caplog.text


SHARE_DIR = os.path.join(os.path.dirname(__file__), os.pardir, "share")


@pytest.mark.parametrize(
    "arch, bcj",
    [("amd64", "x86"), ("i386", "x86"), ("arm64", "arm64"), ("riscv64", None)],
)
def test_squashfs_xz_bcj_filter_follows_arch(tmp_path, arch, bcj):
    """The xz BCJ filter is a branch-call-jump converter for one instruction
    set; the wrong one makes the image larger, not invalid, so it must follow
    the chroot's arch and be left out where xz has none."""
    b = FLLBuilder.__new__(FLLBuilder)
    b.log = logging.getLogger("test_builder")
    b.temp = str(tmp_path)
    b.opts = argparse.Namespace(share=SHARE_DIR)
    b.conf = {
        "options": {"readonly_filesystem": "squashfs", "squashfs_comp": "xz"},
        "chroots": {"c": {"packages": {"arch": arch}}},
    }
    b.get_distro_imagefile = lambda chroot: "/c.squashfs"
    os.makedirs(tmp_path / "c/fll")
    calls = []
    b.chroot_exec = lambda chroot, cmd, resolv_conf=None: calls.append(cmd)

    b.mkreadonlyfs_chroot("c")

    cmd = calls[0]
    if bcj:
        assert cmd[cmd.index("-Xbcj") + 1] == bcj
    else:
        assert "-Xbcj" not in cmd


def test_erofs_packs_a_plain_bind_of_the_root(tmp_path):
    """mkfs.erofs's xattr pre-scan walks its whole source, exclusions or not,
    and a sysfs directory it cannot read fails the build (7.3's realtek PHY
    driver name has a '/'). A norbind of the root leaves nspawn's proc, sys,
    dev and run behind."""
    b = FLLBuilder.__new__(FLLBuilder)
    b.log = logging.getLogger("test_builder")
    b.temp = str(tmp_path)
    b.opts = argparse.Namespace(share=SHARE_DIR, debug=False)
    b.conf = {
        "options": {"readonly_filesystem": "erofs", "erofs_compression": "zstd"},
        "chroots": {"c": {"uuid": "u"}},
    }
    b.get_distro_imagefile = lambda chroot: "aptosid.c"
    calls = []
    b.chroot_exec = lambda chroot, cmd, **kw: calls.append((cmd, kw))

    b.mkreadonlyfs_chroot("c")

    cmd, kw = calls[0]
    assert kw["bind_ro"] == "+/:/fll/rootfs:norbind"
    assert cmd[-2:] == ["aptosid.c", "/fll/rootfs"]
    assert "--exclude-path=aptosid.c" in cmd


@pytest.mark.parametrize(
    "bootloader, arch, fs, ok",
    [("grub", "amd64", "squashfs", True), ("grub", "i386", "squashfs", True),
     ("grub", "arm64", "squashfs", False), ("grub", "amd64", "erofs", False),
     ("grub-efi", "arm64", "erofs", True)],
)
def test_validate_bootloader_arch(bootloader, arch, fs, ok):
    """grub means the BIOS+EFI hybrid with an i386-pc El Torito image, which
    only x86 can stage, on squashfs; the config must say so before any chroot
    is built."""
    b = FLLBuilder.__new__(FLLBuilder)
    b.log = logging.getLogger("test_builder")
    b.conf = {
        "options": {"bootloader": bootloader, "readonly_filesystem": fs},
        "chroots": {"c": {"packages": {"arch": arch}}},
    }
    if ok:
        b.validate_bootloader_arch()
    else:
        with pytest.raises(FllError):
            b.validate_bootloader_arch()


@pytest.mark.parametrize("bootloader, ok", [("grub", False), ("grub-efi", True)])
def test_persist_refuses_grub(bootloader, ok):
    """--persist forces erofs, which the grub medium refuses."""
    b = FLLBuilder.__new__(FLLBuilder)
    b.log = logging.getLogger("test_builder")
    b.opts = argparse.Namespace(chroots=None, persist=True, config="fll.conf")
    b.conf = {"options": {"bootloader": bootloader,
                          "readonly_filesystem": "squashfs"}, "chroots": {}}
    if ok:
        b.init_chroots()
        assert b.conf["options"]["readonly_filesystem"] == "erofs"
    else:
        with pytest.raises(FllError):
            b.init_chroots()


def test_configuration_written_back_as_utf8(tmp_path):
    """A non-ASCII comment in fll.conf must survive write_configuration,
    which runs after the ISO is made."""
    config = tmp_path / "fll.conf"
    config.write_text("# Radxa Dragon Q6A, README §2b\n[chroots]\n    [[c]]\n",
                      encoding="utf-8")
    b = FLLBuilder.__new__(FLLBuilder)
    b.log = logging.getLogger("test_builder")
    b.timestamp = "202601010000"
    b.run_id = "cafe0123"
    b.opts = argparse.Namespace(
        config=str(config),
        share=os.path.join(os.path.dirname(__file__), os.pardir, "share"),
        output_dir=str(tmp_path), uid=os.getuid(), gid=os.getgid(),
    )
    b.init_configuration()
    b.write_configuration()
    written = tmp_path / "aptosid-202601010000.cafe0123.fll.conf"
    assert "§2b" in written.read_text(encoding="utf-8")


def _calamares_builder(tmp_path, bootloader, shipped=None):
    b = FLLBuilder.__new__(FLLBuilder)
    b.log = logging.getLogger("test_builder")
    b.temp = str(tmp_path)
    b.conf = {"options": {"readonly_filesystem": "erofs", "bootloader": bootloader}}
    os.makedirs(tmp_path / "chroot/etc/calamares/modules")
    if shipped is not None:
        share = tmp_path / "chroot/usr/share/calamares/modules"
        os.makedirs(share)
        (share / "luksbootkeyfile.conf").write_text(shipped)
    return b


LUKS_DEFAULT = (
    "---\n"
    'luks2Hash: argon2id\n'
    '#efiBootLoaderVar: "packagechooser_bootloader"\n'
    '#efiBootLoader: "systemd-boot"\n'
)


def test_calamares_systemd_boot_luksbootkeyfile_from_default(tmp_path):
    b = _calamares_builder(tmp_path, "systemd-boot", LUKS_DEFAULT)
    b.configure_calamares("chroot")
    conf = (tmp_path / "chroot/etc/calamares/modules/luksbootkeyfile.conf").read_text()
    assert 'efiBootLoader: "systemd-boot"\n' in conf
    assert "#efiBootLoader:" not in conf
    assert '#efiBootLoaderVar: "packagechooser_bootloader"' in conf
    assert "luks2Hash: argon2id" in conf


def test_calamares_systemd_boot_luksbootkeyfile_without_default(tmp_path):
    b = _calamares_builder(tmp_path, "systemd-boot")
    b.configure_calamares("chroot")
    conf = (tmp_path / "chroot/etc/calamares/modules/luksbootkeyfile.conf").read_text()
    assert conf == 'efiBootLoader: "systemd-boot"\n'


# shaped like aptosid's: comments between items, more after fstab
SETTINGS = ("sequence:\n- exec:\n  - partition\n  # a comment\n  - luksbootkeyfile\n"
            "  - machineid\n  - fstab\n  - shellprocess@desktop\n  - dracut\n")


def _calamares_tpm2(tmp_path, bootloader, lukstpm2=True, settings=SETTINGS,
                    partition="luksGeneration: luks2\n#tpm2Unlock: false\n", module="lukstpm2"):
    b = _calamares_builder(tmp_path, bootloader)
    cala = tmp_path / "chroot/etc/calamares"
    (cala / "settings.conf").write_text(settings)
    (cala / "modules/partition.conf").write_text(partition)
    if lukstpm2:
        os.makedirs(tmp_path / "chroot/usr/lib/x86_64-linux-gnu/calamares/modules" / module)
    b.configure_calamares("chroot")
    return b, cala


def test_calamares_systemd_boot_offers_tpm2(tmp_path):
    _, cala = _calamares_tpm2(tmp_path, "systemd-boot")
    part = (cala / "modules/partition.conf").read_text()
    assert "tpm2Unlock: true\n" in part and "#tpm2Unlock" not in part
    assert 'efiBootLoader: "systemd-boot"\n' in part
    assert "  - fstab\n  - lukstpm2\n  - shellprocess@desktop\n" in (cala / "settings.conf").read_text()


def test_calamares_systemd_boot_tpm2_twice(tmp_path):
    b, cala = _calamares_tpm2(tmp_path, "systemd-boot")
    b.configure_calamares("chroot")
    assert (cala / "settings.conf").read_text().count("lukstpm2") == 1
    assert (cala / "modules/partition.conf").read_text().count("tpm2Unlock") == 1


def test_calamares_systemd_boot_offers_tpm2_luksenroll(tmp_path):
    # the module's later name
    _, cala = _calamares_tpm2(tmp_path, "systemd-boot", module="luksenroll")
    assert "tpm2Unlock: true\n" in (cala / "modules/partition.conf").read_text()
    sequence = (cala / "settings.conf").read_text()
    assert "  - fstab\n  - luksenroll\n  - shellprocess@desktop\n" in sequence
    assert "lukstpm2" not in sequence


def test_calamares_systemd_boot_without_lukstpm2(tmp_path):
    _, cala = _calamares_tpm2(tmp_path, "systemd-boot", lukstpm2=False)
    assert "tpm2Unlock: true" not in (cala / "modules/partition.conf").read_text()
    assert "lukstpm2" not in (cala / "settings.conf").read_text()


def test_calamares_systemd_boot_no_fstab_no_offer(tmp_path):
    # no place for the job, so no offer either
    settings = SETTINGS.replace("  - fstab\n", "  - fstab@root\n")
    _, cala = _calamares_tpm2(tmp_path, "systemd-boot", settings=settings)
    assert "lukstpm2" not in (cala / "settings.conf").read_text()
    assert "tpm2Unlock: true" not in (cala / "modules/partition.conf").read_text()


def test_calamares_systemd_boot_tpm2_live_line_wins(tmp_path):
    part = "#tpm2Unlock: false\ntpm2Unlock: false\n"
    _, cala = _calamares_tpm2(tmp_path, "systemd-boot", partition=part)
    assert (cala / "modules/partition.conf").read_text().startswith(
        "#tpm2Unlock: false\ntpm2Unlock: true\n")


def test_calamares_grub_does_not_offer_tpm2(tmp_path):
    _, cala = _calamares_tpm2(tmp_path, "grub-efi")
    assert "tpm2Unlock: true" not in (cala / "modules/partition.conf").read_text()
    assert "lukstpm2" not in (cala / "settings.conf").read_text()


# shaped like aptosid's: phase comments ahead of the first show
BIOS_SETTINGS = ("sequence:\n# Phase 1 - prepare.\n\n- show:\n  - welcome\n"
                 "- exec:\n  - partition\n- show:\n  - finished\n")


@pytest.mark.parametrize("bootloader, module, table, check", [
    ("grub", True, "msdos", True), ("grub", False, "msdos", False),
    ("grub-efi", True, "gpt", False), ("systemd-boot", True, "gpt", False),
])
def test_calamares_bios_only(tmp_path, bootloader, module, table, check):
    """grub media install BIOS only: MBR, and refused when booted UEFI."""
    b = _calamares_builder(tmp_path, bootloader)
    cala = tmp_path / "chroot/etc/calamares"
    (cala / "settings.conf").write_text(BIOS_SETTINGS)
    (cala / "modules/partition.conf").write_text("requiredPartitionTableType: gpt\n")
    if module:
        os.makedirs(tmp_path / "chroot/usr/lib/calamares/modules/aptosid-bios-only")
    b.configure_calamares("chroot")
    b.configure_calamares("chroot")
    part = (cala / "modules/partition.conf").read_text()
    assert f"requiredPartitionTableType: {table}\n" in part
    sequence = (cala / "settings.conf").read_text()
    assert sequence.count("aptosid-bios-only") == (2 if check else 0)
    if check:
        assert sequence == ("sequence:\n# Phase 1 - prepare.\n\n"
                            "- exec:\n  - aptosid-bios-only\n- show:\n  - welcome\n"
                            "- exec:\n  - aptosid-bios-only\n  - partition\n"
                            "- show:\n  - finished\n")


def test_calamares_bios_only_warns_without_partition(tmp_path, caplog):
    b = _calamares_builder(tmp_path, "grub")
    cala = tmp_path / "chroot/etc/calamares"
    (cala / "settings.conf").write_text("sequence:\n- show:\n  - welcome\n")
    os.makedirs(tmp_path / "chroot/usr/lib/calamares/modules/aptosid-bios-only")
    b.configure_calamares("chroot")
    assert "UEFI boots not refused" in caplog.text


def test_calamares_grub_leaves_luksbootkeyfile_alone(tmp_path):
    b = _calamares_builder(tmp_path, "grub", LUKS_DEFAULT)
    b.configure_calamares("chroot")
    assert not (tmp_path / "chroot/etc/calamares/modules/luksbootkeyfile.conf").exists()
