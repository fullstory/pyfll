# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Kel Modderman <kelvmod@gmail.com>

import argparse
import configparser
import io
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


@pytest.mark.parametrize(
    "desktops,default,line",
    [
        ({"lxqt-x11", "lxqt-wayland"}, "", 'FLL_LIVE_DESKTOP="lxqt-wayland"'),
        ({"lxqt-x11", "lxqt-wayland"}, "lxqt-x11", 'FLL_LIVE_DESKTOP="lxqt-x11"'),
        (set(), "", None),
    ],
)
def test_distro_defaults_name_the_default_desktop(tmp_path, desktops, default, line):
    b = _builder(tmp_path, None)
    b.conf["distro"] = {"FLL_LIVE_USER": "aptosid"}
    b.conf["chroots"] = {"chroot": {"packages": {"desktop": default}}}
    b.profiles = {"chroot": argparse.Namespace(desktops=desktops)}
    b.write_distro_defaults("chroot")
    text = (tmp_path / "chroot/etc/default/distro").read_text()
    assert text.splitlines() == ['FLL_LIVE_USER="aptosid"'] + ([line] if line else [])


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


def test_squashfs_mount_points_belong_to_root(tmp_path):
    """mksquashfs packs the live root, and in a user namespace the mounted
    proc and sys show the host's root as nobody."""
    b = FLLBuilder.__new__(FLLBuilder)
    b.log = logging.getLogger("test_builder")
    b.temp = str(tmp_path)
    b.opts = argparse.Namespace(share=SHARE_DIR)
    b.conf = {"options": {"readonly_filesystem": "squashfs"}, "chroots": {"c": {}}}
    b.get_distro_imagefile = lambda chroot: "aptosid.c"
    os.makedirs(tmp_path / "c/fll")
    calls = []
    b.chroot_exec = lambda chroot, cmd, resolv_conf=None: calls.append(cmd)

    b.mkreadonlyfs_chroot("c")

    pseudo = [arg for opt, arg in zip(calls[0], calls[0][1:]) if opt == "-p"]
    assert pseudo == ["proc m 555 0 0", "sys m 555 0 0"]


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
    assert "fido2Unlock: true\n" in part
    assert 'efiBootLoader: "systemd-boot"\n' in part
    assert "  - fstab\n  - lukstpm2\n  - shellprocess@desktop\n" in (cala / "settings.conf").read_text()


def test_calamares_systemd_boot_tpm2_twice(tmp_path):
    b, cala = _calamares_tpm2(tmp_path, "systemd-boot")
    b.configure_calamares("chroot")
    assert (cala / "settings.conf").read_text().count("lukstpm2") == 1
    assert (cala / "modules/partition.conf").read_text().count("tpm2Unlock") == 1
    assert (cala / "modules/partition.conf").read_text().count("fido2Unlock") == 1


def test_calamares_systemd_boot_offers_tpm2_luksenroll(tmp_path):
    # the module's later name
    _, cala = _calamares_tpm2(tmp_path, "systemd-boot", module="luksenroll")
    assert "tpm2Unlock: true\n" in (cala / "modules/partition.conf").read_text()
    assert "fido2Unlock: true\n" in (cala / "modules/partition.conf").read_text()
    sequence = (cala / "settings.conf").read_text()
    assert "  - fstab\n  - luksenroll\n  - shellprocess@desktop\n" in sequence
    assert "lukstpm2" not in sequence


def test_calamares_systemd_boot_without_lukstpm2(tmp_path):
    _, cala = _calamares_tpm2(tmp_path, "systemd-boot", lukstpm2=False)
    assert "tpm2Unlock: true" not in (cala / "modules/partition.conf").read_text()
    assert "fido2Unlock" not in (cala / "modules/partition.conf").read_text()
    assert "lukstpm2" not in (cala / "settings.conf").read_text()


def test_calamares_systemd_boot_no_fstab_no_offer(tmp_path):
    # no place for the job, so no offer either
    settings = SETTINGS.replace("  - fstab\n", "  - fstab@root\n")
    _, cala = _calamares_tpm2(tmp_path, "systemd-boot", settings=settings)
    assert "lukstpm2" not in (cala / "settings.conf").read_text()
    assert "tpm2Unlock: true" not in (cala / "modules/partition.conf").read_text()
    assert "fido2Unlock" not in (cala / "modules/partition.conf").read_text()


def test_calamares_systemd_boot_tpm2_live_line_wins(tmp_path):
    part = "#tpm2Unlock: false\ntpm2Unlock: false\n"
    _, cala = _calamares_tpm2(tmp_path, "systemd-boot", partition=part)
    assert (cala / "modules/partition.conf").read_text().startswith(
        "#tpm2Unlock: false\ntpm2Unlock: true\n")


def test_calamares_grub_does_not_offer_tpm2(tmp_path):
    _, cala = _calamares_tpm2(tmp_path, "grub-efi")
    assert "tpm2Unlock: true" not in (cala / "modules/partition.conf").read_text()
    assert "fido2Unlock" not in (cala / "modules/partition.conf").read_text()
    assert "lukstpm2" not in (cala / "settings.conf").read_text()


@pytest.mark.parametrize("bootloader, shipped, module, table, warns", [
    ("grub", True, True, "msdos", []),
    ("grub", True, False, "msdos", ["keep grub-pc"]),
    ("grub", False, True, None, ["may pick GPT"]),
    ("grub-efi", True, False, "gpt", []),
    ("systemd-boot", True, False, "gpt", []),
])
def test_calamares_grub_table(tmp_path, caplog, bootloader, shipped, module, table, warns):
    """grub media install BIOS on MBR; the settings package handles UEFI."""
    b = _calamares_builder(tmp_path, bootloader)
    cala = tmp_path / "chroot/etc/calamares"
    part = "requiredPartitionTableType: gpt\n" if shipped else "#efiSystemPartition\n"
    (cala / "modules/partition.conf").write_text(part)
    if module:
        os.makedirs(tmp_path / "chroot/usr/lib/calamares/modules/aptosid-grub-efi")
    b.configure_calamares("chroot")
    b.configure_calamares("chroot")
    if table:
        part = f"requiredPartitionTableType: {table}\n"
    assert (cala / "modules/partition.conf").read_text() == part
    found = [w for w in ("may pick GPT", "keep grub-pc") if w in caplog.text]
    assert found == warns


def test_calamares_grub_leaves_luksbootkeyfile_alone(tmp_path):
    b = _calamares_builder(tmp_path, "grub", LUKS_DEFAULT)
    b.configure_calamares("chroot")
    assert not (tmp_path / "chroot/etc/calamares/modules/luksbootkeyfile.conf").exists()


def _theme_builder(tmp_path, options="", distro=""):
    config = tmp_path / "fll.conf"
    config.write_text(f"[options]\n{options}\n[distro]\n{distro}\n[chroots]\n    [[c]]\n")
    b = FLLBuilder.__new__(FLLBuilder)
    b.log = logging.getLogger("test_builder")
    b.timestamp = "202601010000"
    b.run_id = "cafe0123"
    b.temp = str(tmp_path)
    b.opts = argparse.Namespace(
        config=str(config),
        share=os.path.join(os.path.dirname(__file__), os.pardir, "share"),
        output_dir=str(tmp_path), uid=os.getuid(), gid=os.getgid(),
    )
    b.init_configuration()
    b.profiles = {"c": argparse.Namespace(desktops={"plasma"})}
    return b


def _theme_chroot(tmp_path, *lnf):
    cala = tmp_path / "c/etc/calamares"
    os.makedirs(cala / "branding/aptosid-dusk")
    (cala / "settings.conf").write_text("# branding: x\nbranding: aptosid\nsequence:\n")
    for name in lnf:
        os.makedirs(tmp_path / "c/usr/share/plasma/look-and-feel" / name)
    return tmp_path / "c"


THEMES = os.path.join(os.path.dirname(__file__), os.pardir, "share", "themes")


@pytest.mark.parametrize("name", sorted(os.listdir(THEMES)))
def test_theme_fills_in_boot_screens(tmp_path, name):
    b = _theme_builder(tmp_path, f"theme = {name}")
    assert b.conf["options"]["boot_theme"] == b.theme["boot_theme"]
    assert b.conf["distro"]["FLL_WALLPAPER"] == b.theme["FLL_WALLPAPER"]
    assert b.conf["distro"]["FLL_GFXBOOT_THEME"] == b.theme["FLL_GFXBOOT_THEME"]


def test_theme_default_is_psamathe(tmp_path):
    b = _theme_builder(tmp_path)
    assert b.conf["options"]["boot_theme"] == "aptosid-psamathe"
    assert b.conf["distro"]["FLL_WALLPAPER"] == "/usr/share/wallpapers/aptosid-psamathe"
    assert b.conf["distro"]["FLL_GFXBOOT_THEME"] == "aptosid-psamathe"


def test_theme_yields_to_explicit_settings(tmp_path):
    b = _theme_builder(tmp_path, "theme = psamathe-dusk\nboot_theme = bgrt",
                       "FLL_WALLPAPER = /mine")
    assert b.conf["options"]["boot_theme"] == "bgrt"
    assert b.conf["distro"]["FLL_WALLPAPER"] == "/mine"
    assert b.conf["distro"]["FLL_GFXBOOT_THEME"] == "aptosid-psamathe-dusk"


def test_theme_settings_not_written_back(tmp_path):
    """Else changing theme in a published fll.conf would not change them."""
    b = _theme_builder(tmp_path, "theme = psamathe-dusk")
    b.write_configuration()
    written = (tmp_path / "aptosid-202601010000.cafe0123.fll.conf").read_text()
    assert "theme = psamathe-dusk" in written
    assert "boot_theme" not in written and "FLL_WALLPAPER" not in written


def test_theme_unknown(tmp_path, caplog):
    with pytest.raises(FllError):
        _theme_builder(tmp_path, "theme = dusk")
    assert "psamathe-dusk" in caplog.text


def test_theme_default_leaves_desktop_alone(tmp_path):
    b = _theme_builder(tmp_path)
    root = _theme_chroot(tmp_path, "com.aptosid.kde.desktop")
    b.configure_theme("c")
    assert not (root / "etc/xdg").exists()
    assert not (root / "etc/plasmalogin.conf").exists()
    assert "\nbranding: aptosid\n" in (root / "etc/calamares/settings.conf").read_text()


def test_theme_dusk(tmp_path):
    b = _theme_builder(tmp_path, "theme = psamathe-dusk")
    root = _theme_chroot(tmp_path, "com.aptosid.kde.dusk.desktop")
    b.configure_theme("c")
    assert (root / "etc/xdg/fll-theme/kdeglobals").read_text() == (
        "[KDE]\nLookAndFeelPackage=com.aptosid.kde.dusk.desktop\n")
    plain = "/usr/share/wallpapers/aptosid-psamathe-dusk-plain"
    assert f"\nImage={plain}/\n" in (root / "etc/xdg/fll-theme/kscreenlockerrc").read_text()
    login = (root / "etc/plasmalogin.conf").read_text()
    assert login.startswith("[Greeter][Wallpaper][org.kde.image][General]\n"
                            f"Image=file://{plain}/\n")
    # Calamares' displaymanager module rewrites the file with configparser
    conf = configparser.ConfigParser(strict=False)
    conf.optionxform = str
    conf.read_string(login)
    conf.add_section("Autologin")
    rewritten = io.StringIO()
    conf.write(rewritten, space_around_delimiters=False)
    assert rewritten.getvalue().startswith(login)
    settings = (root / "etc/calamares/settings.conf").read_text()
    assert settings == "# branding: x\nbranding: aptosid-dusk\nsequence:\n"
    env = root / "etc/xdg/plasma-workspace/env/fll-theme.sh"
    out = subprocess.run(["sh", "-c", f". {env}; echo $XDG_CONFIG_DIRS"],
                         env={}, capture_output=True, text=True, check=True).stdout
    assert out == "/etc/xdg/fll-theme:/etc/xdg\n"


def test_theme_light_keeps_dawn_login(tmp_path):
    b = _theme_builder(tmp_path, "theme = psamathe-light")
    root = _theme_chroot(tmp_path, "com.aptosid.kde.light.desktop")
    b.configure_theme("c")
    assert (root / "etc/xdg/fll-theme/kdeglobals").is_file()
    assert not (root / "etc/xdg/fll-theme/kscreenlockerrc").exists()
    assert not (root / "etc/plasmalogin.conf").exists()


def test_theme_without_plasma_warns(tmp_path, caplog):
    b = _theme_builder(tmp_path, "theme = psamathe-dusk")
    root = _theme_chroot(tmp_path)
    b.configure_theme("c")
    assert "is for Plasma" in caplog.text
    assert not (root / "etc/xdg").exists()


def test_theme_nemesis(tmp_path):
    b = _theme_builder(tmp_path, "theme = nemesis")
    root = _theme_chroot(tmp_path, "com.aptosid.kde.nemesis.desktop")
    os.makedirs(root / "etc/calamares/branding/aptosid-nemesis")
    b.configure_theme("c")
    xdg = root / "etc/xdg/fll-theme"
    assert (xdg / "konsolerc").read_text() == (
        "[Desktop Entry]\nDefaultProfile=aptosid-nemesis.profile\n")
    assert (xdg / "yakuakerc").read_text() == "[Appearance]\nSkin=default\n"
    assert "\nbranding: aptosid-nemesis\n" in (
        root / "etc/calamares/settings.conf").read_text()


@pytest.mark.parametrize("profile, kde", [("kde-lite", True), ("lxqt", False)])
def test_theme_packages(tmp_path, profile, kde):
    b = _theme_builder(tmp_path, "theme = nemesis")
    b.conf["chroots"]["c"]["packages"]["profile"] = [profile]
    packages = b.parse_package_profile("c").packages
    assert "aptosid-art-grub-nemesis" in packages
    assert ("aptosid-art-kde-nemesis" in packages) == kde


@pytest.mark.parametrize("name, branding", [
    ("psamathe", "aptosid"),
    ("psamathe-dusk", "aptosid-dusk"),
    ("nemesis", "aptosid-nemesis"),
])
def test_theme_refind_icon_and_banner(tmp_path, monkeypatch, name, branding):
    b = _theme_builder(tmp_path, f"theme = {name}\nbootloader = refind")
    root = tmp_path / "c"
    os.makedirs(root / "usr/share/refind/refind")
    (root / "usr/share/refind/refind/refind_x64.efi").write_text("efi")
    os.makedirs(root / "etc/calamares/branding" / branding)
    (root / "etc/calamares/branding" / branding / "aptosid-icon.png").write_text(branding)
    os.makedirs(root / "usr/share/wallpapers")
    (root / "usr/share/wallpapers/image.png").write_text(name)
    wide = b.conf["distro"]["FLL_WALLPAPER"].lstrip("/") + "-wide.png"
    os.symlink("image.png", root / wide)
    os.makedirs(root / "boot")
    (root / "boot/vmlinuz-1").write_text("kernel")
    (root / "boot/initrd.img-1").write_text("initrd")
    monkeypatch.setattr(b, "exec_cmd", lambda *a, **k: None)
    b.stage_refind("c")
    boot = tmp_path / "staging/efi/EFI/BOOT"
    assert (boot / "icons/os_aptosid.png").read_text() == branding
    assert (boot / "background.png").read_text() == name


@pytest.mark.parametrize("name, lnf", [
    ("psamathe-light", "com.aptosid.kde.light.desktop"),
    ("nemesis", "com.aptosid.kde.nemesis.desktop"),
])
def test_theme_login_screen_colours(tmp_path, name, lnf):
    b = _theme_builder(tmp_path, f"theme = {name}")
    root = _theme_chroot(tmp_path, lnf)
    conf = root / "etc/tmpfiles.d/fll-theme.conf"
    b.configure_theme("c")
    assert not conf.exists()
    os.makedirs(root / "usr/lib/tmpfiles.d")
    (root / "usr/lib/tmpfiles.d/plasmalogin.conf").write_text("")
    b.configure_theme("c")
    line = conf.read_text().splitlines()[1]
    assert line.startswith("f /var/lib/plasmalogin/.config/kdeglobals 0600 ")
    assert line.endswith(f" - [KDE]\\nLookAndFeelPackage={lnf}\\n")
