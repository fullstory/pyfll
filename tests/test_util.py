# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Kel Modderman <kelvmod@gmail.com>

import re
import subprocess

import pytest

import pyfll.util as util
from pyfll.exceptions import FllError
from pyfll.util import (
    deduplicate_list,
    exclusion_glob_to_regex,
    host_timezone,
    multiline_to_list,
    strip_common_words,
)


def test_deduplicate_list():
    assert deduplicate_list(["b", "a", "b", "c"]) == ["a", "b", "c"]


def test_strip_common_words_word_boundary():
    # the motivating bug: 'labwc' then 'lxqt' share a leading 'l' character but
    # no leading word, so 'lxqt' must survive intact (not become 'xqt').
    assert (
        strip_common_words("debian-sid-amd64-labwc", "debian-sid-amd64-lxqt")
        == "lxqt"
    )
    assert (
        strip_common_words("debian-sid-amd64-cinnamon", "debian-sid-amd64-labwc")
        == "labwc"
    )


def test_strip_common_words_no_common():
    assert strip_common_words("foo-bar", "baz-qux") == "baz-qux"


def test_strip_common_words_multiword_suffix():
    # only whole shared leading words drop; the remainder rejoins with the sep
    assert strip_common_words("debian-sid-amd64-x", "debian-sid-arm64-y") == "arm64-y"


def test_strip_common_words_whole_name_is_not_boilerplate():
    # a prefixing name is identity: this pair used to name itself 'minimal+x'
    assert strip_common_words("minimal", "minimal-x") == "minimal-x"
    assert strip_common_words("kde", "kde-lite") == "kde-lite"
    assert strip_common_words("minimal-x", "minimal-x-extra") == "minimal-x-extra"


def test_strip_common_words_never_empties_a_name():
    # reversed, the result used to be empty
    assert strip_common_words("minimal-x", "minimal") == "minimal"
    assert strip_common_words("debian-sid-amd64", "debian-sid") == "debian-sid"


def _excluded(pattern, path):
    # anchored fullmatch, as builder wraps fragments in ^(...)$
    return re.fullmatch(exclusion_glob_to_regex(pattern), path) is not None


def test_exclusion_glob_star_stays_within_segment():
    assert _excluded("proc/*", "proc/cpuinfo")
    assert not _excluded("proc/*", "proc")
    # descent into matched dirs is pruned by mkfs.erofs, not the regex
    assert not _excluded("proc/*", "proc/1/fd")


def test_exclusion_glob_star_skips_leading_dot():
    assert not _excluded("proc/*", "proc/.hidden")
    assert _excluded("dev/.*", "dev/.udev")
    assert not _excluded("dev/.*", "dev/udev")


def test_exclusion_glob_escapes_regex_specials():
    assert _excluded("boot/initrd.img-*", "boot/initrd.img-6.16-2-amd64")
    assert not _excluded("boot/initrd.img-*", "boot/initrdXimg-1")
    assert _excluded("etc/fstab", "etc/fstab")
    assert not _excluded("etc/fstab", "etc/fstab2")


def test_exclusion_glob_mid_and_trailing_star():
    assert _excluded("etc/*-", "etc/passwd-")
    assert not _excluded("etc/*-", "etc/.foo-")
    assert _excluded("etc/console-setup/*.gz", "etc/console-setup/cached.acm.gz")


def test_multiline_to_list_skips_blank_and_comment_lines():
    text = "foo\n# comment\n\n  bar  \n"
    assert multiline_to_list(text) == ["foo", "bar"]


def fake_localtime(monkeypatch, target):
    def readlink(path):
        if isinstance(target, OSError):
            raise target
        return target

    monkeypatch.setattr(util.os, "readlink", readlink)


@pytest.mark.parametrize("prefix", ["/usr/share", "../usr/share"])
def test_host_timezone_from_localtime(monkeypatch, prefix):
    fake_localtime(monkeypatch, f"{prefix}/zoneinfo/Australia/Brisbane")
    assert host_timezone() == "Australia/Brisbane"


def test_host_timezone_without_localtime_is_utc(monkeypatch):
    fake_localtime(monkeypatch, FileNotFoundError())
    assert host_timezone() == "UTC"


@pytest.mark.parametrize("target", ["/somewhere/else", OSError("not a link")])
def test_host_timezone_unreadable_raises_fllerror(monkeypatch, target):
    fake_localtime(monkeypatch, target)
    with pytest.raises(FllError):
        host_timezone()
