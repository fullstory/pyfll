import re
import shutil
from pathlib import Path

import pytest

from pyfll.calaconf import calamares_conf, expand_install
from pyfll.exceptions import FllError

SHARE = Path(__file__).parent.parent / "share"


@pytest.fixture
def share(tmp_path):
    for spec in SHARE.glob("*.spec"):
        shutil.copy(spec, tmp_path)
    for name in ("profiles", "modules", "themes"):
        (tmp_path / name).mkdir()
    shutil.copy(SHARE / "themes/psamathe", tmp_path / "themes")
    (tmp_path / "themes/psamathe").write_text(
        'desc = x\npackages = art\npackages_kde = art-kde\n'
        'boot_theme = x\nFLL_WALLPAPER = x\nFLL_GFXBOOT_THEME = x\n'
    )
    (tmp_path / "profiles/kde-lite").write_text(
        'desc = KDE\npackages = plasma-desktop\npackages_arm64 = arm-tool\n'
        'packages_amd64 = pc-tool\ndesktops = plasma\nmodules = tools\n'
    )
    (tmp_path / "modules/tools").write_text(
        'desc = tools\npackages = upower\ndebconf = "a a/b string c: d"\n'
    )
    (tmp_path / "modules/tools.postinst").write_text('#!/bin/sh -e\n\n\techo "a: b"\n')
    (tmp_path / "modules/recommends").write_text('packages = upower\n')
    lists = tmp_path / "root/var/lib/apt/lists"
    lists.mkdir(parents=True)
    (lists / "sid_Packages").write_text(
        "Package: upower\nVersion: 1\nRecommends: polkitd\n\n"
        "Package: plasma-desktop\nVersion: 1\nRecommends: games\n"
    )
    return tmp_path


def test_conf_is_the_profile_without_the_live_medium(share):
    yaml = pytest.importorskip("yaml")
    profile = expand_install(str(share), str(share / "root"), "arm64", "kde-lite")
    assert yaml.safe_load(calamares_conf(profile)) == {
        "desktop": "plasma",
        "packages": {
            "extra": ["arm-tool", "art", "plasma-desktop", "polkitd", "upower"]
        },
        "debconf": ["a a/b string c: d"],
        "scripts": {"tools.postinst": '#!/bin/sh -e\n\n\techo "a: b"\n'},
    }


def test_unknown_profile_is_refused(share):
    with pytest.raises(FllError):
        expand_install(str(share), str(share / "root"), "arm64", "gone")


def test_flatpaks_are_refused(share):
    with open(share / "profiles/kde-lite", "a") as fh:
        fh.write("flatpaks = org.example.App\n")
    with pytest.raises(FllError):
        expand_install(str(share), str(share / "root"), "arm64", "kde-lite")


MENU = re.findall(
    r"^([\w-]+) \w+$",
    (SHARE / "profiles/minimal-installer.postinst").read_text(),
    re.MULTILINE,
)


@pytest.mark.parametrize("name", MENU)
@pytest.mark.parametrize("arch", ["amd64", "arm64"])
def test_the_installer_can_read_every_profile_on_its_menu(tmp_path, arch, name):
    yaml = pytest.importorskip("yaml")
    (tmp_path / "var/lib/apt/lists").mkdir(parents=True)
    profile = expand_install(str(SHARE), str(tmp_path), arch, name)
    conf = yaml.safe_load(calamares_conf(profile))
    assert conf["desktop"]
    assert set(conf["packages"]["extra"]) == set(profile.packages)
    assert set(conf["debconf"] or []) == set(profile.debconf)
    for script in profile.postinst:
        assert conf["scripts"][Path(script).name] == Path(script).read_text()
