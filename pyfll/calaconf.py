# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Kel Modderman <kelvmod@gmail.com>

import argparse
import json
import logging
import os
import subprocess
import sys
import sysconfig
import textwrap

from configobj import ConfigObj
from validate import Validator

from pyfll.builder import FLLBuilder
from pyfll.exceptions import FllError
from pyfll.profile import FllProfile


def expand_install(share: str, root: str, arch: str, name: str) -> FllProfile:
    """Return the FllProfile of an installed system: the profile called *name*,
    the default theme's packages and the whitelisted recommends, as the apt
    lists in *root* have them."""
    fll = FLLBuilder(argparse.Namespace(share=share))
    fll.temp = root
    fll.conf = ConfigObj(configspec=os.path.join(share, "fll.conf.spec"))
    fll.conf.validate(Validator())
    fll.init_theme()

    path = os.path.join(share, "profiles", name)
    if not os.path.isfile(path):
        fll.log.critical(f"no such package profile: {name}")
        raise FllError
    profile = fll.expand_profile_file(
        path, os.path.join(share, "modules"), arch, FllProfile()
    )
    if profile.preinst or profile.flatpaks or profile.flatpaks_beta:
        fll.log.critical(f"{name}: preinst scripts and flatpaks are for images only")
        raise FllError
    fll.add_theme_packages(profile)
    profile.packages.update(fll.detect_recommended_packages(
        dict.fromkeys(sorted(profile.packages)), fll._read_apt_packages(""), set()
    ))
    return profile


def calamares_conf(profile: FllProfile) -> str:
    """Return what the profile adds to aptosid-bootstrap.conf, the settings of
    the Calamares job that downloads a system."""
    lines = [
        f"desktop: {json.dumps(min(profile.desktops, default=''))}",
        "packages:",
        "  extra:",
        *(f"    - {package}" for package in sorted(profile.packages)),
        "debconf:",
        *(f"  - {json.dumps(line)}" for line in sorted(profile.debconf)),
        "scripts:",
    ]
    for script in sorted(profile.postinst):
        with open(script) as fh:
            lines += [f"  {os.path.basename(script)}: |",
                      textwrap.indent(fh.read(), "    ").rstrip("\n")]
    return "\n".join(lines) + "\n"


def main() -> None:
    share = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "../share")
    if not os.path.isdir(share):
        share = os.path.join(sysconfig.get_path("data"), "share", "pyfll")
    cli = argparse.ArgumentParser(
        prog="calaconf",
        description="Print the Calamares configuration that downloads and "
        "installs a package profile.",
    )
    cli.add_argument("profile", help="One of share/profiles.")
    cli.add_argument("--arch", help="Architecture. Default: that of --root")
    cli.add_argument("--root", default="/", metavar="<directory>",
                     help="System to read the apt lists of. Default: %(default)s")
    cli.add_argument("--share", default=os.path.normpath(share),
                     metavar="<directory>",
                     help="Directory of the profiles. Default: %(default)s")
    args = cli.parse_args()

    errors = logging.StreamHandler()
    errors.setLevel(logging.ERROR)
    errors.setFormatter(logging.Formatter("E: %(message)s"))
    logging.getLogger("log").addHandler(errors)
    arch = args.arch or subprocess.check_output(
        ["dpkg", f"--root={args.root}", "--print-architecture"], text=True
    ).strip()
    try:
        profile = expand_install(args.share, args.root, arch, args.profile)
    except FllError:
        sys.exit(1)
    print(calamares_conf(profile), end="")


if __name__ == "__main__":
    main()
