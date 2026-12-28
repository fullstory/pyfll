# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Kel Modderman <kelvmod@gmail.com>

import os
import re
from dataclasses import dataclass, field

from configobj import ConfigObj, ConfigObjError
from debian.debian_support import Version

from pyfll.dlopen import missing_dlopen
from pyfll.exceptions import FllError, FllLocalesError
from pyfll.locales import FllLocales
from pyfll.util import deduplicate_list, multiline_to_list

# Path, relative to --share, of the whitelist controlling which packages'
# Recommends get pulled in. Also used as the label surfaced in failure analysis.
RECOMMENDS_WHITELIST = os.path.join("modules", "recommends")


def is_manifest_package(name: str) -> bool:
    """Whether a package belongs in the manifest and source list. Excludes
    cdebootstrap-helper* scaffolding, which is purged from the final image."""
    return not name.startswith("cdebootstrap-helper")


def source_pkg_specs(status: dict, packages: list) -> list:
    """Build deduplicated apt-get source specs ('<source>=<source_version>')
    from parsed dpkg status data, skipping cdebootstrap-helper packages.
    Includes the sources of code built into a package (Built-Using)."""
    seen = set()
    specs = []
    for pkg in packages:
        if not is_manifest_package(pkg):
            continue
        own = (status[pkg]["source"], status[pkg]["source_version"])
        for srcpkg, srcver in [own, *status[pkg]["built_using"]]:
            if (srcpkg, srcver) not in seen:
                seen.add((srcpkg, srcver))
                specs.append(f"{srcpkg}={srcver}")
    return specs


def parse_dependency_groups(dep_str: str) -> list:
    """Parse a Depends/Recommends string into a list of OR groups.
    Each group is a list of package names (version constraints stripped)."""
    groups = []
    for group in dep_str.split(","):
        alts = []
        for alt in group.split("|"):
            alt = alt.strip()
            if alt:
                alts.append(alt.split()[0])
        if alts:
            groups.append(alts)
    return groups


@dataclass
class FllProfile:
    """
    Holds the package-related data collected from a single profile file and
    all modules it references.

    Attributes:
        debconf       - debconf pre-seed lines loaded pre-installation
        packages      - Debian package names
        sources       - package name -> set of profile/module files declaring it
        closures      - one sources dict per merged package profile
        recommended_by - recommended package -> set of packages that recommend it
        flatpaks      - flatpak app IDs from flathub
        flatpaks_beta - flatpak app IDs from flathub-beta
        desktops      - X11/wayland session .desktop file names
        groups        - groups to add live user into
        preinst       - paths to preinst scripts to run pre-installation
        postinst      - paths to postinst scripts to run post-installation
        manifest      - package manifest data
    """

    debconf: set = field(default_factory=set)
    packages: set = field(default_factory=set)
    sources: dict = field(default_factory=dict)
    closures: list = field(default_factory=list)
    recommended_by: dict = field(default_factory=dict)
    flatpaks: set = field(default_factory=set)
    flatpaks_beta: set = field(default_factory=set)
    desktops: set = field(default_factory=set)
    groups: set = field(default_factory=set)
    preinst: set = field(default_factory=set)
    postinst: set = field(default_factory=set)
    manifest: dict = field(default_factory=dict)

    def add_package(self, name, source=None):
        """Add a package, optionally recording the file it was declared in
        (used to trace an install failure back to a profile or module)."""
        self.packages.add(name)
        if source:
            self.sources.setdefault(name, set()).add(source)

    @property
    def duplicates(self) -> dict:
        """Packages named in more than one file of a single profile closure."""
        dupes = {}
        for closure in self.closures or [self.sources]:
            for name, origins in closure.items():
                if len(origins) > 1:
                    dupes.setdefault(name, set()).update(origins)
        return {name: sorted(origins) for name, origins in dupes.items()}

    @property
    def overlaps(self) -> dict:
        """Packages a chroot's several profiles each declare for themselves, in
        files of their own. Expected by design - every profile has to work when
        built on its own - so this is overlap, not redundancy. A package the
        closures share through one and the same file is a single declaration
        expanded twice and is not counted."""
        dupes = self.duplicates
        counts = {}
        for closure in self.closures:
            for name, origins in closure.items():
                seen = counts.setdefault(name, [0, set()])
                seen[0] += 1
                seen[1].update(origins)
        return {
            name: sorted(origins)
            for name, (count, origins) in counts.items()
            if count > 1 and len(origins) > 1 and name not in dupes
        }

    def merge(self, other):
        """Add all items from another FllProfile into this one. Each profile
        merged in is one closure, kept apart so overlap between profiles can be
        told from redundancy inside one."""
        self.closures.extend(other.closures or [other.sources])
        self.debconf.update(other.debconf)
        self.packages.update(other.packages)
        for name, origins in other.sources.items():
            self.sources.setdefault(name, set()).update(origins)
        self.flatpaks.update(other.flatpaks)
        self.flatpaks_beta.update(other.flatpaks_beta)
        self.desktops.update(other.desktops)
        self.groups.update(other.groups)
        self.preinst.update(other.preinst)
        self.postinst.update(other.postinst)


class PackageProfileMixin:
    """Mixin providing package profile parsing, dependency resolution, and manifest writing."""

    def _merge_conf_sections(self, conf, origin, arch, pkg_profile):
        """Merge the sections common to a profile and a module ConfigObj into
        pkg_profile. packages/packages_<arch> route through add_package so the
        declaring file is recorded as each package's origin; the rest are plain
        set adds. (A profile also carries `modules`, handled by the caller.)"""
        if "desc" in conf:
            for line in multiline_to_list(conf["desc"]):
                self.log.debug(f"  {line}")

        # (section, target set); target None means route through add_package.
        sections = [
            ("debconf", pkg_profile.debconf),
            ("packages", None),
            (f"packages_{arch}", None),
            ("flatpaks", pkg_profile.flatpaks),
            (f"flatpaks_{arch}", pkg_profile.flatpaks),
            ("flatpaks_beta", pkg_profile.flatpaks_beta),
            ("desktops", pkg_profile.desktops),
            ("groups", pkg_profile.groups),
        ]
        for section, target in sections:
            if section not in conf:
                continue
            self.log.debug(f"{section}:")
            for line in multiline_to_list(conf[section]):
                if target is None:
                    pkg_profile.add_package(line, origin)
                else:
                    target.add(line)
                self.log.debug(f"  {line}")

    def _read_configobj(self, path: str, configspec: str = None) -> ConfigObj:
        """Parse a profile or module file, and validate it if a configspec is
        given.

        ConfigObj raises ConfigObjError on a malformed file - a stray or
        unterminated triple-quote, say - which would otherwise reach the user as
        a raw traceback instead of a message naming the file and the lines at
        fault. Report the first few offending lines: one bad quote invalidates
        every line after it, so the whole list is noise."""
        try:
            conf = ConfigObj(path, configspec=configspec)
        except ConfigObjError as exc:
            self.log.critical(f"failed to parse {path}: {exc}")
            errors = getattr(exc, "errors", [])
            for error in errors[:3]:
                self.log.critical(f"    line {error.line_number}: {error.line.strip()}")
            if len(errors) > 3:
                self.log.critical(f"    ... and {len(errors) - 3} more line(s)")
            raise FllError
        if configspec:
            self.validate_configobj(conf)
        return conf

    def _register_maint_scripts(self, base_path, pkg_profile):
        """Register a profile/module's .preinst/.postinst scripts if present."""
        for kind, target in (
            ("preinst", pkg_profile.preinst),
            ("postinst", pkg_profile.postinst),
        ):
            script = f"{base_path}.{kind}"
            if os.path.isfile(script):
                self.log.debug(f"registering {kind} script: {script}")
                target.add(script)

    def expand_pkg_profile(
        self, chroot: str, profile: str, modules_dir: str, browser: bool = True
    ) -> FllProfile:
        """Return a FllProfile for a given chroot and profile.

        With *browser* false the chroot's configured browser is left out. A
        browser is orthogonal to a profile - any profile can be built with any
        of them - so the audit resolves each browser as a target of its own
        rather than bolting one onto every profile it audits."""
        pkg_profile = FllProfile()
        for package in self.conf["chroots"][chroot]["packages"].get("packages"):
            pkg_profile.packages.add(package)
        arch = self.conf["chroots"][chroot]["packages"]["arch"]
        linux = self.conf["chroots"][chroot]["packages"]["linux"]
        if browser:
            for browser_pkg in self.conf["chroots"][chroot]["packages"]["browser"]:
                pkg_profile.packages.add(browser_pkg)

        ro_fs = self.conf["options"]["readonly_filesystem"]
        if ro_fs == "squashfs":
            pkg_profile.packages.add("squashfs-tools")
        elif ro_fs == "erofs":
            pkg_profile.packages.add("erofs-utils")

        pkg_profile.packages.add("dracut")

        bootloader = self.conf["options"]["bootloader"]
        if bootloader == "grub" or bootloader == "grub-efi":
            # grub-pc conflicts with grub's EFI package, whose postinst keeps
            # an installed system's ESP loader current
            bios = arch in ("amd64", "i386") and bootloader == "grub"
            if bios:
                pkg_profile.packages.add("grub-pc")
            efi = {"amd64": "grub-efi-amd64", "i386": "grub-efi-ia32",
                   "arm64": "grub-efi-arm64"}.get(arch)
            if efi and bios:
                # the EFI package is stashed for Calamares (stash_grub_efi)
                pkg_profile.packages.add(efi + "-bin")
            elif efi:
                pkg_profile.packages.add(efi)
            if efi:
                # Calamares installs the EFI fallback loader too
                pkg_profile.debconf.add(f"{efi} grub2/force_efi_extra_removable boolean true")
        elif bootloader == "systemd-boot":
            pkg_profile.packages.update(["systemd-boot", "systemd-boot-efi"])
            # optical boot pulls in systemd-loop@, which runs systemd-dissect
            pkg_profile.packages.add("systemd-container")
        elif bootloader == "refind":
            pkg_profile.packages.add("refind")
            pkg_profile.debconf.add("refind refind/install_to_esp boolean false")

        if self.conf["options"].get("homed"):
            # LUKS homes dlopen libfdisk, only a Recommends of systemd-homed
            pkg_profile.packages.update(["systemd-homed", "libfdisk1"])

        linux_meta = ["linux-image", "linux-headers"]
        pkg_profile.packages.update(
            ["-".join([prefix, linux]) for prefix in linux_meta]
        )

        pkg_profile.flatpaks = set(
            self.conf["chroots"][chroot]["flatpak"]["flathub"]["flatpaks"]
        )
        pkg_profile.flatpaks_beta = set(
            self.conf["chroots"][chroot]["flatpak"]["flathub-beta"]["flatpaks"]
        )

        return self.expand_profile_file(
            profile, modules_dir, arch, pkg_profile,
            self.conf["chroots"][chroot]["packages"].get("modules"),
        )

    def expand_profile_file(
        self, profile: str, modules_dir: str, arch: str, pkg_profile: FllProfile,
        conf_modules: list = None,
    ) -> FllProfile:
        """Add a profile file, its modules and *conf_modules* to pkg_profile."""
        fll_profile_spec = os.path.join(self.opts.share, "fll.profile.spec")
        profile_conf = self._read_configobj(profile, configspec=fll_profile_spec)
        profile_origin = os.path.relpath(profile, self.opts.share)

        self._merge_conf_sections(profile_conf, profile_origin, arch, pkg_profile)

        modules = set()
        if "modules" in profile_conf:
            self.log.debug("modules:")
            for module in multiline_to_list(profile_conf["modules"]):
                modules.add(module)
                self.log.debug(f"  {module}")

        if conf_modules:
            self.log.debug("modules (config):")
            for module in conf_modules:
                modules.add(module)
                self.log.debug(f"  {module}")

        self._register_maint_scripts(profile, pkg_profile)

        self.log.debug("---")
        fll_module_spec = os.path.join(self.opts.share, "fll.module.spec")
        for module in modules:
            module_file = os.path.join(modules_dir, module)

            if not os.path.isfile(module_file):
                self.log.critical(f"no such module file: {module_file}")
                raise FllError

            module_conf = self._read_configobj(module_file, configspec=fll_module_spec)
            module_origin = os.path.relpath(module_file, self.opts.share)

            self._merge_conf_sections(module_conf, module_origin, arch, pkg_profile)
            self._register_maint_scripts(module_file, pkg_profile)

            self.log.debug("---")

        if any([pkg_profile.flatpaks, pkg_profile.flatpaks_beta]):
            pkg_profile.packages.add("flatpak")

        return pkg_profile

    def add_theme_packages(self, pkg_profile: FllProfile) -> None:
        """Add the packages of the configured theme to pkg_profile."""
        packages = multiline_to_list(self.theme["packages"])
        if "aptosid-settings-kde" in pkg_profile.packages:
            packages += multiline_to_list(self.theme["packages_kde"])
        for package in packages:
            pkg_profile.add_package(
                package, f"themes/{self.conf['options']['theme']}"
            )

    def parse_package_profile(self, chroot: str) -> FllProfile:
        """Parse packages profile for each chroot."""
        profiles = self.conf["chroots"][chroot]["packages"]["profile"]
        profile_dir = os.path.join(self.opts.share, "profiles")
        modules_dir = os.path.join(self.opts.share, "modules")

        chroot_profile = FllProfile()
        for profile_name in profiles:
            self.log.info(f"{chroot} - processing package profile: {profile_name}")
            profile_path = os.path.join(profile_dir, profile_name)
            if not os.path.isfile(profile_path):
                self.log.critical(f"no such package profile: {profile_path}")
                raise FllError
            chroot_profile.merge(
                self.expand_pkg_profile(chroot, profile_path, modules_dir)
            )

        self.add_theme_packages(chroot_profile)

        self.log.debug(f"debconf summary for {chroot}:")
        for item in sorted(chroot_profile.debconf):
            self.log.debug(f"  {item}")

        self.log.debug(f"desktops summary for {chroot}:")
        for item in sorted(chroot_profile.desktops):
            self.log.debug(f"  {item}")

        self.log.debug(f"package summary for {chroot}:")
        for item in sorted(chroot_profile.packages):
            self.log.debug(f"  {item}")

        self.log.debug(f"flatpaks summary for {chroot}:")
        for item in sorted(chroot_profile.flatpaks):
            self.log.debug(f"  {item}")

        self.log.debug(f"flatpaks_beta summary for {chroot}:")
        for item in sorted(chroot_profile.flatpaks_beta):
            self.log.debug(f"  {item}")

        self.log.debug(f"groups summary for {chroot}:")
        for item in sorted(chroot_profile.groups):
            self.log.debug(f"  {item}")

        self.log.debug(f"preinst summary for {chroot}:")
        for item in sorted(chroot_profile.preinst):
            self.log.debug(f"  {item}")

        self.log.debug(f"postinst summary for {chroot}:")
        for item in sorted(chroot_profile.postinst):
            self.log.debug(f"  {item}")

        return chroot_profile

    def detect_linux_version(self, chroot: str) -> list:
        """Return a list of installed linux-image version strings, newest first."""
        linux = self.conf["chroots"][chroot]["packages"]["linux"]
        linux_meta = f"linux-image-{linux}"
        linux_images = [
            f[len("linux-image-"):]
            for f in self.profiles[chroot].manifest
            if f.startswith("linux-image-") and not f == linux_meta
        ]

        if len(linux_images) > 0:
            linux_images.sort(key=Version, reverse=True)
            return linux_images

        self.log.critical(f"{chroot} - failed to detect linux version")
        raise FllError

    def detect_locale_packages(
        self, locales: list, wanted: list, available: dict
    ) -> list:
        """Provide automated detection for extra locales packages."""
        self.log.debug(f"detecting packages for locales: {' '.join(locales)}")

        locales_pkg_map_file = os.path.join(self.opts.share, "data", "locales-pkg-map")
        locales_pkg_map = ConfigObj(locales_pkg_map_file)
        self.log.debug("locales_pkg_map:")
        self.log.debug(locales_pkg_map)

        fll_locales = FllLocales(available, wanted, locales_pkg_map)
        locales_list = []
        for locale in sorted(locales):
            try:
                loc_pkg_list = fll_locales.detect_locale_packages(locale)
            except FllLocalesError:
                self.log.exception(f"Failed to parse locale string: {locale}")
                raise FllError
            else:
                locales_list.extend(loc_pkg_list)

        self.log.debug(f"locales_list: {' '.join(locales_list)}")
        return locales_list

    def detect_recommended_packages(
        self, wanted: dict, available: dict, installed: set, recommended_by: dict = None
    ) -> list:
        """Provide automated detection for packages in recommends whitelist.

        When *recommended_by* is given, records each detected package ->
        the package that recommended it, so an install failure can be traced
        back to its origin."""
        apt_recommends = self.conf["options"].get("apt_recommends")
        if apt_recommends == "yes":
            return []

        self.log.debug("detecting whitelisted recommended packages...")
        rec_module = ConfigObj(os.path.join(self.opts.share, RECOMMENDS_WHITELIST))
        try:
            rec_dict = dict(
                [(p, True) for p in multiline_to_list(rec_module["packages"])]
            )
        except KeyError:
            return []

        self.log.debug(f"rec_dict: {rec_dict}")

        rec_list = []
        for p in wanted.keys():
            if p not in rec_dict:
                continue
            pkg_data = available.get(p)
            if not pkg_data:
                continue
            recommends_str = pkg_data.get("recommends", "")
            if not recommends_str:
                continue
            for group in parse_dependency_groups(recommends_str):
                if any(alt in wanted for alt in group):
                    continue
                first = group[0]
                if first not in installed:
                    self.log.debug(f"recommended package detected: {first} (via {p})")
                    rec_list.append(first)
                    if recommended_by is not None:
                        recommended_by.setdefault(first, set()).add(p)
        return rec_list

    def _read_dpkg_status(self, chroot: str) -> dict:
        """Parse /var/lib/dpkg/status; return {name: {version, source, source_version,
        built_using}} for each installed package."""
        status_file = os.path.join(self.temp, chroot, "var/lib/dpkg/status")
        packages = {}
        with open(status_file) as f:
            for stanza_text in f.read().split("\n\n"):
                stanza = {}
                for line in stanza_text.splitlines():
                    if line and not line.startswith(" "):
                        key, _, val = line.partition(": ")
                        stanza[key] = val
                if "installed" not in stanza.get("Status", ""):
                    continue
                name = stanza.get("Package")
                ver = stanza.get("Version")
                if not name or not ver:
                    continue
                src = stanza.get("Source", name)
                if "(" in src:
                    srcver = src[src.index("(") + 1: src.index(")")]
                    src = src[: src.index(" (")]
                else:
                    srcver = ver
                packages[name] = {
                    "version": ver,
                    "source": src,
                    "source_version": srcver,
                    "built_using": re.findall(
                        r"(\S+) \(= (\S+)\)", stanza.get("Built-Using", "")
                    ),
                }
        return packages

    def _read_apt_packages(self, chroot: str) -> dict:
        """Parse apt Packages files; return {name: {version, recommends}}
        for all available packages, keeping the highest version when a package
        appears in multiple index files."""
        packages = {}
        lists_dir = os.path.join(self.temp, chroot, "var/lib/apt/lists")
        if not os.path.isdir(lists_dir):
            return packages
        for fname in sorted(os.listdir(lists_dir)):
            if not fname.endswith("_Packages"):
                continue
            with open(os.path.join(lists_dir, fname)) as f:
                for stanza_text in f.read().split("\n\n"):
                    stanza = {}
                    for line in stanza_text.splitlines():
                        if line and not line.startswith(" "):
                            key, _, val = line.partition(": ")
                            stanza[key] = val
                    name = stanza.get("Package")
                    ver = stanza.get("Version")
                    if not name or not ver:
                        continue
                    if name in packages:
                        if Version(ver) <= Version(packages[name]["version"]):
                            continue
                    packages[name] = {
                        "version": ver,
                        "recommends": stanza.get("Recommends", ""),
                    }
        return packages

    def _resolve_source_uris(self, chroot: str, srcpkg_specs: list) -> str:
        """Retrieve 'apt-get source --print-uris' output for srcpkg_specs.

        Specs are '<source>=<source_version>'; --only-source forces apt to
        treat the name as a source package. Without it apt reads the name as a
        binary first, so a source (e.g. libxml2) whose name is also shipped as
        a transitional binary of a different source (libxml2.9) mis-resolves
        and fails.

        A single unresolvable spec (a repo with no deb-src, a source renamed
        or superseded in the pool since the chroot was populated, etc.) fails
        the whole batch, so on failure retry package-by-package and warn on
        individual misses instead of aborting manifest generation. A miss is
        returned as if it were a URI: getsources fails on it."""
        try:
            return self.chroot_output(
                chroot,
                ["apt-get", "source", "--print-uris", "--only-source"] + srcpkg_specs,
                quiet=True,
            )
        except FllError:
            self.log.warning(
                f"{chroot} - bulk source URI resolution failed; "
                "retrying package-by-package"
            )

        output = ""
        for spec in srcpkg_specs:
            try:
                output += self.chroot_output(
                    chroot,
                    ["apt-get", "source", "--print-uris", "--only-source", spec],
                    quiet=True,
                )
            except FllError:
                self.log.warning(f"{chroot} - could not resolve source package: {spec}")
                output += f"'{spec}'\n"
        return output

    def write_manifest(self, chroot: str) -> None:
        """Collect package and source package URI information from each chroot."""
        self.log.info(f"{chroot} - writing package manifest...")

        status = self._read_dpkg_status(chroot)
        manifest = {
            name: data["version"]
            for name, data in status.items()
            if is_manifest_package(name)
        }
        self.profiles[chroot].manifest = manifest

        packages = list(manifest.keys())
        if not packages:
            self.log.critical(f"{chroot} - no installed packages found in dpkg status")
            raise FllError
        pkg_maxlen = max(len(pkg) for pkg in packages)
        packages.sort()

        distro_name = self.conf["distro"]["FLL_DISTRO_NAME"]
        manifest_name = f"{distro_name}-{self.timestamp}.{self.run_id}.manifest.{chroot}"
        manifest_file = os.path.join(self.opts.output_dir, manifest_name)

        try:
            with open(manifest_file, "w") as manifest_fh:
                manifest_fh.writelines(
                    [
                        f"{pkg.ljust(pkg_maxlen)} " + f"{manifest[pkg]}\n"
                        for pkg in packages
                    ]
                )
            os.chown(manifest_file, self.opts.uid, self.opts.gid)
        except OSError:
            self.log.exception(f"failed to write file: {manifest_file}")
            raise FllError

        if self.opts.binary:
            return

        self.log.info(f"{chroot} - writing source package URIs...")
        srcpkg_specs = source_pkg_specs(status, packages)
        output = self._resolve_source_uris(chroot, srcpkg_specs)
        uris = [
            line.split("'")[1]
            for line in output.splitlines()
            if line.startswith("'")
        ]
        uris.sort()

        sources_list = deduplicate_list(uris)

        sources_name = f"{distro_name}-{self.timestamp}.{self.run_id}.sources.{chroot}"
        sources_file = os.path.join(self.opts.output_dir, sources_name)

        try:
            with open(sources_file, "w") as sources_fh:
                sources_fh.writelines([f"{s}\n" for s in sources_list])
            os.chown(sources_file, self.opts.uid, self.opts.gid)
        except OSError:
            self.log.exception(f"failed to write filename: {sources_file}")
            raise FllError

    def report_missing_dlopen(self, chroot: str) -> None:
        """Warn about libraries the chroot's ELF dlopen metadata requires or
        recommends but which are not installed."""
        missing = missing_dlopen(os.path.join(self.temp, chroot))
        for feature, info in sorted(missing.items()):
            wanted_by = sorted(info["wanted_by"])
            more = f" and {len(wanted_by) - 1} more" if len(wanted_by) > 1 else ""
            self.log.warning(
                f"{chroot} - dlopen feature {feature} lacks "
                f"{' '.join(sorted(info['sonames']))} (wanted by {wanted_by[0]}{more})"
            )
