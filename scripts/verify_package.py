#!/usr/bin/env python3
"""inspect the finished deb: layout, permissions, slices, deployment targets and app resources"""

import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile


def run(command, cwd=None, check=True):
    result = subprocess.run(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if check and result.returncode != 0:
        raise RuntimeError("%s failed:\n%s" % (" ".join(command), result.stdout))
    return result.stdout


def fail(message):
    print("verify: " + message, file=sys.stderr)
    raise SystemExit(1)


def tool(name):
    tc = os.environ.get("SI_TC")
    if tc:
        candidate = os.path.join(tc, name)
        if os.path.isfile(candidate):
            return candidate
    found = shutil.which(name)
    if not found:
        fail("cannot find %s; set SI_TC" % name)
    return found


def archs(binary):
    info = run([tool("lipo"), "-info", binary])
    match = re.search(r"are:\s*(.+)$", info)
    if match:
        return match.group(1).split()
    match = re.search(r"architecture:\s*(\S+)", info)
    return [match.group(1)] if match else []


def min_os(binary, arch):
    output = run([tool("otool"), "-arch", arch, "-l", binary])
    match = re.search(r"LC_VERSION_MIN_IPHONEOS.*?version\s+([0-9.]+)", output, re.S)
    if match:
        return match.group(1)
    match = re.search(r"LC_BUILD_VERSION.*?minos\s+([0-9.]+)", output, re.S)
    return match.group(1) if match else ""


def linked(binary):
    output = run([tool("otool"), "-arch", "armv7", "-L", binary])
    return [line.strip().split(" ")[0] for line in output.splitlines()[1:] if line.strip()]


def png_size(path):
    data = open(path, "rb").read(24)
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        fail("%s is not a png" % path)
    return struct.unpack(">II", data[16:24])


def check_binary(path, label, minimum):
    slices = archs(path)
    if sorted(slices) != ["arm64", "armv7"]:
        fail("%s has slices %s, not armv7 and arm64" % (label, slices))
    for arch in slices:
        version = min_os(path, arch)
        if version != minimum[arch]:
            fail("%s %s deployment target is %s, expected %s" % (label, arch, version, minimum[arch]))
    for library in linked(path):
        if "libssl" in library or "libcrypto" in library:
            fail("%s links a dynamic openssl: %s" % (label, library))
    return slices


def main():
    if len(sys.argv) < 2:
        fail("usage: verify_package.py <deb> [signed]")
    package = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "signed"
    if not os.path.isfile(package):
        fail("missing %s" % package)
    package_name = run(["dpkg-deb", "-f", package, "Package"]).strip()
    version = run(["dpkg-deb", "-f", package, "Version"]).strip()
    if package_name != "com.shiro.injector":
        fail("package name is %s" % package_name)
    if not version:
        fail("package version is empty")
    listing = run(["dpkg-deb", "-c", package])
    for line in listing.splitlines():
        if not line.startswith("drwxr-xr-x root/root") and not line.startswith("-rwxr-xr-x root/root") and not line.startswith("-rw-r--r-- root/root"):
            fail("unexpected ownership or mode: %s" % line)
        if "/var/jb/" in line:
            fail("rootless path in a rootful package: %s" % line)
    with tempfile.TemporaryDirectory() as directory:
        run(["dpkg-deb", "-x", package, directory])
        control = os.path.join(directory, "CONTROL")
        os.makedirs(control)
        run(["dpkg-deb", "-e", package, control])
        app = os.path.join(directory, "Applications", "ShiroInjector.app")
        if not os.path.isdir(app):
            fail("the app bundle is missing")
        for name in ("ShiroInjector", "Info.plist", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "Icon.png", "Default.png"):
            if not os.path.isfile(os.path.join(app, name)):
                fail("missing app file %s" % name)
        controls = {"power_on": 68, "power_off": 68, "check": 22}
        for glyph in ("cloud", "bolt", "reconnect", "logs", "code", "info"):
            controls["glyph-" + glyph] = 24
        for base, points in controls.items():
            for scale, suffix in ((1, ""), (2, "@2x"), (3, "@3x")):
                name = base + suffix + ".png"
                path = os.path.join(app, name)
                pixels = points * scale
                if not os.path.isfile(path) or png_size(path) != (pixels, pixels):
                    fail("missing or incorrectly sized control %s" % name)
        if not os.access(os.path.join(app, "ShiroInjector"), os.X_OK):
            fail("the app executable is not executable")
        with open(os.path.join(app, "Info.plist"), "rb") as handle:
            info = plistlib.load(handle)
        if info.get("CFBundleShortVersionString") != version or info.get("CFBundleVersion") != version:
            fail("app version does not match the package version")
        if info.get("MinimumOSVersion") != "5.0":
            fail("unexpected minimum ios version in Info.plist")
        for base in info.get("CFBundleIconFiles", []):
            candidates = [base + ".png", base + "@2x.png", base + "@3x.png"]
            if not any(os.path.isfile(os.path.join(app, candidate)) for candidate in candidates):
                fail("missing icon for %s" % base)
        for launch in ("Default.png", "Default@2x.png", "Default-568h@2x.png",
                       "Default-Portrait~ipad.png", "Default-Portrait@2x~ipad.png",
                       "Default-Landscape~ipad.png", "Default-Landscape@2x~ipad.png"):
            if not os.path.isfile(os.path.join(app, launch)):
                fail("missing launch image %s" % launch)
        for entry in info.get("UILaunchImages", []):
            base = entry.get("UILaunchImageName")
            if not base:
                fail("launch image without a name")
            if not any(name.startswith(base) and name.endswith(".png") for name in os.listdir(app)):
                fail("missing images for launch entry %s" % base)
        check_binary(os.path.join(app, "ShiroInjector"), "app", {"armv7": "5.0", "arm64": "7.0"})
        for name in ("shiroinjectord", "shiroinjectorctl", "shiroinjectorkick"):
            path = os.path.join(directory, "usr", "bin", name)
            if not os.path.isfile(path) or not os.access(path, os.X_OK):
                fail("missing executable %s" % name)
            check_binary(path, name, {"armv7": "5.0", "arm64": "7.0"})
        docs = os.path.join(directory, "usr", "share", "doc", "com.shiro.injector")
        for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "README.md", "LICENSES/OpenSSL.txt"):
            if not os.path.isfile(os.path.join(docs, name)):
                fail("missing package document %s" % name)
        roots = os.path.join(directory, "usr", "share", "shiro-injector", "roots.pem")
        if not os.path.isfile(roots) or os.path.getsize(roots) < 1000:
            fail("registration trust roots are missing")
        if not os.path.isfile(os.path.join(directory, "Library", "LaunchDaemons", "com.shiro.injector.daemon.plist")):
            fail("the launchd job is missing")
        for script in ("postinst", "prerm", "postrm"):
            path = os.path.join(control, script)
            if not os.path.isfile(path) or not os.access(path, os.X_OK):
                fail("missing package script %s" % script)
        if mode != "--unsigned":
            signer = os.environ.get("SI_LDID") or os.path.join(os.environ.get("SI_TC", ""), "ldid")
            if not os.path.isfile(signer):
                fail("cannot verify signing without SI_TC or SI_LDID")
            entitlements = run([signer, "-e", os.path.join(app, "ShiroInjector")], check=False)
            if "no-sandbox" not in entitlements:
                fail("the app is not signed with the no-sandbox entitlement")
        for path in (os.path.join(directory, "usr", "bin", "shiroinjectord"),
                     os.path.join(directory, "usr", "bin", "shiroinjectorctl"),
                     os.path.join(directory, "usr", "bin", "shiroinjectorkick")):
            if os.path.islink(path):
                fail("an installed binary is a symlink")
        if png_size(os.path.join(app, "Icon.png")) != (57, 57):
            fail("Icon.png has the wrong size")
    print("verify: %s %s, armv7 ios 5.0 and arm64 ios 7.0, layout and resources ok" % (package_name, version))


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        print("verify: %s" % error, file=sys.stderr)
        sys.exit(1)
