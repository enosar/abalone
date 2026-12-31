#!/usr/bin/env python3
"""Assemble a FreeBSD /usr/local overlay without running target programs.

Arguments: LOCK ARCHIVES_JSON BASE_SYSROOT OUTPUT. ARCHIVES_JSON maps package
names to Nix fixed-output archive paths. All archive bytes are SHA256 checked
again before extraction. Package installation scripts are deliberately not run:
ldconfig is supplied by the guest's library path, shell registration is unused,
and git-daemon accounts are irrelevant to the local functional probes.
"""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import shutil
import stat
import subprocess
import sys
import tarfile


def payload_path(name):
    raw = PurePosixPath(name)
    if ".." in raw.parts:
        raise ValueError("traversing package path: " + name)
    relative = str(raw).lstrip("/")
    if relative != "usr/local" and not relative.startswith("usr/local/"):
        raise ValueError("package attempts to replace base files: " + name)
    return relative


def safe_parent(root, relative):
    current = root
    for part in PurePosixPath(relative).parts[:-1]:
        current = current / part
        if current.is_symlink():
            raise ValueError("package member below symlink: " + str(current))
        current.mkdir(exist_ok=True)
    return root / relative


def main():
    lock = json.loads(Path(sys.argv[1]).read_text())
    archives = json.loads(Path(sys.argv[2]).read_text())
    base = Path(sys.argv[3])
    root = Path(sys.argv[4])
    if lock["format"] != 1 or lock["abi"] != "FreeBSD:14:amd64" or lock["freebsdVersion"] != 1404000:
        raise ValueError("package lock does not target the 14.4 guest")
    root.mkdir(parents=True, exist_ok=True)
    packages = {package["name"]: package for package in lock["packages"]}
    if len(packages) != len(lock["packages"]) or set(packages) != set(archives):
        raise ValueError("package lock/archive identities differ")
    hardlinks = []
    symlinks = []
    directories = {}
    for name, package in packages.items():
        if not set(package["dependencies"]) <= packages.keys():
            raise ValueError("unlocked dependency: " + name)
        if package["freebsdVersion"] > lock["freebsdVersion"]:
            raise ValueError("package requires a newer guest: " + name)
        archive = Path(archives[name])
        with archive.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        if digest != package["sha256"] or archive.stat().st_size != package["size"]:
            raise ValueError("package archive hash/size mismatch: " + name)
        # All locked archives use FreeBSD's tzst packing format. Stream the
        # decompressor into Python's tar reader; never invoke pkg or a guest
        # executable. Manual extraction rejects special files and path escapes.
        with subprocess.Popen(["zstd", "-dc", str(archive)], stdout=subprocess.PIPE) as decoder:
            with tarfile.open(fileobj=decoder.stdout, mode="r|") as contents:
                for member in contents:
                    if member.name.lstrip("./").startswith("+"):
                        continue
                    relative = payload_path(member.name)
                    destination = safe_parent(root, relative)
                    if member.mode & 0o6000:
                        raise ValueError("unexpected setuid/setgid payload: " + member.name)
                    if member.isdir():
                        if destination.is_symlink():
                            raise ValueError("directory replaces a symlink: " + relative)
                        destination.mkdir(exist_ok=True)
                        directories[destination] = member.mode
                    elif member.issym():
                        target = posixpath.normpath(posixpath.join(posixpath.dirname(relative), member.linkname))
                        target = payload_path(target)
                        if destination.exists() or destination.is_symlink():
                            raise ValueError("duplicate package payload: " + relative)
                        # Preserve relative links. Absolute links, if a future
                        # lock introduces them, must also remain inside prefix.
                        link = member.linkname
                        if link.startswith("/"):
                            link = posixpath.relpath(target, posixpath.dirname(relative))
                        destination.symlink_to(link)
                        symlinks.append(destination)
                    elif member.islnk():
                        hardlinks.append((destination, payload_path(member.linkname)))
                    elif member.isfile():
                        if destination.exists() or destination.is_symlink():
                            raise ValueError("duplicate package payload: " + relative)
                        with contents.extractfile(member) as source, destination.open("xb") as output:
                            shutil.copyfileobj(source, output)
                        destination.chmod(member.mode)
                    else:
                        raise ValueError("unsupported package member: " + member.name)
            decoder.stdout.close()
            if decoder.wait() != 0:
                raise ValueError("package decompression failed: " + name)
    for destination, target in hardlinks:
        source = root / target
        if source.is_symlink() or not source.is_file():
            raise ValueError("invalid package hardlink target: " + target)
        os.link(source, destination)
    for destination in symlinks:
        if not destination.exists() or not destination.resolve().is_relative_to(root.resolve()):
            raise ValueError("dangling or escaping package symlink: " + str(destination))
    for directory, mode in directories.items():
        directory.chmod(mode)
    # Check the metadata's entire native library closure against both package
    # payloads and the exact release base.txz used for Rust's cross sysroot.
    available = {path.name for directory in (root / "usr/local", base / "lib", base / "usr/lib")
                 for path in directory.rglob("*.so*") if path.is_file()}
    required = {library for package in packages.values() for library in package["sharedLibrariesRequired"]}
    if required - available:
        raise ValueError("missing native shared libraries: " + ", ".join(sorted(required - available)))
    inventory = []
    for command in lock["commands"]:
        package = packages[command["package"]]
        if package["version"] != command["version"]:
            raise ValueError("command package version differs: " + command["command"])
        executable = root / payload_path(command["path"])
        if not executable.is_file() or not executable.stat().st_mode & stat.S_IXUSR:
            raise ValueError("missing/nonexecutable application: " + command["path"])
        with executable.open("rb") as source:
            first_line = source.readline(4096)
        if first_line.startswith(b"#!"):
            interpreter = first_line[2:].split()[0].decode()
            if interpreter.startswith("/usr/local/"):
                target = root / payload_path(interpreter)
                if not target.is_file() or not target.stat().st_mode & stat.S_IXUSR:
                    raise ValueError("missing script interpreter: " + interpreter)
            elif interpreter not in ("/bin/sh", "/usr/bin/env"):
                raise ValueError("unaccounted application interpreter: " + interpreter)
        inventory.append("\t".join((command["path"], package["name"], package["version"])))
    if len(inventory) != 25:
        raise ValueError("expected exactly 25 installed application witnesses")
    (root / "abalone").mkdir(exist_ok=True)
    (root / "abalone/apps.tsv").write_text("\n".join(inventory) + "\n")


if __name__ == "__main__":
    main()
