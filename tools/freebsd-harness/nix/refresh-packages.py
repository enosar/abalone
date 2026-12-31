#!/usr/bin/env python3
"""Refresh the native package closure; never execute target binaries.

Run on a host with Python 3, tar with zstd support, and network access:
  python3 tools/freebsd-harness/nix/refresh-packages.py \
    --output tools/freebsd-harness/nix/packages.lock.json
An existing official packagesite.pkg may be supplied with --catalogue.
Review the lock diff, then build the ISO; the normal Nix build is offline
apart from fixed-output fetches and never runs this refresh operation.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import urllib.parse
import urllib.request

REPOSITORY = "https://pkg.freebsd.org/FreeBSD:14:amd64/quarterly"
# Executable names are independent of port/package names. yq is kislyuk's
# Python/jq implementation; cmake-core, not the documentation metaport,
# owns the actual cmake executable.
COMMANDS = {
    "curl": "curl", "wget": "wget", "git": "git", "rsync": "rsync",
    "jq": "jq", "rg": "ripgrep", "fd": "fd-find", "tree": "tree",
    "pv": "pv", "sqlite3": "sqlite3", "python3.11": "python311",
    "perl": "perl5", "ruby": "ruby", "lua54": "lua54", "bash": "bash",
    "zsh": "zsh", "gmake": "gmake", "cmake": "cmake-core", "ninja": "ninja",
    "7zz": "7-zip", "zip": "zip", "unzip": "unzip", "zstd": "zstd",
    "socat": "socat", "yq": "yq",
}


def download(url):
    with urllib.request.urlopen(url, timeout=180) as response:
        return response.read()


def tar_member(path, member):
    return subprocess.check_output(["tar", "-xOf", str(path), member])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", default=REPOSITORY)
    parser.add_argument("--catalogue", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("/tmp/abalone-freebsd-pkg-cache"))
    parser.add_argument("--output", type=Path, default=Path(__file__).with_name("packages.lock.json"))
    parser.add_argument("--freebsd-version", type=int, default=1404000,
                        help="maximum supported __FreeBSD_version (14.4-RELEASE)")
    args = parser.parse_args()
    args.cache.mkdir(parents=True, exist_ok=True)
    repository = args.repository.rstrip("/")
    catalogue = args.catalogue or args.cache / "packagesite.pkg"
    if args.catalogue is None:
        catalogue.write_bytes(download(repository + "/packagesite.pkg"))
    metadata = download(repository + "/meta.conf")
    rows = [json.loads(line) for line in tar_member(catalogue, "packagesite.yaml").splitlines()]
    index = {}
    for row in rows:
        index.setdefault(row["name"], []).append(row)
    closure = {}

    def add(name, identity=None):
        candidates = index[name]
        if identity is not None:
            candidates = [row for row in candidates
                          if (row["origin"], row["version"]) == identity]
        if len(candidates) != 1:
            raise ValueError("ambiguous or missing package identity: " + name)
        row = candidates[0]
        if name in closure:
            if (closure[name]["origin"], closure[name]["version"]) != (row["origin"], row["version"]):
                raise ValueError("conflicting dependency versions: " + name)
            return
        if row["abi"] not in ("FreeBSD:14:amd64", "FreeBSD:14:*"):
            raise ValueError("incompatible ABI: " + name)
        version = int(row.get("annotations", {}).get("FreeBSD_version", "0"))
        if version > args.freebsd_version:
            raise ValueError(f"{name} requires FreeBSD {version}, guest is {args.freebsd_version}")
        if row["prefix"] != "/usr/local":
            raise ValueError("unexpected package prefix: " + name)
        closure[name] = row
        for depname, dep in row.get("deps", {}).items():
            add(depname, (dep["origin"], dep["version"]))

    for name in COMMANDS.values():
        add(name)

    def fetch(name):
        row = closure[name]
        # All/Hashed retains content-named objects when mutable All aliases
        # change. SHA256 still independently pins the exact downloaded bytes.
        repopath = row["path"]
        if not repopath.startswith("All/Hashed/") or ".." in repopath.split("/"):
            raise ValueError("expected content-addressed official package path: " + repopath)
        url = repository + "/" + urllib.parse.quote(repopath, safe="/~$,")
        cached = args.cache / Path(repopath).name
        # Cache identities include the repository's content hash, never just a
        # package name or version that could alias different archive contents.
        if not cached.exists():
            cached.write_bytes(download(url))
        manifest = json.loads(tar_member(cached, "+MANIFEST"))
        if any(manifest[key] != row[key] for key in ("name", "version", "origin", "abi", "prefix")):
            raise ValueError("cached package identity differs from catalogue: " + str(cached))
        if manifest.get("deps", {}) != row.get("deps", {}):
            raise ValueError("archive dependency list differs from catalogue: " + name)
        data = cached.read_bytes()
        if len(data) != row["pkgsize"]:
            raise ValueError("archive size differs from catalogue: " + name)
        for command, package in COMMANDS.items():
            if package == name and "/usr/local/bin/" + command not in manifest.get("files", {}):
                raise ValueError("package does not own requested executable: " + command)
        return {
            "name": name, "version": row["version"], "origin": row["origin"],
            "abi": row["abi"], "freebsdVersion": int(row.get("annotations", {}).get("FreeBSD_version", "0")),
            "url": url, "sha256": hashlib.sha256(data).hexdigest(),
            "repositoryDigest": row["sum"], "size": len(data),
            "dependencies": sorted(row.get("deps", {})),
            "licenses": row.get("licenses", []),
            "sharedLibrariesRequired": sorted(row.get("shlibs_required", [])),
            "sharedLibrariesProvided": sorted(row.get("shlibs_provided", [])),
        }

    with ThreadPoolExecutor(max_workers=8) as pool:
        packages = list(pool.map(fetch, sorted(closure)))
    lock = {
        "format": 1, "repository": repository, "abi": "FreeBSD:14:amd64",
        "freebsdVersion": args.freebsd_version,
        "catalogue": {"url": repository + "/packagesite.pkg",
                      "sha256": hashlib.sha256(catalogue.read_bytes()).hexdigest(),
                      "metadataUrl": repository + "/meta.conf",
                      "metadataSha256": hashlib.sha256(metadata).hexdigest()},
        "commands": [{"command": command, "path": "/usr/local/bin/" + command,
                      "package": name, "version": closure[name]["version"],
                      "origin": closure[name]["origin"]} for command, name in COMMANDS.items()],
        "packages": packages,
    }
    args.output.write_text(json.dumps(lock, indent=2) + "\n")
    print(f"Locked {len(lock['commands'])} commands, {len(packages)} packages, "
          f"{sum(package['size'] for package in packages)} archive bytes")


if __name__ == "__main__":
    main()
