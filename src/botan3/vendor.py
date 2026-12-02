#!/usr/bin/env python3
"""Maintainer-only import of the portable private Botan arithmetic sources."""
# SPDX-License-Identifier: BSD-3-Clause
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TARGET_HEADER = "include/internal/botan/internal/target_info.h"
# Source selection must agree across all supported toolchain families.
# Versions are inputs to configure.py, not QCA build requirements.
PROFILES = (
    ("linux", "x86_64", "gcc", "13.3"),
    ("linux", "arm64", "gcc", "13.3"),
    ("linux", "x86_32", "gcc", "13.3"),
    ("linux", "x86_64", "clang", "18.0"),
    ("windows", "x86_64", "msvc", "19.52"),
    ("macos", "x86_64", "xcode", "17.0"),
    ("macos", "arm64", "xcode", "17.0"),
    ("android", "x86_64", "clang", "18.0"),
    ("android", "arm64", "clang", "18.0"),
)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def snapshot(path):
    manifest = json.loads((path / "manifest.json").read_text())
    common = {}
    for rel, digest in manifest["files"].items():
        raw = (path / rel).read_bytes()
        if sha(raw) != digest:
            raise SystemExit(f"Import hash mismatch: {rel}")
        if rel != TARGET_HEADER:
            common[rel] = raw.replace(b"\r\n", b"\n")
    if TARGET_HEADER not in manifest["files"]:
        raise SystemExit("Upstream target header is missing")
    return manifest, common

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=HERE / "upstream")
    parser.add_argument("--check", action="store_true",
                        help="Compare a fresh import to the existing vendored tree")
    args = parser.parse_args()
    source, output = args.source.resolve(), args.output.resolve()
    if output == source or source in output.parents or output in source.parents:
        raise SystemExit("Upstream checkout and output must be separate")
    lock = json.loads((HERE.parents[1] / "dependencies.lock.json").read_text())
    pinned = lock["botan_arithmetic"]
    with tempfile.TemporaryDirectory(prefix="qca-botan-vendor-") as temp:
        work = Path(temp)
        baseline = None
        files = {}
        for os, cpu, cc, version in PROFILES:
            destination = work / (os + "-" + cpu + "-" + cc)
            subprocess.run([sys.executable, str(HERE / "import.py"),
                            "--source", str(source), "--output", str(destination),
                            "--os", os, "--cpu", cpu, "--cc", cc,
                            "--cc-version", version], check=True)
            manifest, common = snapshot(destination)
            if baseline is None:
                baseline, files = manifest, common
            elif (manifest["sources"] != baseline["sources"]
                  or manifest["omitted"] != baseline["omitted"]
                  or files != common):
                differing = sorted(k for k in files.keys() | common.keys()
                                   if files.get(k) != common.get(k))
                raise SystemExit(f"Non-portable upstream selection for {os}/{cpu}/{cc}: {differing}")
        metadata = {
            **pinned,
            "vendor_format": 1,
            "sources": baseline["sources"],
            "omitted": baseline["omitted"],
            "files": {rel: sha(data) for rel, data in sorted(files.items())},
        }
        files["manifest.json"] = (json.dumps(metadata, indent=2, sort_keys=True) + "\n").encode()
        if args.check:
            actual = {p.relative_to(output).as_posix(): p.read_bytes()
                      for p in output.rglob("*") if p.is_file()}
            if files != actual:
                differing = sorted(k for k in files.keys() | actual.keys()
                                   if files.get(k) != actual.get(k))
                raise SystemExit(f"Vendored sources differ: {differing}")
        else:
            if output.exists():
                old_manifest = output / "manifest.json"
                if not old_manifest.is_file() or json.loads(old_manifest.read_text()).get("vendor_format") != 1:
                    raise SystemExit("Refusing to replace an unrelated directory")
                shutil.rmtree(output)
            for rel, data in files.items():
                target = output / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
    print(f"Verified portable source selection: {len(metadata['sources'])} translation units, {len(metadata['files'])} files")

if __name__ == "__main__":
    main()
