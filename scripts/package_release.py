#!/usr/bin/env python3
"""Package built Linux/macOS commands, installers and Linux relay service."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "11.6.5-quic.3"


def package(target_os, arch, output):
    binary = ROOT / "bin" / (target_os + "-" + arch) / "crocquic"
    if not binary.is_file():
        raise SystemExit(f"Missing {binary}; run scripts/build.sh first")
    name = f"crocquic-{VERSION}-{target_os}-{arch}"
    archive = output / (name + ".tar.gz")
    with tempfile.TemporaryDirectory(prefix="crocquic-package-") as temp:
        tree = Path(temp) / name
        tree.mkdir()
        for source, dest in [(binary, "crocquic"), (ROOT / "scripts/install.sh", "install.sh"), (ROOT / "LICENSE", "LICENSE"), (ROOT / "THIRD_PARTY_NOTICES.md", "THIRD_PARTY_NOTICES.md"), (ROOT / "THIRD_PARTY_LICENSES.txt", "THIRD_PARTY_LICENSES.txt"), (ROOT / "docs/RELAY_INTERNET_VI.md", "RELAY_INTERNET_VI.md")]:
            shutil.copyfile(source, tree / dest)
        (tree / "crocquic").chmod(0o755)
        (tree / "install.sh").chmod(0o755)
        if target_os == "linux":
            (tree / "deploy").mkdir()
            shutil.copyfile(ROOT / "deploy/install-relay.sh", tree / "deploy/install-relay.sh")
            (tree / "deploy/install-relay.sh").chmod(0o755)
            shutil.copyfile(ROOT / "crocquic.service", tree / "crocquic.service")
        else:
            (tree / "Install.command").write_text('#!/bin/bash\nset -euo pipefail\ncd "$(dirname "$0")"\nsudo ./install.sh\n')
            (tree / "Install.command").chmod(0o755)
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(tree, arcname=name)
    return archive


def debian(arch, output):
    name = f"crocquic_{VERSION.replace('-quic.', '+quic.')}_{arch}.deb"
    package_path = output / name
    with tempfile.TemporaryDirectory(prefix="crocquic-deb-") as temp:
        tree = Path(temp)
        (tree / "DEBIAN").mkdir()
        (tree / "usr/bin").mkdir(parents=True)
        binary = ROOT / "bin" / ("linux-" + arch) / "crocquic"
        shutil.copyfile(binary, tree / "usr/bin/crocquic")
        (tree / "usr/bin/crocquic").chmod(0o755)
        size = (binary.stat().st_size + 1023) // 1024
        (tree / "DEBIAN/control").write_text(f"Package: crocquic\nVersion: {VERSION.replace('-quic.', '+quic.')}\nArchitecture: {arch}\nMaintainer: crocquic project\nSection: net\nPriority: optional\nInstalled-Size: {size}\nDescription: QUIC-only encrypted file transfer\n File/text/folder transfer, resume, LAN, relay and direct QUIC.\n")
        (tree / "usr/share/doc/crocquic").mkdir(parents=True)
        shutil.copyfile(ROOT / "LICENSE", tree / "usr/share/doc/crocquic/copyright")
        shutil.copyfile(ROOT / "THIRD_PARTY_LICENSES.txt", tree / "usr/share/doc/crocquic/THIRD_PARTY_LICENSES.txt")
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(tree), str(package_path)], check=True, capture_output=True)
    return package_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument("--deb", action="store_true")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    files = [package(osname, arch, args.out) for osname in ["linux", "darwin"] for arch in ["amd64", "arm64"]]
    if args.deb:
        files += [debian(arch, args.out) for arch in ["amd64", "arm64"]]
    records = [{"file": p.name, "bytes": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in files]
    (args.out / "SHA256SUMS").write_text("".join(r["sha256"] + "  " + r["file"] + "\n" for r in records))
    print(json.dumps(records, indent=2))


if __name__ == "__main__":
    main()
