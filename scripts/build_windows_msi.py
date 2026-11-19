#!/usr/bin/env python3
"""Build a per-user Windows x64 MSI and check its actual database/payload."""

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_NAME = "crocquic-11.6.5-quic.3-windows-amd64.msi"


def run(tool, *args, **kwargs):
    return subprocess.run([tool, *map(str, args)], check=True, **kwargs)


def export_table(msi, table):
    return run("msiinfo", "export", msi, table, capture_output=True, text=True).stdout


def rows(msi, table):
    lines = export_table(msi, table).splitlines()
    return list(csv.DictReader([lines[0], *lines[3:]], delimiter="\t"))


def verify(msi):
    properties = {r["Property"]: r["Value"] for r in rows(msi, "Property")}
    assert properties["ProductName"] == "crocquic 11.6.5-quic.3"
    assert properties["ProductVersion"] == "11.6.503"
    assert not properties.get("ALLUSERS"), "Installer must remain per-user"
    summary = run("msiinfo", "suminfo", msi, capture_output=True, text=True).stdout
    assert "Template: x64;1033" in summary
    word_count = int(next(s for s in summary.splitlines() if s.startswith("Source:")).split()[1])
    assert word_count & 2, "All payloads must be embedded in the MSI"
    assert word_count & 8, "MSI must not require elevated privileges"

    environment = rows(msi, "Environment")
    assert len(environment) == 1
    entry = environment[0]
    assert entry["Name"] == "=-PATH", "Set user PATH on install, remove just our part on uninstall"
    assert entry["Value"] == "[~];[INSTALLDIR]", "Append without overwriting the existing PATH"
    assert entry["Component_"] == "CrocquicUserPath"

    directories = {r["Directory"]: r for r in rows(msi, "Directory")}
    assert directories["INSTALLDIR"]["Directory_Parent"] == "UserPrograms"
    assert directories["INSTALLDIR"]["DefaultDir"] == "crocquic"
    assert directories["UserPrograms"]["Directory_Parent"] == "LocalAppDataFolder"
    registry = rows(msi, "Registry")
    assert registry and all(r["Root"] == "1" for r in registry), "Write HKCU only"
    components = rows(msi, "Component")
    assert all(int(r["Attributes"]) & 4 for r in components), "Use per-user registry key paths"
    assert all(int(r["Attributes"]) & 256 for r in components), "Use x64 components"

    sequence = {r["Action"]: int(r["Sequence"]) for r in rows(msi, "InstallExecuteSequence")}
    assert sequence["RemoveEnvironmentStrings"] < sequence["RemoveFiles"]
    assert sequence["InstallFiles"] < sequence["WriteEnvironmentStrings"] < sequence["InstallFinalize"]
    assert sequence["InstallInitialize"] < sequence["RemoveExistingProducts"] < sequence["InstallFinalize"]
    assert not rows(msi, "CustomAction"), "No shell scripts or network custom actions"
    assert len(rows(msi, "Upgrade")) == 2
    assert all(r["InstallMode"] == "2" for r in rows(msi, "RemoveFile")), "Remove owned empty folders only on uninstall"

    file_rows = rows(msi, "File")
    assert len(file_rows) == 5
    payload_hashes = {}
    with tempfile.TemporaryDirectory(prefix="crocquic-msi-check-") as directory:
        run("msiextract", "-C", directory, msi, capture_output=True, text=True)
        for expected in ["crocquic.exe", "START_HERE_VI.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "THIRD_PARTY_LICENSES.txt"]:
            matches = [p for p in Path(directory).rglob(expected) if p.is_file()]
            assert len(matches) == 1, f"Missing or duplicate payload: {expected}"
            expected_hash = hashlib.sha256((ROOT / expected).read_bytes()).hexdigest()
            actual_hash = hashlib.sha256(matches[0].read_bytes()).hexdigest()
            assert actual_hash == expected_hash, f"Payload changed: {expected}"
            payload_hashes[expected] = actual_hash
    return {
        "result": "PASS",
        "msi": msi.name,
        "msi_sha256": hashlib.sha256(msi.read_bytes()).hexdigest(),
        "architecture": "x64",
        "scope": "current user; limited privileges",
        "path": "append on install; remove this entry on uninstall",
        "payload_sha256": payload_hashes,
        "native_windows_install": "NOT_RUN: Linux build/inspection only",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / DEFAULT_NAME)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    msi = args.out.resolve()
    required = ["msiinfo", "msiextract"] if args.verify_only else ["wixl", "msiinfo", "msibuild", "msiextract"]
    for tool in required:
        if not shutil.which(tool):
            parser.error(f"Missing {tool}; install the wixl and msitools development packages")
    if not args.verify_only:
        msi.parent.mkdir(parents=True, exist_ok=True)
        build = run("wixl", "-a", "x64", "-o", msi, ROOT / "packaging/windows/crocquic.wxs",
                    cwd=ROOT, capture_output=True, text=True)
        if build.stderr.strip():
            raise RuntimeError("wixl reported an authoring warning: " + build.stderr)
        # wixl 0.106 omits '-' for Permanent=no. Normalize the actual MSI table
        # so uninstall removes this one appended PATH entry. Never rewrite PATH.
        text = export_table(msi, "Environment")
        lines = list(csv.reader(io.StringIO(text), delimiter="\t"))
        assert len(lines) == 4 and lines[3][2] == "[~];[INSTALLDIR]"
        assert lines[3][1] in ("=PATH", "=-PATH")
        lines[3][1] = "=-PATH"
        with tempfile.TemporaryDirectory(prefix="crocquic-msi-env-") as directory:
            idt = Path(directory) / "Environment.idt"
            with idt.open("w", encoding="utf-8", newline="") as stream:
                csv.writer(stream, delimiter="\t", lineterminator="\r\n").writerows(lines)
            run("msibuild", msi, "-i", idt, capture_output=True, text=True)
    report = verify(msi)
    report_path = msi.with_suffix(".validation.json")
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
