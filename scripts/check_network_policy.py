#!/usr/bin/env python3
"""Check production source and the CLI dependency graph, outside transfer tests."""
import json
import os
from pathlib import Path
import re
import subprocess

root = Path(__file__).resolve().parents[1]
violations = []
checked = 0
for directory in [root / "src", root / "internal", root / "third_party"]:
    for path in directory.rglob("*.go"):
        if path.name.endswith("_test.go"):
            continue
        checked += 1
        text = path.read_text()
        for expression in [r'"net/http"', r'\bnet\.(?:DialTCP|ListenTCP)\s*\(', r'"tailscale\.com[^" ]*"']:
            if re.search(expression, text):
                violations.append({"file": str(path.relative_to(root)), "pattern": expression})
go = os.environ.get("CROCQUIC_GO", "go")
result = subprocess.run([go, "list", "-mod=readonly", "-buildvcs=false", "-deps", "-f", "{{.ImportPath}}", "."], cwd=root, check=True, capture_output=True, text=True)
deps = result.stdout.splitlines()
for package in ["net/http", "github.com/schollz/croc/v11/src/tcp"]:
    if package in deps:
        violations.append({"dependency": package})
if any("tailscale.com" in p for p in deps):
    violations.append({"dependency": "tailscale.com"})
print(json.dumps({"status": "FAIL" if violations else "PASS", "production_go_files_checked": checked, "http_in_cli_dependencies": "net/http" in deps, "violations": violations, "note": "ICE interface types remain in dependencies; udpOnlyNet denies all stream entry points. Run unit tests and guarded CLI/qlog tests for behavior."}, indent=2))
raise SystemExit(bool(violations))
