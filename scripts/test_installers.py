#!/usr/bin/env python3
"""Exercise Unix installation in private staging directories; no sudo/services."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]


def run(script, env):
    return subprocess.run(["sh", str(root / script)], cwd=root, env=env, check=True, capture_output=True, text=True)


with tempfile.TemporaryDirectory(prefix="crocquic-installer-check-") as directory:
    temp = Path(directory)
    prefix = temp / "path with spaces" / "usr/local"
    env = dict(os.environ, CROCQUIC_PREFIX=str(prefix))
    run("scripts/install.sh", env)
    command = prefix / "bin/crocquic"
    assert command.is_file() and command.stat().st_mode & 0o111
    version = subprocess.check_output([str(command), "--version"], text=True).strip()
    assert version == "crocquic version 11.6.5-quic.3"
    stage = temp / "relay root"
    forbidden = temp / "forbidden-tools"
    forbidden.mkdir()
    for name in ["systemctl", "ufw", "iptables", "nft"]:
        path = forbidden / name
        path.write_text("#!/bin/sh\nexit 99\n")
        path.chmod(0o755)
    env = dict(os.environ, CROCQUIC_INSTALL_ROOT=str(stage), PATH=str(forbidden) + os.pathsep + os.environ["PATH"])
    run("deploy/install-relay.sh", env)
    config = stage / "etc/crocquic/relay.env"
    initial = config.read_bytes()
    assert re.fullmatch(rb"CROC_PORT=9009\nCROC_PASS=[0-9a-f]{48}\n", initial)
    assert config.stat().st_mode & 0o777 == 0o600
    service = (stage / "etc/systemd/system/crocquic-relay.service").read_text()
    assert "DynamicUser=yes" in service and "EnvironmentFile=/etc/crocquic/relay.env" in service
    assert "ExecStart=/usr/local/bin/crocquic relay --host 0.0.0.0" in service
    assert (stage / "usr/local/bin/crocquic").read_bytes() == command.read_bytes()
    run("deploy/install-relay.sh", env)
    assert config.read_bytes() == initial, "upgrade changed existing admission password"
    result = {"status": "PASS", "unix_command_install": "PASS", "relay_staging_install": "PASS", "password_generation_and_preservation": "PASS", "config_permissions": "0600", "service_or_firewall_commands_executed": False, "native_systemd_run": "NOT_RUN"}
print(json.dumps(result, indent=2))
