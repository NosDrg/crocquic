#!/usr/bin/env python3
"""Loopback QUIC relay with a private admission password; not an Internet test."""
import argparse
import json
import os
from pathlib import Path
import tempfile
from test_crocquic import Lab


class PrivateRelayLab(Lab):
    def start_relay(self):
        self.env["CROC_PASS"] = self.admission_password
        super().start_relay()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("bin/linux-amd64/crocquic"))
    parser.add_argument("--work", type=Path)
    args = parser.parse_args()
    work = args.work.resolve() if args.work else Path(tempfile.mkdtemp(prefix="crocquic-private-relay-"))
    work.mkdir(parents=True, exist_ok=True)
    PrivateRelayLab.admission_password = os.urandom(24).hex()
    lab = PrivateRelayLab(args.binary, work, False)
    lab.env.pop("CROC_PASS", None)
    common = lab.common
    lab.common = lambda: common() + ["--pass", lab.admission_password]
    try:
        lab.case("custom-password-QUIC-relay", lambda: lab.transfer("custom-password-QUIC-relay", "relay"))

        def wrong_password():
            directory = lab.setup("wrong-relay-password")
            args = lab.common()
            args[args.index("--pass") + 1] = "wrong-admission-password"
            process = lab.spawn(args, directory / "receiver.log", directory / "recv", lab.secret())
            try:
                code = process.wait(timeout=8)
                assert code != 0, "wrong relay password was accepted"
                assert not list((directory / "recv").iterdir())
                return {"receiver_exit": code, "received_files": 0}
            finally:
                lab.stop(process)

        lab.case("wrong-relay-password-denied", wrong_password)
    finally:
        ok = lab.finish()
        for path in work.rglob("*.log"):
            path.write_text(path.read_text().replace(lab.admission_password, "<RELAY-PASSWORD-REDACTED>"))
    print("Report:", work / "results.json")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
