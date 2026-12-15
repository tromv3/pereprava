#!/usr/bin/env python3
"""Publish only the active inbound SNI in a dedicated HTTPS document root."""
import json
import os
from pathlib import Path
import re
import sys
import tempfile


def publish(status, target):
    value = status.get("sni")
    if (not isinstance(value, str) or len(value) > 253
            or not re.fullmatch(r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", value)
            or any(len(p) > 63 or p.startswith("-") or p.endswith("-") for p in value.split("."))
            or value not in status.get("server_names", [])
            or status.get("xray", {}).get("active") is not True):
        raise SystemExit("No confirmed active SNI. Existing file retained.")
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as out:
        out.write((value + "\n").encode("ascii"))
    try:
        os.chmod(out.name, 0o644)
        os.replace(out.name, target)
    finally:
        if os.path.exists(out.name):
            os.unlink(out.name)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: exitctl status --json | python3 export-sni.py /path/to/sni.txt")
    publish(json.load(sys.stdin), Path(sys.argv[1]))
