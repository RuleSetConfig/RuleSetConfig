#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

import argparse
import base64
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent
TARGET = "wasm32-unknown-unknown"


def main():
    parser = argparse.ArgumentParser(description="Build the self-contained Surge DNS script")
    parser.add_argument("--output", type=Path, default=ROOT / "SCRIPT_DNS.js")
    args = parser.parse_args()

    subprocess.run(
        [
            "cargo",
            "rustc",
            "--release",
            "--locked",
            "--target",
            TARGET,
            "--",
            "-Clink-arg=-zstack-size=131072",
        ],
        cwd=ROOT,
        check=True,
    )
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    wasm_path = ROOT / target_dir / TARGET / "release" / "surge_rust_doh.wasm"
    payload = base64.b64encode(wasm_path.read_bytes()).decode("ascii").rstrip("=")
    bridge = (ROOT / "bridge.js").read_text(encoding="utf-8")
    bundle = bridge.replace("__EMBEDDED_WASM__", '"' + payload + '"')
    header = "// SPDX-License-Identifier: GPL-3.0-only | Generated from Rust and bridge.js\n"
    args.output.write_text(header + bundle, encoding="utf-8")


if __name__ == "__main__":
    main()
