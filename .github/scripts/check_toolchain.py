"""Enforce the compiler floor independently of the date-based moon release."""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def compiler(version):
    match = re.fullmatch(r"[vV]?(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?(?:\+[\w.-]+)?", version)
    if not match:
        raise ValueError(f"Unsupported moonc version {version!r}")
    major, minor, patch, rc = match.groups()
    # Compare rc numbers numerically, then rank a stable release above every rc.
    return int(major), int(minor), int(patch), rc is None, int(rc or 0)


def check_order():
    cases = ["0.9.9", "1.0.0-rc1", "1.0.0-rc2", "v1.0.0-rc3+abc",
             "1.0.0-rc4", "1.0.0-rc10", "1.0.0", "1.0.1-rc1", "1.1.0"]
    if any(compiler(a) >= compiler(b) for a, b in zip(cases, cases[1:])):
        raise RuntimeError("incorrect release ordering")


def main():
    check_order()
    floor = (ROOT / ".moonc-minimum").read_text().strip()
    verified = (ROOT / ".moonbit-version").read_text().strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", verified):
        raise ValueError("invalid .moonbit-version")
    baseline = (ROOT / "src/profile/baseline.mbt").read_text(encoding="utf-8")
    if (f'MOONC_FLOOR : String = "{floor}"' not in baseline or
            f'moon: "moon {verified} ' not in baseline):
        raise SystemExit("::error::Profile and toolchain version files disagree")
    output = subprocess.check_output(["moon", "version", "--all"]).decode(errors="replace")
    print(output, flush=True)
    versions = dict(re.findall(r"^(moon|moonc)\s+(\S+)", output, re.M))
    if compiler(versions["moonc"]) < compiler(floor):
        raise SystemExit(f"::error::moonc {versions['moonc']} is below {floor}")
    if versions["moon"] != verified:
        print(f"::warning::moon {versions['moon']} differs from verified {verified}")
    print(f"Compiler satisfies {floor}")


if __name__ == "__main__":
    main()
