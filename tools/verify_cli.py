"""Independent native CLI checks. Run with Python 3.10+ from the checkout."""

import json
import os
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "docs/acceptance-report.json"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def read(path):
    return json.loads(path.read_bytes())


def run(executable, *args, cwd=ROOT, expected=0):
    paths = [os.path.relpath(a, cwd) if isinstance(a, Path) else a for a in args]
    result = subprocess.run([executable, *paths], cwd=cwd, capture_output=True, timeout=30)
    require(result.returncode == expected, (args, result.returncode, result.stderr[-500:]))
    return result.stdout


def check_report(exe, temp):
    output = temp / "actual.json"
    first = run(exe, "acceptance", "--out", output)
    second = run(exe, "acceptance", "--check", GOLDEN)
    require(first == second and output.read_bytes() == GOLDEN.read_bytes(), "output drift")
    report = json.loads(first)
    inputs = []
    for path in sorted((ROOT / "fixtures").rglob("*.json")):
        data = read(path)
        inputs.extend(data if isinstance(data, list) else [data])
    ids = [case["case_id"] for case in inputs]
    require(len(set(ids)) == len(ids), "duplicate fixture IDs")
    cases = report["cases"]
    require(sorted(ids) == sorted(c["case_id"] for c in cases), "unreported or extra cases")
    require(Counter(c["category"] for c in cases) == report["by_category"], "categories")
    counts = Counter(c["status"] for c in cases)
    require(counts["fail"] == 0 and counts["pass"] > 0, "unexpected verdict")
    require(report["counts"] == dict(total=len(ids), fail=0, **dict(counts)), "counts")
    for case in cases:
        if case["status"] != "pass":
            require(case["status"] in ("na", "out_of_scope") and case["detail"].strip(), case)
    print("Verified fixture inventory and two identical runs", report["counts"])

    # A wrong baseline must fail even if the same path is also passed to --out.
    output.write_bytes(b"{}")
    run(exe, "acceptance", "--check", output, expected=1)
    run(exe, "acceptance", "--check", output, "--out", output, expected=2)
    require(output.read_bytes() == b"{}", "baseline was overwritten")
    run(exe, "acceptance", cwd=temp, expected=1)
    fixtures = temp / "fixtures"
    fixtures.mkdir()
    run(exe, "acceptance", cwd=temp, expected=1)
    # Wrong metadata, equal number of paths. A count-only check would miss it.
    case = read(ROOT / "fixtures/multarea/interarea-ecmp.json")
    case["expect"]["routes"][-1]["paths"][1]["area_id"] = "0.0.0.7"
    (fixtures / "bad.json").write_text(json.dumps(case), encoding="utf-8")
    bad = json.loads(run(exe, "acceptance", "--out", output, cwd=temp, expected=1))
    require(bad["counts"]["fail"] == 1 and "area_id" in bad["cases"][0]["detail"], bad)
    require(output.read_bytes() == b"{}", "failed run overwrote report")
    print("Verified nonzero exits for drift, conflicting flags, missing/empty inputs and wrong paths")


def check_capture(exe):
    packets = read(ROOT / "fixtures/packets/ospf-cap.json")
    observed = set()
    for item in packets:
        raw = bytes.fromhex(item["input"]["value"])
        index = item["source"]["packet_index"]
        packet = json.loads(run(exe, "decode-hex", raw.hex()))["packet"]
        observed.add(packet["type"])
        require(packet["packet_length"] == len(raw) == int.from_bytes(raw[2:4], "big"), index)
        # RFC 2328 A.3.1. Verify the one's-complement residue independently.
        data = raw[:16] + raw[24:]
        total = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
        require(total % 65535 == 0, index)
        if raw[1] != 4:
            continue
        offset = 28
        for lsa in packet["lsas"]:
            length = int.from_bytes(raw[offset+18:offset+20], "big")
            require(length == lsa["header"]["length"] and length >= 20, index)
            # Both Fletcher sums vanish with the checksum included and age excluded.
            a = b = 0
            for octet in raw[offset+2:offset+length]:
                a = (a + octet) % 255
                b = (b + a) % 255
            require((a, b) == (0, 0), index)
            if index in (18, 21, 22):
                known = {18: ("router", "0x2506"), 21: ("network", "0x37b7"),
                         22: ("router", "0xaf57")}
                require((lsa["header"]["ls_type"], lsa["header"]["checksum"]) == known[index], index)
            offset += length
        require(offset == len(raw), index)
    require(len(observed) == 5 and len(packets) == 31, observed)
    print("Verified five packet types, wire lengths and independent checksum residues")


def main():
    build = subprocess.run(["moon", "run", "cmd/moonospf", "--target", "native", "--build-only"],
                           cwd=ROOT, stdout=subprocess.PIPE, check=True)
    exe = Path(json.loads(build.stdout)["artifacts_path"][0]).resolve()
    with tempfile.TemporaryDirectory(dir=ROOT / "_build") as directory:
        check_report(exe, Path(directory))
        check_capture(exe)


if __name__ == "__main__":
    main()
