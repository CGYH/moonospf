"""Exercise the native command boundary and compare permuted AS-wide snapshots."""

import itertools
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def invoke(exe, directory, *args, code=0, diagnostic=b""):
    result = subprocess.run([exe, *args], cwd=directory, capture_output=True, timeout=20)
    if result.returncode != code or diagnostic not in result.stderr:
        raise AssertionError((args, code, result.returncode, result.stderr))
    return result.stdout


def check_arguments(exe, tmp):
    if b"multarea" not in invoke(exe, tmp, "--help"):
        raise AssertionError("missing usage")
    for args in [(), ("unknown",), ("spf",), ("replay", "1.2", "x"),
                 ("decode-packet", "x", "y"), ("acceptance", "--bogus"),
                 ("acceptance", "--out"), ("acceptance", "--out", "--check"),
                 ("acceptance", "--out", ""), ("acceptance", "--out", "a", "--out", "b")]:
        invoke(exe, tmp, *args, code=2)
    for command in ("spf", "multarea", "decode-packet"):
        invoke(exe, tmp, command, "missing", code=1, diagnostic=b"cannot read")
    invoke(exe, tmp, "decode-hex", "00z", code=1, diagnostic=b"malformed hex")
    if json.loads(invoke(exe, tmp, "decode-hex", "0201"))["ok"]:
        raise AssertionError("truncated packet reported as valid")
    packets = json.loads((ROOT / "fixtures/packets/lab.json").read_bytes())
    for item in packets:
        raw = item["input"]["value"]
        (tmp / "input packet.bin").write_bytes(bytes.fromhex(raw))
        binary = invoke(exe, tmp, "decode-packet", "input packet.bin")
        if not json.loads(binary)["ok"] or binary != invoke(exe, tmp, "decode-hex", raw):
            raise AssertionError(item["case_id"])
    print("Verified usage, missing files, truncation and binary/hex parity for", len(packets), "PDUs")


def check_snapshots(exe, tmp):
    source = ROOT / "fixtures/multarea/external-forwarding.json"
    snapshot = json.loads(source.read_bytes())
    del snapshot["expect"]
    area, backbone = snapshot["areas"]
    old, e2 = backbone["externals"]
    path = tmp / "case.json"
    for malformed in ("{", "[]", '{"root":1}', '{"root":"1.1.1.1","root":"2.2.2.2"}'):
        path.write_text(malformed, encoding="utf-8")
        invoke(exe, tmp, "multarea", path.name, code=1)
    count = 0
    # Each group has a hand-computed outcome based on ASBR cost 19.
    for changes, cost in [({}, 27), ({"metric": 60}, "conflict"),
                          ({"metric": 60, "age": 901}, "conflict"),
                          ({"metric": 60, "age": 902}, 27),
                          ({"metric": 60, "seq": "2147483650"}, 79),
                          ({"metric": 60, "seq": "0"}, 79),
                          ({"age": 3600}, None)]:
        other = dict(old, **changes)
        canonical = None
        for areas, copies, split in itertools.product(itertools.permutations([area, backbone]),
                                                     [(old, other), (other, old)], [True, False]):
            area["externals"] = [copies[0]] if split else []
            backbone["externals"] = [e2, copies[1]] if split else [*copies, e2]
            path.write_text(json.dumps(dict(snapshot, areas=areas)), encoding="utf-8")
            count += 1
            if cost == "conflict":
                if invoke(exe, tmp, "multarea", path.name, code=1, diagnostic=b"conflicting Type 5"):
                    raise AssertionError("ambiguous snapshot emitted routes")
                continue
            raw = invoke(exe, tmp, "multarea", path.name)
            routes = json.loads(raw)["routes"]
            costs = {r["destination"]: (r["cost"], r["type2_cost"]) for r in routes}
            if costs.get(old["lsid"]) != (None if cost is None else (cost, 0)):
                raise AssertionError((changes, costs))
            if costs.get(e2["lsid"]) != (15, 7) or canonical not in (None, raw):
                raise AssertionError((changes, "route drift", costs))
            canonical = raw
    print("Verified", count, "Type 5 permutations including area order, recency and MaxAge")


def main():
    build = subprocess.check_output(["moon", "run", "cmd/moonospf", "--target", "native",
                                     "--build-only"], cwd=ROOT)
    exe = (ROOT / json.loads(build)["artifacts_path"][0]).resolve()
    with tempfile.TemporaryDirectory(dir=ROOT / "_build") as directory:
        check_arguments(exe, Path(directory))
        check_snapshots(exe, Path(directory))


if __name__ == "__main__":
    main()
