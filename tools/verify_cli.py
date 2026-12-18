"""Independent native CLI checks. Run with Python 3.10+ from the checkout."""

import argparse
import hashlib
import json
import re
import os
import random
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
    for case in inputs:
        source = case["source"]
        require(source["kind"] and (source.get("rfc") or source.get("origin")), case["case_id"])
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


def check_replay(exe, temp):
    capture = ROOT / "fixtures/packets/ospf-cap.json"
    root = "192.168.170.8"
    replay = json.loads(run(exe, "replay", root, capture))
    table = replay.pop("table")
    require(replay == dict(packet_count=31, update_count=8, installed=16,
                           replaced=2, duplicates=1, older=0), replay)
    require(len(table["routes"]) == 1, table)
    route = table["routes"][0]
    require((route["destination"], route["mask"], route["cost"]) ==
            ("192.168.170.0", "255.255.255.0", 10), route)
    require(route["paths"][0]["next_hop"][0]["interface"] == root, route)
    reverse = temp / "reversed.json"
    packets = [item["input"]["value"] for item in reversed(read(capture))]
    reverse.write_text(json.dumps(packets), encoding="utf-8")
    reordered = json.loads(run(exe, "replay", root, reverse))
    require(reordered["table"] == table and reordered["older"] == 2, reordered)
    run(exe, "replay", root, ROOT / "fixtures/packets/ospf-md5-cap.json", expected=1)
    run(exe, "replay", "192.168.170.2", capture, expected=1)
    print("Verified capture replay in both orders and rejection of unsupported auth and MaxAge root")


def check_shortest_paths(exe, temp):
    """Compare MoonBit SPF with Floyd-Warshall on reproducible directed graphs."""
    rng = random.Random(2328)
    unreachable = 10**9
    fixture = temp / "topology.json"
    for case in range(48):
        size = rng.randint(3, 9)
        ids = [f"192.0.2.{n + 1}" for n in range(size)]
        routers = [dict(type="router", lsid=rid, adv=rid, flags={"e": True}, links=[])
                   for rid in ids]
        edges = {}
        for i in range(size):
            for j in range(size):
                if i == j or rng.random() < 0.35:
                    continue
                for copy in range(1 + int(rng.random() < 0.25)):
                    cost = rng.randint(1, 6)
                    address = f"10.{i}.{j}.{copy + 1}"
                    routers[i]["links"].append(dict(kind="point_to_point", id=ids[j],
                                                     data=address, metric=cost))
                    edges.setdefault((i, j), []).append((cost, address))
        dist = [[0 if i == j else unreachable for j in range(size)] for i in range(size)]
        for (i, j), links in edges.items():
            if (j, i) in edges:
                dist[i][j] = min(weight for weight, _ in links)
        for k in range(size):
            for i in range(size):
                for j in range(size):
                    dist[i][j] = min(dist[i][j], dist[i][k] + dist[k][j])
        expected = {}
        for j in range(1, size):
            if dist[0][j] == unreachable:
                continue
            hops = sorted(address for k in range(1, size) if (k, 0) in edges
                          for weight, address in edges.get((0, k), [])
                          if weight + dist[k][j] == dist[0][j])
            expected[ids[j]] = (dist[0][j], hops)
        outputs = []
        for topology in [routers, list(reversed(routers))]:
            for router in topology:
                rng.shuffle(router["links"])
            fixture.write_text(json.dumps(dict(root=ids[0], lsas=topology)), encoding="utf-8")
            outputs.append(run(exe, "spf", fixture))
        require(outputs[0] == outputs[1], ("order-dependent SPF", case))
        routes = json.loads(outputs[0])["routes"]
        actual = {r["destination"]: (r["cost"], [h["interface"] for h in r["next_hops"]])
                  for r in routes}
        require(len(routes) == len(expected) and actual == expected, (case, actual, expected))
    print("Verified 48 graphs in two orders against Floyd-Warshall distances and first hops")


def check_examples(exe, temp):
    """Check the six examples, including the published JSON excerpts."""
    doc = (ROOT / "docs/examples/representative-cases.md").read_text(encoding="utf-8")
    fence = chr(96) * 3
    snippets = [json.loads(block) for block in re.findall(fence + r"json\n(.*?)\n" + fence, doc, re.S)]
    results = []

    def record(command, file, *args, index=None):
        path = ROOT / "fixtures" / file
        data = read(path)
        if index is not None:
            item, args = data[index], [data[index]["input"]["value"]]
            require(item["source"]["packet_index"] == index, index)
            require(args[0] in doc, f"incorrect hex for index {index}")
        else:
            item = data if isinstance(data, dict) else None
            args = [*args, path]
        result = json.loads(run(exe, command, *args))
        source = (item["source"] if item else
                  dict(kind="pcap", origin=data[0]["source"]["origin"], count=len(data)))
        digest = hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        results.append(dict(command=command, file=path.relative_to(ROOT).as_posix(),
                            file_sha256_lf=digest, source=source, result=result))
        if item:
            results[-1]["case_id"] = item["case_id"]
        return result

    capture = "packets/ospf-cap.json"
    hello = record("decode-hex", capture, index=0)
    lsu = record("decode-hex", capture, index=18)
    spf = record("spf", "spf/four-node.json")
    ecmp = record("multarea", "multarea/interarea-ecmp.json")
    excerpt = dict(ecmp, routes=[r for r in ecmp["routes"] if r["path_type"] == "inter_area"])
    replay = record("replay", capture, "192.168.170.8")
    require(snippets == [hello, lsu, spf, excerpt, replay], "example JSON drift")
    external = "multarea/external-forwarding.json"
    table = record("multarea", external)
    require(len(table["routes"]) == 6, table)
    targets = {"198.51.100.0": (27, 0), "203.0.113.0": (15, 7)}
    require({r["destination"]: (r["cost"], r["type2_cost"]) for r in table["routes"]
             if r["destination"] in targets} == targets, table)
    snapshot = read(ROOT / "fixtures" / external)
    for area in snapshot["areas"]:
        for lsa in area["lsas"]:
            if lsa["type"] == "summary_asbr":
                lsa["age"] = 3600
    withdrawn = temp / "withdrawn.json"
    withdrawn.write_text(json.dumps(snapshot), encoding="utf-8")
    remaining = json.loads(run(exe, "multarea", withdrawn))["routes"]
    require(all(r["destination"] not in targets for r in remaining)
            and any(r["destination"] == "172.16.2.0" for r in remaining), remaining)
    print("Verified six documented examples and loss of both external routes after ASBR withdrawal")
    return results


def write_evidence(results):
    # Exclude toolchain installation paths, user names, and wall-clock data.
    versions = run("moon", "version", "--all").decode("utf-8", errors="replace")
    toolchain = dict(re.findall(r"^(moon|moonc|moonrun)\s+(\S+)", versions, re.M))
    require(set(toolchain) == {"moon", "moonc", "moonrun"}, "missing toolchain version")
    module = (ROOT / "moon.mod").read_text(encoding="utf-8")
    version = re.search(r'^version\s*=\s*"([^"]+)"', module, re.M)[1]
    evidence = dict(module="CGYH/moonospf", version=version, toolchain=toolchain,
                    target="native", acceptance=read(GOLDEN)["counts"], examples=results)
    path = ROOT / "_build/review-evidence.json"
    path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8", newline="\n")
    print("Wrote", path.relative_to(ROOT))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", action="store_true",
                        help="save example sources, results and tool versions to _build/review-evidence.json")
    args = parser.parse_args()
    build = subprocess.run(["moon", "run", "cmd/moonospf", "--target", "native", "--build-only"],
                           cwd=ROOT, stdout=subprocess.PIPE, check=True)
    exe = Path(json.loads(build.stdout)["artifacts_path"][0]).resolve()
    with tempfile.TemporaryDirectory(dir=ROOT / "_build") as directory:
        check_report(exe, Path(directory))
        check_capture(exe)
        check_replay(exe, Path(directory))
        results = check_examples(exe, Path(directory))
        check_shortest_paths(exe, Path(directory))
    if args.evidence:
        write_evidence(results)


if __name__ == "__main__":
    main()
