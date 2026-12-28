"""Check the local Mooncakes archive and run its examples as a downstream module."""

import hashlib
import json
import re
import sys
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_FILES = {"moon.mod", "LICENSE", "README.md", "CHANGELOG.md",
                "CONFORMANCE.md", "THIRD_PARTY.md"}
PUBLIC_TYPES = {
    "cmd": {".mbt", ".mbti", ".pkg"},
    "examples": {".mbt", ".mbti", ".pkg"},
    "src": {".mbt", ".mbti", ".pkg"},
    "fixtures": {".json"},
    "docs": {".md", ".json"},
    "tools": {".py"},
}
FIXTURE = Path("fixtures/multarea/external-forwarding.json")


def moon(directory, *args):
    return subprocess.run(["moon", *args], cwd=directory, check=True, stdout=subprocess.PIPE,
                          timeout=180).stdout.decode("utf-8", errors="replace")


def verify_files(archive, library):
    """Allow only project source, documentation, examples, tools and JSON fixtures."""
    entries = {}
    folded = set()
    for item in archive.infolist():
        if item.is_dir():
            continue
        name = item.filename
        path = Path(name)
        if (not path.parts or path.anchor or "\\" in name or path.as_posix() != name
                or any(part.startswith(".") or ":" in part for part in path.parts)
                or name.casefold() in folded):
            raise ValueError(f"Non-canonical or duplicate archive entry: {name}")
        if name not in PUBLIC_FILES and path.suffix not in PUBLIC_TYPES.get(path.parts[0], set()):
            raise ValueError(f"Unexpected archive entry: {name}")
        data = archive.read(item)
        if data != (ROOT / path).read_bytes():
            raise ValueError(f"Packaged file differs from checkout: {name}")
        destination = library / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        entries[name] = hashlib.sha256(data).hexdigest()
        folded.add(name.casefold())
    names = set(entries)
    required = PUBLIC_FILES | {FIXTURE.as_posix(), "docs/acceptance-report.json",
                               "src/replay/replay.mbt", "tools/verify_cli.py",
                               "tools/generate_packets.py", "tools/verify_inputs.py",
                               "fixtures/packets/lab.json", "fixtures/packets/auth.json",
                               "fixtures/packets/constructed.json"}
    if required - names:
        raise ValueError(f"Missing archive entries: {sorted(required - names)}")
    if (ROOT / ".git").exists():
        # Require both directions: no missing tracked files or extra local files.
        tracked = subprocess.check_output(
            ["git", "ls-files", "-z", "--", *sorted(PUBLIC_TYPES), *sorted(PUBLIC_FILES)], cwd=ROOT)
        expected = set(tracked.decode().split("\0")) - {""}
        if names != expected:
            raise ValueError(f"Archive and tracked file sets differ: {sorted(names ^ expected)}")
    for filename in names:
        if filename.startswith("fixtures/packets/"):
            if filename not in required:
                raise ValueError(f"Unreviewed packet fixture: {filename}")
            for case in json.loads((library / filename).read_bytes()):
                if (case["source"]["kind"] == "scope" and case["input"]["value"] == ""
                        and case.get("status") in {"na", "out_of_scope"}):
                    continue
                if case["source"]["kind"] != "constructed":
                    raise ValueError(f"Non-synthetic packet input: {case['case_id']}")
    subprocess.run([sys.executable, "tools/generate_packets.py", "--check"], cwd=library, check=True)
    (ROOT / "_build/package-files.json").write_text(
        json.dumps(entries, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"Checked {len(names)} package files against the checkout")


def consume(workspace, version):
    library, demo = workspace / "lib", workspace / "demo"
    demo.mkdir()
    (demo / "moon.mod").write_text(
        'name = "example/consumer"\nversion = "0.1.0"\n'
        + 'import {\n  "CGYH/moonospf@' + version + '",\n}\n', encoding="utf-8")
    for example in ("hello", "withdrawal"):
        destination = demo / example
        destination.mkdir()
        for file in ("moon.pkg", "main.mbt"):
            shutil.copyfile(library / "examples" / example / file, destination / file)
    (demo / FIXTURE).parent.mkdir(parents=True)
    shutil.copyfile(library / FIXTURE, demo / FIXTURE)

    # Resolve the exact archive locally. No registry publication or changes to the checkout.
    moon(workspace, "work", "init", "lib", "demo")
    moon(workspace, "check", "--target", "all", "--deny-warn")
    for target in ("native", "js", "wasm", "wasm-gc"):
        hello = moon(demo, "run", "hello", "--target", target)
        if hello.strip() != "hello 1.1.1.1":
            raise AssertionError((target, hello))
    result = moon(demo, "run", "withdrawal", "--target", "native")
    if result.strip().splitlines() != [
        "Before: E1 cost=27, E2 cost=15 type2_cost=7",
        "After: E1 and E2 withdrawn, 172.16.2.0/24 cost=15",
        "Verified: 3 routes match full recomputation",
    ]:
        raise AssertionError(result)
    print(f"Verified CGYH/moonospf@{version} in a separate workspace")
    print("\n".join(result.splitlines()))


def main():
    manifest = (ROOT / "moon.mod").read_text(encoding="utf-8")
    for key, value in {"name": "CGYH/moonospf", "license": "Apache-2.0",
                       "repository": "https://github.com/CGYH/moonospf", "readme": "README.md"}.items():
        if f'{key} = "{value}"' not in manifest.splitlines():
            raise ValueError(f"Incorrect package metadata: {key}")
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    if "Apache License" not in license_text or "Version 2.0, January 2004" not in license_text:
        raise ValueError("Expected Apache-2.0 license text")
    version = re.search(r'^version\s*=\s*"([^"]+)"', manifest, re.M)[1]
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("Expected a stable package version")
    moon(ROOT, "package")
    package = ROOT / "_build/publish" / f"CGYH-moonospf-{version}.zip"
    with tempfile.TemporaryDirectory(prefix="moonospf-") as directory:
        workspace = Path(directory)
        with zipfile.ZipFile(package) as archive:
            verify_files(archive, workspace / "lib")
        consume(workspace, version)


if __name__ == "__main__":
    main()
