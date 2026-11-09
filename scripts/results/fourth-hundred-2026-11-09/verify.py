#!/usr/bin/env python3
"""Build and execute every named regression in the frozen selection."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
def source_state():
    return {
        "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "diff": subprocess.check_output(["git", "diff", "--binary", "HEAD", "--", "crates"], cwd=ROOT, text=True),
    }

source_start = source_state()
manifest = json.loads((HERE / "selection.json").read_text())
required_tools = ["as", "ar", "clang", "clang++", "gcc", "g++", "gcc-ar", "llvm-lib", "llvm-dwarfdump",
                  "llvm-objdump", "llvm-mc", "llvm-readelf", "llvm-readobj", "llvm-nm", "llvm-ar",
                  "llvm-objcopy", "readelf", "nm", "ld",
                  "x86_64-w64-mingw32-as", "i686-w64-mingw32-as",
                  "x86_64-w64-mingw32-dlltool", "i686-w64-mingw32-dlltool"]
tool_paths = {tool: shutil.which(tool) for tool in required_tools}
missing = [tool for tool, path in tool_paths.items() if path is None]
if missing:
    raise SystemExit(f"Missing regression prerequisites: {missing}")
groups = {}
for finding in manifest["findings"]:
    for test in finding["tests"]:
        for filename in test["files"]:
            path = Path(filename)
            groups.setdefault(path.parts[1], {}).setdefault(path.stem, set()).add(test["name"])
gnu_ld = os.environ.get("BALD_REFERENCE_GNU_LD", "/usr/bin/ld")
gnu_version = subprocess.check_output([gnu_ld, "--version"], text=True).splitlines()[0]
if "2.44" not in gnu_version:
    raise SystemExit(f"GNU LTO regressions require GNU ld 2.44: {gnu_version}")
env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_PROFILE_TEST_DEBUG="0",
           BALD_REFERENCE_GNU_LD=gnu_ld)
results = []
for package, targets in sorted(groups.items()):
    command = ["cargo", "test", "--locked", "-p", package, "--no-run", "--message-format=json"]
    for target in sorted(targets):
        command += ["--test", target]
    build = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True)
    if build.returncode:
        raise SystemExit(build.stderr)
    artifacts = {}
    for line in build.stdout.splitlines():
        item = json.loads(line)
        if (item.get("reason") == "compiler-artifact" and item.get("executable")
                and "test" in item["target"]["kind"] and item["target"]["name"] in targets):
            artifacts[item["target"]["name"]] = item["executable"]
    for target, names in sorted(targets.items()):
        for name in sorted(names):
            run = subprocess.run([artifacts[target], "--exact", name, "--nocapture"],
                                 cwd=ROOT, env=env, text=True, capture_output=True)
            output = run.stdout + run.stderr
            skipped = bool(re.search(r"(?im)^\s*skipp?(?:ing|ed)?\b", output))
            passed = run.returncode == 0 and "1 passed; 0 failed" in output and not skipped
            # Preserve output so silent tool guards can be checked against prerequisites.
            results.append(dict(package=package, target=target, test=name,
                                passed=passed, skipped=skipped, returncode=run.returncode, output=output))
            print(f'{"PASS" if passed else "FAIL"} {package}::{target}::{name}', flush=True)
source_end = source_state()
source_changed = source_start != source_end
(HERE / "verification.json").write_text(json.dumps({
    "source_commit": source_start["commit"],
    "source_start": source_start,
    "source_end": source_end,
    "source_changed": source_changed,
    "working_tree_diff": subprocess.check_output(["git", "diff", "--stat"], cwd=ROOT, text=True),
    "tools": tool_paths,
    "gnu_reference": {"path": gnu_ld, "version": gnu_version},
    "results": results,
}, indent=2) + "\n")
raise SystemExit(source_changed or any(not result["passed"] for result in results))
