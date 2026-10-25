"""Compare benchmark instruction streams, normalizing relocated addresses."""
import difflib
import hashlib
import json
import re
import subprocess
import sys


def instructions(binary, name):
    rows = subprocess.check_output(["nm", "-CS", binary], text=True).splitlines()
    row = next(row.split() for row in rows if row.endswith(" t " + name))
    start, size = (int(value, 16) for value in row[:2])
    raw = subprocess.check_output([
        "objdump", "-d", "-C", "--no-show-raw-insn",
        "--start-address=" + str(start), "--stop-address=" + str(start + size), binary,
    ], text=True)
    lines = []
    for line in raw.splitlines():
        if not re.match(r"^\s*[a-f0-9]+:", line):
            continue
        line = re.sub(r"^\s*[a-f0-9]+:\s*", "", line)
        line = re.sub(r"(?<=\s)[a-f0-9]+(?= <)", "DEST", line)
        line = re.sub(r"-?0x[a-f0-9]+\(%rip\)", "RIP", line)
        line = re.sub(r"#\s+[a-f0-9]+", "# DEST", line)
        lines.append(line)
    return {"address": hex(start), "bytes": size,
            "normalized_sha256": hashlib.sha256("\n".join(lines).encode()).hexdigest()}, lines


result = {}
for name in ["streams::main", "bald_debug_compress::raw_deflate_into"]:
    before, a = instructions(sys.argv[1], name)
    after, b = instructions(sys.argv[2], name)
    result[name] = {"before": before, "after": after,
                    "identical_normalized_instructions": a == b,
                    "diff": list(difflib.unified_diff(a, b))}
print(json.dumps(result, indent=2))
