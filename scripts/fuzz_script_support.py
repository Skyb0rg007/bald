"""Common fixture and process plumbing for linker-script semantic fuzzers."""

import json

from fuzz_support import linker_driver_directory, sectioned_arrays, write_text


def script_chunks(rng):
    count = rng.randint(3, 7)
    chunks = []
    for index in range(count):
        length = rng.randint(1, 4)
        chunks.append(
            {
                "index": index,
                "name": f"chunk_{index}",
                "section": f".fuzz{index}",
                "align": rng.choice((4, 4, 8, 16, 32)),
                "values": [rng.randint(1, 999) for _ in range(length)],
            }
        )
    return chunks


def write_case(case, chunks, groups, discarded, program, script, coverage, *, used=False):
    write_text(case / "chunks.c", sectioned_arrays(chunks, used=used))
    write_text(case / "main.c", program(groups, chunks, discarded))
    write_text(case / "layout.ld", script(groups, sorted(
        chunk["section"] for chunk in chunks if chunk["name"] in discarded)))
    manifest = {
        "chunks": chunks,
        "groups": [{key: value for key, value in group.items() if key != "members"}
                   for group in groups],
        "discarded": sorted(discarded),
        "coverage": coverage,
    }
    write_text(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")


def make_builder(run, require_success, flags):
    def build(case, linker, name, *, candidate=False):
        directory = linker_driver_directory(case, linker, name)
        result = run([
            "gcc", f"-B{directory}", "-O1", "-no-pie", *flags,
            "-o", f"{name}.out", "main.c", "chunks.c", "-Wl,-T,layout.ld",
        ], cwd=case, candidate=candidate)
        require_success(result, f"linking {name}", candidate=candidate)
    return build


def make_executor(run, finding_error, harness_error, *, absolute=False):
    def execute(case, name, *, candidate=False):
        result = run([case / f"{name}.out"], cwd=case, candidate=candidate)
        if result.returncode == 0:
            return
        error = finding_error if candidate else harness_error
        if result.returncode < 0:
            raise error(f"{name}.out died with signal {-result.returncode}")
        checks = [
            (1, "a chunk read back the wrong contents"),
            (2, "a group's span was not the modeled size"),
            (4, "groups were not in the script's order"),
        ]
        if absolute:
            checks.append((8, "a group did not land at the modeled address"))
        faults = [message for bit, message in checks if result.returncode & bit]
        raise error(f"{name}.out reported: {', '.join(faults)}")
    return execute
