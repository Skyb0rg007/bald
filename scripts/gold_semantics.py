"""Behavioral companions to gold assertions; original verdicts remain untouched."""
import json
import os
from pathlib import Path
import shutil
import subprocess

import gold_semantic_layout as layout
import gold_semantic_policy as policy
import gold_semantic_regressions as regressions
import gold_semantic_debug as debug
from gold_semantic_support import Case
from upstream_testsuite import identity


def cases():
    result = {
        "large-data": layout.large,
        "large-data-over-2gib": layout.huge_bss,
        "memory-vma-lma": layout.memory,
        "interpreter-growth": layout.interp_stress,
        "mixed-unwind-partial-link": layout.unwind_relocs,
        "defsym-hidden-alias": policy.defsym,
        "exclude-libs-exports": policy.archive_exclusion,
        "weak-header-symbol": policy.header,
        "hidden-dso-policy": policy.hidden,
        "explicit-undefined-weak-policy": policy.weak,
        "empty-text-policy": policy.empty_text,
        "retained-sections": policy.retained_sections,
        "script-orphan-bss": layout.orphan_bss,
        "script-priorities": policy.priorities,
        "versioned-exports": policy.versions,
        "explicit-undefined-dso-policy": policy.undefined_dso,
        "apx-tls-offsets": policy.tls,
        "section-order-script-barriers": regressions.ordering_barriers,
        "legacy-comdat-boundaries": regressions.legacy_twins,
        "mixed-debug-index-lookup": debug.mixed_debug,
        "split-stack-diagnostic": debug.split_stack,
    }
    families = [
        (layout.common, ["common_test_1", "common_test_2"]),
        (layout.script_image, ["script_test_3", "script_test_8"]),
        (layout.mapped_script, ["final_layout", "pr14265"]),
        (layout.text_groups, ["text_section_grouping", "keep_text_section_prefix"]),
        (layout.dwarf, ["pr26936a", "pr26936b"]),
        (policy.icf, ["icf_test", "icf_safe_test", "icf_safe_pie_test", "icf_safe_so_test"]),
        (policy.diagnostic, ["empty", "vtable", "overflow", "x32"]),
    ]
    for function, names in families:
        for name in names:
            result[function.__name__ + ":" + name] = lambda c, f=function, n=name: f(c, n)
    return result


def check(work, source, side, linker, selected=None):
    directory = work / "semantic" / side
    shutil.rmtree(directory, ignore_errors=True)
    results = {}
    for name, function in cases().items():
        if selected and name not in selected:
            continue
        c = Case(work, source, side, linker, name)
        try:
            function(c)
            if not (c.output / "links.jsonl").is_file():
                raise AssertionError("no linker invocation recorded")
            result = {"status": "PASS"}
        except (AssertionError, RuntimeError, StopIteration, KeyError, ValueError, OSError) as error:
            result = {"status": "FAIL", "reason": str(error) or type(error).__name__}
        result.update(observations=c.observations, adaptations=c.adaptations, original_inputs=c.inputs)
        results[name] = result
        (c.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        print(f"{side} semantic {name}: {result['status']} {result.get('reason', '')[:300]}", flush=True)
    return results


def gate(candidate, expect=None, update=False):
    passing = {name for name, result in candidate.items() if result["status"] == "PASS"}
    if update:
        if not passing:
            raise SystemExit("refusing to establish an empty semantic gate")
        expect.parent.mkdir(parents=True, exist_ok=True)
        expect.write_text("".join(name + "\n" for name in sorted(passing)))
        return 0
    expected = {line for line in expect.read_text().splitlines() if line and not line.startswith("#")} if expect else set(candidate)
    if not expected:
        raise SystemExit("empty semantic gate")
    for name in sorted(expected - passing):
        print("semantic regression: " + name)
    return int(bool(expected - passing))


def run(work, source, bald, reference, expect=None, update=False, selected=None):
    baseline = check(work, source, "reference", reference, selected)
    candidate = check(work, source, "bald", bald, selected)
    modules = [Path(__file__), *Path(__file__).parent.glob("gold_semantic_*.py")]
    metadata = {"bald_binary": identity(bald), "reference_binary": identity(reference),
                "source_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source, text=True).strip(),
                "harness": {p.name: identity(p) for p in modules},
                "raw_reference_trace": identity(work / "reference-links.jsonl"),
                "raw_bald_trace": identity(work / "bald-links.jsonl"),
                "gate": "candidate semantics independently of reference failures"}
    gdb = shutil.which(os.environ.get("GDB", "gdb"))
    if gdb:
        metadata["gdb"] = {"binary": identity(Path(gdb)), "version": subprocess.check_output(
            [gdb, "--version"], text=True).splitlines()[0]}
    (work / "semantic-results.json").write_text(json.dumps(
        {"metadata": metadata, "reference": baseline, "bald": candidate}, indent=2) + "\n")
    (work / "semantic-passes.txt").write_text("".join(name + "\n" for name, r in sorted(candidate.items()) if r["status"] == "PASS"))
    return gate(candidate, expect, update)
