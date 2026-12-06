"""Gate every case in the pinned native Windows RAD run."""

import json
import os
import re
import struct
import subprocess

# These declarations are inside #if 0 in the pinned upstream source.
DISABLED = {
    "defer_imp_link", "lib_member_reloc_apply_off_out_of_bounds",
    "ms_link_icf_section_flag_eligibility", "reloc_apply_off_out_of_bounds",
}
# Four internal RAD unit tests and one test that invokes Microsoft link.exe directly.
NO_LINKER = {
    "get_msf_stream_pages", "patch_cv_symbol_tree", "psi_addr_map_radix_sort",
    "validate_info_stream", "ms_link_icfs_identical_comdats",
}
RAD_ONLY = {"section_directive_align_grouped_section", "zero_length_static_comdat_referenced_by_reloc"}

# RAD checks its own numeric error codes. Require Bald to reject the actual bad symbol.
REJECTIONS = {
    "abs_vs_abs": ("g_last_exit_code == LNK_Error_MultiplyDefinedSymbol", "conflicting absolute symbol foo"),
    "link_undef": ("g_last_exit_code == LNK_Error_UnresolvedSymbol", "undefined symbol `undef`"),
    "weak_alias_vs_weak_alias": ("g_last_exit_code == LNK_Error_MultiplyDefinedSymbol", "duplicate symbol: sym"),
    "weak_lib_vs_weak_alias": ("g_last_exit_code == LNK_Error_MultiplyDefinedSymbol", "duplicate symbol: w"),
    "weak_nolib_vs_weak_alias": ("g_last_exit_code == LNK_Error_MultiplyDefinedSymbol", "duplicate symbol: w"),
}
MALFORMED_CODEVIEW = {
    "ghash_basic", "ghash_check_corrupt", "ghash_check_hash_alg",
    "ghash_check_magic", "ghash_check_version", "ghash_match_debug_t",
}

# These cases also have independent output or relocation checks in rad_pe_compatibility.
# On the original command line require the reviewed assertion and outcome as well.
DATA_EXTENT = 'str8_match(data, str8((U8*)("test"), sizeof("test") - 1), 0)'
PE_CHECKS = {
    "communal_var_vs_regular": (DATA_EXTENT, [0, 0], ""),
    "communal_var_vs_regular_comdat": (DATA_EXTENT, [0, 0], ""),
    "weak_vs_common": ("bss", [0, 0], ""),
    "icf_reloc_target_symbol_types_do_not_fold": ("g_last_exit_code == 0", [1], "exceeds signed 32 bits"),
    "icf_unresolved_reloc_targets_do_not_fold": ("g_last_exit_code == 0", [1], "exceeds signed 32 bits"),
    "reloc_against_removed_comdat": ("g_last_exit_code == 0", [1], "discarded section"),
}


def check_case(work, name, reference, bald, pe_checks):
    statuses = reference["status"], bald["status"]
    if name in DISABLED and statuses == ("SKIP", "SKIP"):
        return
    if name in NO_LINKER and statuses == ("UNTESTED", "UNTESTED"):
        return
    if name in RAD_ONLY and statuses == ("PASS", "UNTESTED"):
        return
    if reference["status"] != "PASS" or bald["status"] not in {"PASS", "FAIL"}:
        raise ValueError(f"RAD {statuses[0]}, Bald {statuses[1]}")

    mixed = name == "debug_p_and_debug_t_in_obj"
    stale = name == "debug_p_sig_mismatch"
    if name == "common_block":
        from rad_pe_compatibility import common_block
        for side in ("reference", "bald"):
            common_block(work / side / name / "artifacts" / name / "a.exe")
    if name in {"abs_vs_common", "abs_vs_regular"}:
        # Upstream abs_vs_common also reports PASS if the first invocation failed.
        # Both input orders must run and reach the intended outcomes.
        expected = [0, 1] if name == "abs_vs_common" else [1, 1]
        links = json.loads((work / "bald" / name / "links.json").read_text())
        exits = [link["returncode"] for link in links]
        if exits != expected:
            raise ValueError(f"expected both link orders with exits {expected}, got {exits}")
    if bald["status"] == "PASS" and not (mixed or stale):
        return
    case = work / "bald" / name
    exits = [item["returncode"] for item in json.loads((case / "links.json").read_text())]
    log = (case / "torture.log").read_text(errors="replace")
    errors = re.findall(r'^\s*ERROR: [^\r\n]*linker_tests\.c:\d+: condition: "(.*)"$', log, re.MULTILINE)
    pdb = case / "artifacts" / name / "a.pdb"
    if mixed:
        if exits != [0] or (bald["status"] == "FAIL" and errors != ["found_warning"]):
            raise ValueError(f"expected a successful mixed-section link, got {exits}, {errors}")
        dump = subprocess.check_output(["llvm-pdbutil", "dump", "-types", str(pdb)], text=True)
        if not all(field in dump for field in ("Showing 1 records", "0x1000 | LF_POINTER", "referent = 0x0003 (void)")):
            raise ValueError("mixed-section PDB lost its void pointer")
        return
    if stale:
        assertion, codes = "g_last_exit_code == 0", [1]
        diagnostic = "PCH signature mismatch for `a.obj`: expected 0xdeadbeef, got 0xcafebabe"
        if pdb.exists():
            raise ValueError("stale PCH produced a PDB")
    elif name == "common_block":
        assertion, codes, diagnostic = "comm_sect->vsize == 0x13", [0], ""
    elif name in PE_CHECKS:
        if pe_checks.get(name, {}).get("status") != "PASS":
            raise ValueError("missing or unsuccessful PE compatibility check")
        assertion, codes, diagnostic = PE_CHECKS[name]
    elif name in REJECTIONS:
        assertion, diagnostic = REJECTIONS[name]
        codes = [1]
    elif name in MALFORMED_CODEVIEW:
        assertion, codes, diagnostic = "g_last_exit_code == 0", [1], "merging CodeView types: truncated CodeView u16"
    else:
        raise ValueError(f"Bald {bald['status']}, linker exits {exits}, {errors or ['see torture.log']}")
    if errors != [assertion] or exits != codes or diagnostic not in log:
        raise ValueError(f"expected {assertion!r}, exits {codes}, diagnostic {diagnostic!r}; got {errors}, exits {exits}")


def check(work, names, reference, candidate):
    pe_file = work / "pe-compatibility-results.json"
    pe_checks = json.loads(pe_file.read_text()) if pe_file.exists() else {}
    failures = {}
    for name in names:
        key = "linker/" + name
        try:
            check_case(work, name, reference[key], candidate[key], pe_checks)
        except (KeyError, OSError, ValueError, struct.error, subprocess.CalledProcessError) as error:
            failures[key] = str(error)
            print(f"Windows RAD check failed for {key}: {error}", flush=True)
    (work / "windows-failures.json").write_text(json.dumps(failures, indent=2) + "\n")
    summary = f"Windows RAD checks: {len(failures)} failures in {len(names)} cases"
    print(summary, flush=True)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as stream:
            print(f"### {summary}\n", file=stream)
            for name, reason in failures.items():
                print(f"- `{name}` — {reason}", file=stream)
    return int(bool(failures))
