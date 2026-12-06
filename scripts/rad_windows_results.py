"""Gate every case in the pinned native Windows RAD run."""

import json
import os
import re
import shlex
import struct
import subprocess

# These declarations are inside #if 0 in the pinned upstream source.
DISABLED = {
    "compressed_obj", "infer_asan_command_line_no", "mixed_segment_sizes", "msvc_cpp_module", "pressure_cfm_cache",
    "defer_imp_link", "lib_member_reloc_apply_off_out_of_bounds",
    "ms_link_icf_section_flag_eligibility", "reloc_apply_off_out_of_bounds",
}
# Internal RAD unit tests and one test that invokes Microsoft link.exe directly.
NO_LINKER = {
    "coff_section_name_offsets", "coff_writer_bigobj", "msf_contiguous_stream",
    "msf_header_matches_saved_extent", "msf_stream_growth_and_page_references", "u64_array_radix_sort_parallel",
    "patch_cv_symbol_tree", "psi_addr_map_radix_sort",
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
    "icf_comdat_symlink_chain": ("vaddrs[0] == vaddrs[1]", [0], ""),
    "weak_vs_common": ("bss", [0, 0], ""),
    "icf_reloc_target_symbol_types_do_not_fold": ("g_last_exit_code == 0", [1], "exceeds signed 32 bits"),
    "icf_unresolved_reloc_targets_do_not_fold": ("g_last_exit_code == 0", [1], "exceeds signed 32 bits"),
    "reloc_against_removed_comdat": ("g_last_exit_code == 0", [1], "discarded section"),
}


FOO_DLL = 'str8_match(dll->name, str8((U8*)("foo.dll"), sizeof("foo.dll") - 1), StringMatchFlag_CaseInsensitive)'
TEXT_MATCH = "str8_match(text_data, str8((U8*)(expected_text), sizeof(expected_text)), 0)"
ANTI_DEPENDENCY = "str8_match(imm, str8((U8*)(&expected), sizeof(*(&expected))), 0)"
# Bald keeps lld-link's behavior where RAD's assertion names RAD's own policy:
# RAD-only options, RAD's symbol-conflict and ICF rules, and layout choices.
# Each entry gives the assertion, the linker exit codes, a diagnostic Bald must
# print, and how lld_parity replays the original command lines with lld-link:
# EXIT requires the same exit codes, IMAGE also the same base, section headers
# and contents of each image, and None skips the replay.
EXIT, IMAGE = "exit", "image"
LLD_OUTCOMES = {
    # Both reject a reference from a kept associative section into a discarded COMDAT.
    "asan_discarded_associative_metadata": (
        "g_last_exit_code == 0", [1],
        "relocation against local symbol `filename` in a discarded section", EXIT),
    "comdat_any_nonzero_prefix": ("g_last_exit_code == 0", [1], "unknown option /rad_workers", EXIT),
    # The COMDAT keeps its .rdata definition and no .bss is made.
    "comdat_vs_larger_common": ("bss != 0", [0], "", IMAGE),
    # RAD only warns about a missing /DEFAULTLIB; link.exe and lld-link stop.
    "default_lib_matches_explicit_path": (
        "g_last_exit_code == 0", [0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        "cannot find default library `missing_provider.lib`", None),
    # A merged group follows the destination's own groups. Bald also rejects
    # /MERGE:.test=.test, as link.exe does and lld-link does not.
    "merge": ('str8_match(data, str8((U8*)("az"), sizeof("az") - 1), 0)', [1, 1, 0, 1, 1, 0, 0], "", None),
    # Bald writes an S_OBJNAME for a module without symbols.
    "pdb_c13_without_symbols": (
        "mod->range_off[PDB_DbiCompUnitRange_Symbols] == mod->range_off[PDB_DbiCompUnitRange_Symbols + 1]",
        [0], "", None),
    "pdb_header_matches_file_size": ("pdb.size >= sizeof(MSF_Header70)", [0], "ignoring /pdbstripped flag", None),
    # Both place .idata in .rdata; RAD expects it in .data.
    "section_sort": ("str8_match(data, expected_data, 0)", [0], "", EXIT),
    "cyclic_type": ("g_last_exit_code == 0", [1], "unknown option /rad_ignore", IMAGE),
    "def_file_full": ("g_last_exit_code == 0", [1], "unknown directive: SECTIONS", IMAGE),
    "defer_duplicate_imp_link": (FOO_DLL, [0], "", IMAGE),
    # Both leave the bound and unload delay-import tables empty. RAD-only /rad_time_stamp.
    "delay_import": ("a_import->bound_table_voff != 0", [0, 0, 0], "", None),
    "determ_test": ("g_last_exit_code == 0", [1], "unknown option /rad_workers", None),
    "gen_rrt": ("g_last_exit_code == 0", [1], "unknown option /rad_type_server", IMAGE),
    "icf_comdat_reloc_targets_fold": (
        "g_last_exit_code == 0", [1],
        "relocation against local symbol `shared_local_b` in a discarded section", IMAGE),
    "icf_fold_two_funcs": (TEXT_MATCH, [0], "", IMAGE),
    # Plain /opt:icf folds address-taken functions in Bald and lld-link.
    "icf_llvm_addrsig": ("g_last_exit_code == 1", [0], "", None),
    "icf_readonly_non_vftable_data_policy": ("vaddrs[2] == vaddrs[3]", [0], "", IMAGE),
    "long_section_name": ("debug_info", [0], "", IMAGE),
    "pdbstripped": ("mods->count > 0", [0], "ignoring /pdbstripped flag", None),
    "simple_link_test": ("text_section->foff == file_align", [0], "", IMAGE),
    # RAD reports the weak search-library alias as unresolved. lld-link links
    # it and truncates the ADDR32NB of the absolute alias; Bald rejects that.
    "undef_weak_lib": ("g_last_exit_code == LNK_Error_UnresolvedSymbol", [1],
                       "absolute ADDR32NB relocation value", None),
}


def check_case(work, name, reference, bald, pe_checks, lld=None):
    lld = lld or {}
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
        # As link.exe (LNK4206), RAD and lld-link, the stale consumer links
        # without its debug information; only RAD's own error text differs.
        assertion, codes = "found_error", [0]
        diagnostic = (
            "cannot use debug info for `b.obj` [LNK4099]: "
            "PCH signature mismatch for `a.obj`: expected 0xdeadbeef, got 0xcafebabe"
        )
        if not pdb.exists():
            raise ValueError("stale PCH consumer produced no PDB")
    elif name == "common_block":
        assertion, codes, diagnostic = "comm_sect->vsize == 0x13", [0], ""
    elif name in PE_CHECKS:
        if pe_checks.get(name, {}).get("status") != "PASS":
            raise ValueError("missing or unsuccessful PE compatibility check")
        assertion, codes, diagnostic = PE_CHECKS[name]
    elif name in LLD_OUTCOMES:
        assertion, codes, diagnostic, replay = LLD_OUTCOMES[name]
        if replay and lld.get(name, {}).get("status") != "PASS":
            raise ValueError("missing or unsuccessful lld-link replay")
    elif name in REJECTIONS:
        assertion, diagnostic = REJECTIONS[name]
        codes = [1]
    elif name in MALFORMED_CODEVIEW:
        assertion, codes, diagnostic = "g_last_exit_code == 0", [1], "merging CodeView types: truncated CodeView u16"
    else:
        raise ValueError(f"Bald {bald['status']}, linker exits {exits}, {errors or ['see torture.log']}")
    if errors != [assertion] or exits != codes or diagnostic not in log:
        raise ValueError(f"expected {assertion!r}, exits {codes}, diagnostic {diagnostic!r}; got {errors}, exits {exits}")


def image_summary(path):
    from rad_pe_compatibility import PE

    return PE.pe_image_base(path), PE.pe_sections(path)


def replay_case(work, bald, lld, name, timeout, env):
    compare_images = LLD_OUTCOMES[name][3] == IMAGE
    from upstream_testsuite import run

    case = work / "bald" / name
    links = json.loads((case / "links.json").read_text())
    output = work / "lld-parity" / name
    output.mkdir(parents=True, exist_ok=True)
    for index, link in enumerate(links):
        if not link["command"].startswith(str(bald)):
            raise ValueError("the trace names another linker")
        args = shlex.split(link["command"][len(str(bald)):].lstrip(), posix=False)
        if sum(arg.lower().startswith("/out:") for arg in args) > 1:
            raise ValueError("more than one fixture output")
        args = [arg for arg in args if not arg.lower().startswith("/out:")]
        images = {}
        for side, linker in (("bald", bald), ("lld", lld)):
            image = output / f"{side}-{index}.exe"
            image.unlink(missing_ok=True)
            code = run([linker, *args, f"/out:{image}"], case / "artifacts" / name,
                       output / f"{side}-{index}.log", env=env, timeout=timeout)
            images[side] = code, image_summary(image) if code == 0 and compare_images else image.exists()
        if images["bald"][0] != link["returncode"]:
            raise ValueError(f"link {index} replay exit {images['bald'][0]}, traced {link['returncode']}")
        if images["bald"] != images["lld"]:
            raise ValueError(f"link {index} differs from lld-link, see {output}")


def lld_parity(work, bald, names, timeout, env):
    """Replay the selected LLD_OUTCOMES cases with Bald and lld-link."""
    from reference_lld import reference_lld

    lld = reference_lld("lld-link")
    results = {}
    for name in names:
        try:
            replay_case(work, bald, lld, name, timeout, env)
            results[name] = {"status": "PASS"}
        except (OSError, ValueError, KeyError) as error:
            results[name] = {"status": "FAIL", "reason": str(error)}
        print(f"lld-link parity {name}: {results[name]['status']} {results[name].get('reason', '')}", flush=True)
    (work / "lld-parity-results.json").write_text(json.dumps(results, indent=2) + "\n")
    return results


def check(work, names, reference, candidate, bald=None, timeout=60, env=None):
    pe_file = work / "pe-compatibility-results.json"
    pe_checks = json.loads(pe_file.read_text()) if pe_file.exists() else {}
    replays = [name for name in names if LLD_OUTCOMES.get(name, (0, 0, 0, None))[3]
               and candidate.get("linker/" + name, {}).get("status") == "FAIL"]
    lld = lld_parity(work, bald, replays, timeout, env) if bald and replays else {}
    failures = {}
    for name in names:
        key = "linker/" + name
        try:
            check_case(work, name, reference[key], candidate[key], pe_checks, lld)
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
