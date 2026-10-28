//! The rest of ld64's and ld64.lld's options: load commands, layout, search
//! and auto-linking, and the ones Bald refuses because it does not do what
//! they ask.

use anyhow::{Result, bail};

use crate::State;

/// Options that would change the output in a way Bald does not implement,
/// each with the reason.
fn unsupported(name: &str) -> Option<(&'static str, &'static str)> {
    Some(match name.trim_start_matches('-') {
        "init_offsets" => (
            "-init_offsets",
            "initializers stay pointers in __mod_init_func",
        ),
        "interposable" => (
            "-interposable",
            "calls between an image's own globals are not routed through stubs",
        ),
        "objc_category_merging" => (
            "-objc_category_merging",
            "Objective-C categories are not merged",
        ),
        "objc_relative_method_lists" => (
            "-objc_relative_method_lists",
            "method lists are not rewritten as relative",
        ),
        "objc_stubs_small" => (
            "-objc_stubs_small",
            "Objective-C stubs are the fast form only",
        ),
        "save-temps" => ("-save-temps", "Mach-O LTO keeps no intermediate files"),
        "check-category-conflicts" => (
            "--check-category-conflicts",
            "Objective-C categories are not checked against classes",
        ),
        "dead-strip-duplicates" => (
            "--dead-strip-duplicates",
            "duplicate definitions are rejected before dead stripping",
        ),
        "tail-merge-strings" => ("--tail-merge-strings", "C strings are not tail merged"),
        "no-separate-cstring-literal-sections" => (
            "--no-separate-cstring-literal-sections",
            "each C-string literal section stays separate",
        ),
        "no-deduplicate-symbol-strings" => (
            "-no-deduplicate-symbol-strings",
            "symbol-table strings are always shared",
        ),
        "warn-thin-archive-missing-members" => (
            "--warn-thin-archive-missing-members",
            "a missing thin archive member is an error",
        ),
        "slop_scale" => (
            "--slop_scale",
            "branch-range thunks are placed by Bald's own rule",
        ),
        "disable_verify" => ("--disable_verify", "the LTO plugin verifies its modules"),
        "mcpu" => (
            "-mcpu",
            "LTO code generation follows the bitcode's own target",
        ),
        "cs-profile-generate" => (
            "--cs-profile-generate",
            "context-sensitive PGO is not driven by the linker",
        ),
        "cs-profile-path" => (
            "--cs-profile-path",
            "context-sensitive PGO is not driven by the linker",
        ),
        "pgo-warn-mismatch" => ("--pgo-warn-mismatch", "PGO is not driven by the linker"),
        "no-pgo-warn-mismatch" => ("--no-pgo-warn-mismatch", "PGO is not driven by the linker"),
        "codegen-data-generate-path" => (
            "--codegen-data-generate-path",
            "no codegen data is generated",
        ),
        "irpgo-profile-sort" => (
            "--irpgo-profile-sort",
            "sections are not ordered from an IR profile",
        ),
        "compression-sort" => (
            "--compression-sort",
            "sections are not ordered for compression",
        ),
        "compression-sort-startup-functions" => (
            "--compression-sort-startup-functions",
            "sections are not ordered for compression",
        ),
        "no-compression-sort-startup-functions" => (
            "--no-compression-sort-startup-functions",
            "sections are not ordered for compression",
        ),
        _ => return None,
    })
}

/// ld64 options Bald accepts without doing what they ask, as ld64.lld
/// does, warning: each with how many values it takes and why.
fn ignored(arg: &str) -> Option<(usize, &'static str)> {
    Some(match arg {
        "-single_module"
        | "-multi_module"
        | "-prebind"
        | "-noprebind"
        | "-prebind_allow_overlap"
        | "-prebind_all_twolevel_modules"
        | "-noprebind_all_twolevel_modules"
        | "-nofixprebinding"
        | "-seglinkedit"
        | "-noseglinkedit"
        | "-sectorder_detail"
        | "-run_init_lazily"
        | "-nomultidefs"
        | "-twolevel_namespace_hints"
        | "-whatsloaded"
        | "-no_compact_linkedit"
        | "-allow_heap_execute"
        | "-no_zero_fill_sections"
        | "-warn_stabs"
        | "-warn_commons"
        | "-no_order_inits"
        | "-no_order_data"
        | "-dylinker"
        | "-bitcode_hide_symbols"
        | "-bitcode_verify" => (0, "it is obsolete"),
        "-bitcode_symbol_map"
        | "-bitcode_process_mode"
        | "-segs_read_only_addr"
        | "-segs_read_write_addr"
        | "-seg_addr_table_filename" => (1, "it is obsolete"),
        "-random_uuid" => (0, "the UUID hashes the output"),
        "-bitcode_bundle" => (0, "bitcode bundles are obsolete"),
        "-keep_dwarf_unwind" => (0, "__eh_frame keeps what compact unwind needs"),
        "-no_keep_dwarf_unwind" => (0, "__eh_frame keeps what compact unwind needs"),
        "-warn_compact_unwind" => (0, "compact unwind is not diagnosed"),
        "-no_eh_labels" => (0, "`.eh` labels are kept"),
        "-merge_zero_fill_sections" => (0, "zero-fill sections stay separate"),
        "-dirty_data_list" => (1, "no data moves to __DATA_DIRTY"),
        "-order_file_statistics" => (0, "order files are not reported on"),
        "-exported_symbols_order" => (1, "it is obsolete"),
        "-allow_dead_duplicates" => (
            0,
            "duplicate definitions are rejected before dead stripping",
        ),
        "-sectobjectsymbols" => (2, "it is obsolete"),
        _ => return None,
    })
}

/// Options whose effect is what Bald already does, each with why.
fn already(arg: &str) -> bool {
    matches!(
        arg,
        "-reproducible"
            | "-no_objc_category_merging"
            | "-no_objc_relative_method_lists"
            | "-objc_stubs_fast"
            | "-no_dtrace_dof"
            | "--no-tail-merge-strings"
            | "--separate-cstring-literal-sections"
            | "--no-warn-thin-archive-missing-members"
            | "-ld_classic"
            | "-ld_new"
            | "-not_for_dyld_shared_cache"
            | "-debug_variant"
            | "-no_warn_inits"
    )
}

pub(crate) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    state: &mut State<'_>,
) -> Result<bool> {
    let (name, joined) = match arg.split_once('=') {
        Some((name, value)) if name.starts_with("--") => (name, Some(value)),
        _ => (arg, None),
    };
    if state.macho.ld64_syntax
        && let Some((option, why)) = unsupported(name)
    {
        bail!("option {option} is not supported by bald: {why}");
    }
    // In a GNU command line these are `-l` libraries.
    if matches!(arg, "-ld_classic" | "-ld_new") && !state.macho.ld64_syntax {
        return Ok(false);
    }
    if state.macho.ld64_syntax && arg.starts_with("-y") {
        if arg == "-y" {
            bald_args_values::required_value(argv, arg)?;
        }
        state
            .macho
            .warnings
            .push("option -y is obsolete; ignored".into());
        return Ok(true);
    }
    if already(arg) {
        return Ok(true);
    }
    if let Some((count, why)) = ignored(arg).or_else(|| {
        crate::obsolete::ignored(arg, state.macho.ld64_syntax)
            .map(|count| (count, "ignored by ld64.lld"))
    }) {
        if arg == "-preload" {
            state.macho.preload = true;
        }
        for _ in 0..count {
            bald_args_values::required_value(argv, arg)?;
        }
        (state.macho.warnings).push(format!("option {arg} is ignored by bald: {why}"));
        return Ok(true);
    }
    let mut value = |flag: &str| -> Result<String> {
        match joined {
            Some(value) => Ok(value.to_string()),
            None => bald_args_values::required_value(argv, flag).map(str::to_string),
        }
    };
    let macho = &mut *state.macho;
    match name {
        // ld64 ignores -no_pie for arm64, warning; see the Mach-O driver.
        "-no_pie" => macho.no_pie = true,
        "--keep-icf-stabs" => macho.keep_icf_stabs = true,
        "-encryptable" => macho.encryptable = Some(true),
        "-no_encryption" => macho.encryptable = Some(false),
        "-data_const" => macho.data_const = Some(true),
        "-no_data_const" => macho.data_const = Some(false),
        "-function_starts" => macho.no_function_starts = false,
        "-data_in_code_info" => macho.no_data_in_code = false,
        "-no_data_in_code_info" => macho.no_data_in_code = true,
        // Obsolete in ld64; in lld it undoes -all_load.
        "-noall_load" => macho.all_load = false,
        "-Z" => macho.no_default_search = true,
        "-execute" => {
            state.common.shared = false;
            macho.bundle = false;
        }
        "-export_dynamic" => macho.export_dynamic = true,
        "-dyld_env" => {
            let entry = value(name)?;
            if !entry
                .split_once('=')
                .is_some_and(|(var, _)| !var.is_empty())
            {
                bail!("-dyld_env {entry}: expected <ENV_VAR>=<VALUE>");
            }
            macho.dyld_env.push(entry);
        }
        "-rename_section" => {
            let names = [value(name)?, value(name)?, value(name)?, value(name)?];
            macho.section_renames.push(names);
        }
        "-rename_segment" => {
            let from = value(name)?;
            macho.segment_renames.push((from, value(name)?));
        }
        // Obsolete: ld64 orders the named section by the file's symbols,
        // which is what -order_file does for every section.
        "-sectorder" => {
            let (_, _, file) = (value(name)?, value(name)?, value(name)?);
            let names = crate::read_symbol_list(state.common, name, &file, 17)?;
            (macho.order_file.get_or_insert_default()).extend(names);
        }
        "-allowable_client" => macho.allowable_clients.push(value(name)?),
        "-sub_library" => macho.sub_reexports.push((value(name)?, false)),
        "-sub_umbrella" => macho.sub_reexports.push((value(name)?, true)),
        // Names this image for a dylib's -allowable_client list, which Bald,
        // like lld, does not enforce.
        "-client_name" => macho.client_name = Some(value(name)?),
        // The install name of a dyld build (-dylinker), which Bald does not
        // make; ld64 ignores it for every other output.
        "-non_global_symbols_strip_list" | "-non_global_symbols_no_strip_list" => {
            state.common.discard_locals = false;
            let keep = name == "-non_global_symbols_no_strip_list";
            let patterns = crate::read_pattern_list(state.common, name, &value(name)?, 19)?;
            if macho
                .local_symbols
                .as_ref()
                .is_some_and(|(k, _)| *k != keep)
            {
                bail!(
                    "-non_global_symbols_strip_list and -non_global_symbols_no_strip_list cannot both be given"
                );
            }
            (macho
                .local_symbols
                .get_or_insert_with(|| (keep, Vec::new()))
                .1)
                .extend(patterns);
        }
        "-arch_errors_fatal" => macho.arch_errors_fatal = true,
        "-no_implicit_dylibs" => macho.no_implicit_dylibs = true,
        // Dylib symbols to re-export, one name or pattern per line.
        "-reexported_symbols_list" => {
            let names = crate::read_pattern_list(state.common, name, &value(name)?, 21)?;
            (macho.reexported_symbols.get_or_insert_default()).extend(names);
        }
        "-no_weak_imports" => macho.no_weak_imports = true,
        "-no_inits" => macho.no_inits = true,
        // The preferred load address, which ld64 drops for a PIE or with
        // chained fixups; see the Mach-O driver.
        "-image_base" | "-seg1addr" => {
            let address = value(name)?;
            let digits =
                (address.strip_prefix("0x").or(address.strip_prefix("0X"))).unwrap_or(&address);
            let base = u64::from_str_radix(digits, 16)
                .map_err(|_| anyhow::anyhow!("{name} {address}: not a hexadecimal address"))?;
            macho.image_base = Some(base);
        }
        // How a symbol some objects reference weakly and others strongly
        // is imported: strongly, as Bald does and ld64 does by default.
        "-weak_reference_mismatches" => match value(name)?.as_str() {
            "non-weak" => {}
            "weak" | "error" => bail!(
                "-weak_reference_mismatches: only non-weak is supported by bald, which imports \
                 a symbol strongly if any reference is strong"
            ),
            other => bail!("-weak_reference_mismatches: unknown treatment {other}"),
        },
        // Diagnostics for misaligned pointers, which Bald does not give.
        "-unaligned_pointers" => match value(name)?.as_str() {
            "warning" | "error" | "suppress" => {}
            _ => bail!("-unaligned_pointers missing [ warning | error | suppress ]"),
        },
        // ld64's LTO cache pruning, as ld64.lld spells it in a cache
        // policy: -1 never prunes (every ten years).
        "-prune_interval_lto" | "-prune_after_lto" | "-max_relative_cache_size_lto" => {
            let given = value(name)?;
            let policy = match name {
                "-prune_interval_lto" if given == "-1" => "prune_interval=87600h".to_owned(),
                "-prune_interval_lto" => format!("prune_interval={given}s"),
                "-prune_after_lto" => format!("prune_after={given}s"),
                _ => format!("cache_size={given}%"),
            };
            let policy = format!("--thinlto-cache-policy={policy}");
            let options =
                bald_lld_lto_options::plugin_options(&policy, &mut || bail!("missing value"))
                    .map_err(|error| anyhow::anyhow!("{name} {given}: {error}"))?;
            (macho.lld_lto).push((format!("{name} {given}"), options.unwrap_or_default()));
        }
        "-ignore_auto_link" => macho.ignore_auto_link = true,
        "--ignore-auto-link-option" => macho.ignore_auto_link_options.push(value(name)?),
        "--strict-auto-link" => macho.strict_auto_link = true,
        "-force_load_swift_libs" => macho.force_load_swift_libs = true,
        "--warn-duplicate-rpath" => macho.warn_duplicate_rpath = true,
        "--no-warn-duplicate-rpath" => macho.warn_duplicate_rpath = false,
        "--warn-dylib-install-name" => macho.warn_dylib_install_name = true,
        "--no-warn-dylib-install-name" => macho.warn_dylib_install_name = false,
        "--print-dylib-search" => macho.print_dylib_search = true,
        "--deduplicate-strings" => macho.deduplicate_strings = Some(true),
        "--no-deduplicate-strings" => macho.deduplicate_strings = Some(false),
        // How many threads preload inputs: Bald reads them in parallel and
        // maps them on demand, so only the count is checked.
        "--read-workers" => {
            let count = value(name)?;
            if bald_args_spelling::numbers::llvm_unsigned(&count, 0)
                .and_then(|v| usize::try_from(v).ok())
                .is_none()
            {
                bail!("--read-workers: expected a count, got {count}");
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// In an ld64 command line, an unknown option that one of the GNU parser's
/// joined-value prefixes would claim (`-bogus` as `-b ogus`, `-mfoo` as an
/// `-m` emulation, `-execute` as `-e xecute`, `-unknown` as `-u nknown`) is
/// unknown, not misread. The
/// prefixes ld64 itself joins (`-l`, `-L`, `-F`, `-y`) are left alone, and
/// so are the options the later parsers know by name.
pub(crate) fn reject_misread_prefix(arg: &str, ld64_syntax: bool) -> Result<()> {
    const KNOWN: &[&str] = &["-bundle", "-mllvm", "-hidden", "-upward"];
    let bytes = arg.as_bytes();
    if ld64_syntax
        && bytes.len() > 2
        && bytes[0] == b'-'
        && matches!(
            bytes[1],
            b'b' | b'm' | b'o' | b'e' | b'h' | b'z' | b'I' | b'u' | b'f' | b'R' | b'P' | b'y'
        )
        && !matches!(arg, "-framework" | "-filelist" | "-force_load" | "-fork")
        && !KNOWN.iter().any(|known| arg.starts_with(known))
        && !arg.starts_with("-hash-style=")
    {
        bail!("unknown flag: {arg}");
    }
    Ok(())
}
