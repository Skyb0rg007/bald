//! Frozen source7d82 membership, messages and operand-consumption oracle.
//! The rest of ld64's and ld64.lld's options: load commands, layout, search
//! and auto-linking, and the ones Bald refuses because it does not do what
//! they ask.

use anyhow::{Result, bail};

use crate::State;

/// Options that would change the output in a way Bald does not implement,
/// each with the reason.
const UNSUPPORTED: &[(&str, &str)] = &[
    (
        "-init_offsets",
        "initializers stay pointers in __mod_init_func",
    ),
    (
        "-interposable",
        "calls between an image's own globals are not routed through stubs",
    ),
    (
        "-objc_category_merging",
        "Objective-C categories are not merged",
    ),
    (
        "-objc_relative_method_lists",
        "method lists are not rewritten as relative",
    ),
    (
        "-objc_stubs_small",
        "Objective-C stubs are the fast form only",
    ),
    ("-encryptable", "no LC_ENCRYPTION_INFO_64 is emitted"),
    ("-save-temps", "Mach-O LTO keeps no intermediate files"),
    (
        "--check-category-conflicts",
        "Objective-C categories are not checked against classes",
    ),
    (
        "--dead-strip-duplicates",
        "duplicate definitions are rejected before dead stripping",
    ),
    ("--tail-merge-strings", "C strings are not tail merged"),
    (
        "--no-separate-cstring-literal-sections",
        "each C-string literal section stays separate",
    ),
    (
        "-no-deduplicate-symbol-strings",
        "symbol-table strings are always shared",
    ),
    (
        "--warn-thin-archive-missing-members",
        "a missing thin archive member is an error",
    ),
    (
        "--slop_scale",
        "branch-range thunks are placed by Bald's own rule",
    ),
    ("--disable_verify", "the LTO plugin verifies its modules"),
    (
        "-mcpu",
        "LTO code generation follows the bitcode's own target",
    ),
    (
        "--cs-profile-generate",
        "context-sensitive PGO is not driven by the linker",
    ),
    (
        "--cs-profile-path",
        "context-sensitive PGO is not driven by the linker",
    ),
    ("--pgo-warn-mismatch", "PGO is not driven by the linker"),
    ("--no-pgo-warn-mismatch", "PGO is not driven by the linker"),
    (
        "--codegen-data-generate-path",
        "no codegen data is generated",
    ),
    (
        "--irpgo-profile-sort",
        "sections are not ordered from an IR profile",
    ),
    (
        "--compression-sort",
        "sections are not ordered for compression",
    ),
    (
        "--compression-sort-startup-functions",
        "sections are not ordered for compression",
    ),
    (
        "--no-compression-sort-startup-functions",
        "sections are not ordered for compression",
    ),
];

/// ld64 options Bald accepts without doing what they ask, as ld64.lld
/// does, warning: each with how many values it takes and why.
const IGNORED: &[(&str, usize, &str)] = &[
    ("-random_uuid", 0, "the UUID hashes the output"),
    ("-bitcode_bundle", 0, "bitcode bundles are obsolete"),
    (
        "-keep_dwarf_unwind",
        0,
        "__eh_frame keeps what compact unwind needs",
    ),
    (
        "-no_keep_dwarf_unwind",
        0,
        "__eh_frame keeps what compact unwind needs",
    ),
    ("-warn_compact_unwind", 0, "compact unwind is not diagnosed"),
    ("-no_eh_labels", 0, "`.eh` labels are kept"),
    (
        "-merge_zero_fill_sections",
        0,
        "zero-fill sections stay separate",
    ),
    ("-dirty_data_list", 1, "no data moves to __DATA_DIRTY"),
    (
        "-order_file_statistics",
        0,
        "order files are not reported on",
    ),
    ("-exported_symbols_order", 1, "it is obsolete"),
    (
        "-allow_dead_duplicates",
        0,
        "duplicate definitions are rejected before dead stripping",
    ),
    ("-sectobjectsymbols", 2, "it is obsolete"),
];

/// Options whose effect is what Bald already does, each with why.
const ALREADY: &[&str] = &[
    // N_OSO timestamps are 0 and the UUID hashes the content.
    "-reproducible",
    // Nothing merges Objective-C categories or makes method lists relative.
    "-no_objc_category_merging",
    "-no_objc_relative_method_lists",
    // __objc_stubs entries are the 32-byte fast form.
    "-objc_stubs_fast",
    // No LC_ENCRYPTION_INFO_64 is emitted.
    "-no_encryption",
    // There is no DTrace DOF processing.
    "-no_dtrace_dof",
    // C strings are never tail merged.
    "--no-tail-merge-strings",
    // Each C-string literal section is its own output section.
    "--separate-cstring-literal-sections",
    // Debug-map entries are kept for functions ICF folds.
    "--keep-icf-stabs",
    // A missing thin archive member is an error.
    "--no-warn-thin-archive-missing-members",
    // Xcode 15's ld picks its classic or new implementation with these;
    // there is one Bald. (`-ld_classic` is not `-l d_classic`.)
    "-ld_classic",
    "-ld_new",
    // No split-segment info is written, so no image is cache-eligible.
    "-not_for_dyld_shared_cache",
    // Only quiets ld64 diagnostics Bald does not give.
    "-debug_variant",
    // A static initializer is never warned of.
    "-no_warn_inits",
];

pub(crate) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    state: &mut State<'_>,
) -> Result<bool> {
    let (name, _joined) = match arg.split_once('=') {
        Some((name, value)) if name.starts_with("--") => (name, Some(value)),
        _ => (arg, None),
    };
    if state.macho.ld64_syntax
        && let Some((option, why)) = UNSUPPORTED
            .iter()
            .find(|(option, _)| option.trim_start_matches('-') == name.trim_start_matches('-'))
    {
        bail!("option {option} is not supported by bald: {why}");
    }
    // In a GNU command line these are `-l` libraries.
    if matches!(arg, "-ld_classic" | "-ld_new") && !state.macho.ld64_syntax {
        return Ok(false);
    }
    if ALREADY.contains(&arg) {
        return Ok(true);
    }
    if let Some(&(_, count, why)) = IGNORED.iter().find(|(option, ..)| *option == arg) {
        for _ in 0..count {
            bald_args_values::required_value(argv, arg)?;
        }
        (state.macho.warnings).push(format!("option {arg} is ignored by bald: {why}"));
        return Ok(true);
    }
    Ok(false)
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
            b'b' | b'm' | b'o' | b'e' | b'h' | b'z' | b'I' | b'u'
        )
        && !KNOWN.iter().any(|known| arg.starts_with(known))
        && !arg.starts_with("-hash-style=")
    {
        bail!("unknown flag: {arg}");
    }
    Ok(())
}
