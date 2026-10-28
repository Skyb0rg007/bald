//! ld64 warning, no-op and unsupported option policy.
/// Options that would change the output in a way Bald does not implement,
/// each with the reason.
pub fn unsupported(name: &str) -> Option<(&'static str, &'static str)> {
    Some(match name.trim_start_matches('-') {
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
        "encryptable" => ("-encryptable", "no LC_ENCRYPTION_INFO_64 is emitted"),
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
pub fn ignored(arg: &str) -> Option<(usize, &'static str)> {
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
pub fn already(arg: &str) -> bool {
    matches!(
        arg,
        "-reproducible"
            | "-no_objc_category_merging"
            | "-no_objc_relative_method_lists"
            | "-objc_stubs_fast"
            | "-no_encryption"
            | "-no_dtrace_dof"
            | "--no-tail-merge-strings"
            | "--separate-cstring-literal-sections"
            | "--keep-icf-stabs"
            | "--no-warn-thin-archive-missing-members"
            | "-ld_classic"
            | "-ld_new"
            | "-not_for_dyld_shared_cache"
            | "-debug_variant"
            | "-no_warn_inits"
    )
}
