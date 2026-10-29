//! Compression policies applied before publishing a relocatable ELF output.
#![forbid(clippy::pub_use)]
mod format;

/// Select compression without adding allocation to ordinary partial links.
pub fn compression(
    debug: bald_args_elf::DebugCompress,
    rules: &[(String, bald_args_elf::DebugCompress)],
) -> impl Fn(&[u8]) -> Option<u32> + Sync {
    let rules: Vec<_> = rules
        .iter()
        .map(|(glob, scheme)| (bald_symbol_pattern::Pattern::parse(glob), *scheme))
        .collect();
    move |name: &[u8]| {
        let mut scheme = if name.starts_with(b".debug") {
            debug
        } else {
            bald_args_elf::DebugCompress::None
        };
        for (pattern, rule) in &rules {
            if pattern.matches(name) {
                scheme = *rule;
            }
        }
        match scheme {
            bald_args_elf::DebugCompress::None => None,
            bald_args_elf::DebugCompress::Zlib => Some(bald_elf_types::ELFCOMPRESS_ZLIB),
            bald_args_elf::DebugCompress::Zstd => Some(bald_elf_types::ELFCOMPRESS_ZSTD),
        }
    }
}

/// GNU partial collection requires a root that actually names a definition.
pub fn validate_gc_roots(
    args: &bald_args_elf::LinkArgs<'_, '_>,
    resolution: &bald_resolve_types::Resolution<'_>,
    undefined: &[bald_script_name::Name],
) -> anyhow::Result<()> {
    if args.elf.output_kind.is_relocatable()
        && args.elf.layout.gc_sections
        && !args.elf.linking.ld_lld
        && !args.elf.linking.gc_keep_exported
    {
        let defined = |name: &[u8]| {
            resolution.lookup(name).is_some_and(|global| {
                matches!(
                    global.def,
                    bald_resolve_types::Definition::Section(_)
                        | bald_resolve_types::Definition::Common { .. }
                        | bald_resolve_types::Definition::Absolute { .. }
                        | bald_resolve_types::Definition::LinkerDefined
                )
            })
        };
        let entry_root = (args.common.entry_explicit || args.common.entry_from_script)
            && defined(args.common.entry_name());
        let lifecycle_root = args
            .common
            .init
            .as_deref()
            .is_some_and(|name| defined(name.as_bytes()))
            || args
                .elf
                .linking
                .fini
                .as_deref()
                .is_some_and(|name| defined(name.as_bytes()));
        if !entry_root && !lifecycle_root && !undefined.iter().any(|name| defined(name.as_bytes()))
        {
            return Err(bald_error::implementation::literal(
                "--gc-sections requires a defined symbol root specified by -e or -u",
            ));
        }
    }
    Ok(())
}

/// Symbol binding and retention requested by the partial-link command line.
pub fn symbols<'a>(
    args: &'a bald_args_elf::LinkArgs<'_, '_>,
    elf32: bool,
) -> bald_output_rel_metadata::SymbolOptions<'a> {
    bald_output_rel_metadata::SymbolOptions {
        retain: args.elf.linking.retain_symbols.as_deref(),
        gc_sections: args.elf.layout.gc_sections,
        constructor_bounds: args.elf.linking.relocatable_constructors.then_some(
            args.elf
                .linking
                .z_flags
                .symbols
                .start_stop_visibility
                .unwrap_or(3),
        ),
        elf32,
        lld: args.elf.linking.ld_lld,
        common_type: args.elf.linking.z_flags.common_type,
        unique_locals: args.elf.linking.z_flags.unique_locals,
        discard_locals: args.common.discard_locals
            || (args.common.strip_all
                && args.common.temporaries == bald_args_common::Temporaries::OutsideMerge),
        discard_temps: args.common.temporaries == bald_args_common::Temporaries::None,
        force_group_allocation: args.elf.script.force_group_allocation,
    }
}

/// Validate the target and GNU root requirements before writing a partial ELF.
#[inline]
pub fn validate(
    args: &bald_args_elf::LinkArgs<'_, '_>,
    resolution: &bald_resolve_types::Resolution<'_>,
    undefined: &[bald_script_name::Name],
    arch: bald_elf_types::Arch,
) -> anyhow::Result<()> {
    if args.elf.output_kind.is_relocatable() {
        format::validate(args, arch)?;
        validate_gc_roots(args, resolution, undefined)?;
    }
    Ok(())
}
