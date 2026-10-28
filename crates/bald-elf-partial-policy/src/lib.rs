//! Compression policies applied before publishing a relocatable ELF output.
#![forbid(clippy::pub_use)]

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
        if !entry_root && !undefined.iter().any(|name| defined(name.as_bytes())) {
            anyhow::bail!("--gc-sections requires a defined symbol root specified by -e or -u");
        }
    }
    Ok(())
}
