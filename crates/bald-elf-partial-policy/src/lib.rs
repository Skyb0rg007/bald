//! Policies applied before publishing a relocatable ELF output.
#![forbid(clippy::pub_use)]
use anyhow::Result;
use bald_input_types::FileRef;
use bald_resolve_types::Resolution;

/// Partial links retain relocation targets, so apply the same restrictions
/// before writing them, using evaluator provenance rather than address ranges.
pub fn cross_references<'link>(
    files: &[FileRef<'link>],
    resolution: &mut Resolution<'link>,
    bin: &bald_layout_bin_types::Bin<'link>,
    script: Option<&bald_script_sections::Sections>,
    symbols: Option<bald_layout_script_state::ScriptSymbols<'_>>,
    lld: bool,
    rules: &[(bool, Vec<Vec<u8>>)],
) -> Result<()> {
    if rules.is_empty() {
        return Ok(());
    }
    use bald_script_expr::SectionRef;
    use bald_script_expr::eval::SymbolSection;
    let mut owners = rustc_hash::FxHashMap::default();
    let assigned = symbols.as_ref().map(|symbols| symbols.values);
    if let Some(symbols) = symbols {
        for (name, section) in symbols.sections {
            let section = match section {
                SymbolSection::Section(section) => section,
                SymbolSection::DotIn(section) | SymbolSection::BodyDot(section) if !lld => section,
                _ => continue,
            };
            let output = match section {
                SectionRef::Undefined => None,
                SectionRef::Output(index) => Some(*index),
                SectionRef::Name(name) => bin
                    .outsecs
                    .secs
                    .iter()
                    .position(|section| *section.name == **name)
                    .map(|index| index as u32),
            };
            if let Some(global) = resolution.lookup_idx(name)
                && let Some(output) = output
            {
                owners.insert(global, output);
            }
        }
    }
    for &(global, _) in &bin.common_offsets {
        let symbol = &resolution.globals[global.index()];
        if matches!(symbol.def, bald_resolve_types::Definition::Common { .. }) {
            let section = if symbol.tls & bald_resolve_types::TLS_COMMON != 0 {
                bin.tls_common_sec
            } else {
                bin.common_sec
            };
            if let Some(section) = section {
                owners.insert(global, section.index() as u32);
            }
        }
    }
    for &(alias, target) in &resolution.linker_aliases {
        if assigned.is_some_and(|values| values.contains_key(alias)) {
            continue;
        }
        if let Some(section) = resolution
            .lookup_idx(target)
            .and_then(|id| owners.get(&id))
            .copied()
            && let Some(alias) = resolution.lookup_idx(alias)
        {
            owners.insert(alias, section);
        }
    }
    resolution.crossref_sections = (!owners.is_empty()).then(|| Box::new(owners));
    let common = script.and_then(|script| match script.common_place()? {
        bald_script_sections::Place::Into { name, .. } => Some(name),
        bald_script_sections::Place::Discard => None,
    });
    bald_reloc::check_no_cross_refs(
        files,
        resolution,
        &bin.placements,
        &|id| &bin.outsecs.secs[id.index()].name,
        rules,
        &|id| {
            (lld && matches!(
                resolution.globals[id.index()].def,
                bald_resolve_types::Definition::Common { .. }
            ))
            .then_some(common)
            .flatten()
        },
    )
}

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
