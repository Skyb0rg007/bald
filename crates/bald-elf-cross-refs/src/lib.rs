//! Final typed target ownership for opt-in output-section cross references.
mod early;
use anyhow::{Result, bail};
use bald_input_types::{FileRef, GlobalId, SymbolId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Placement;
use bald_resolve_types::{Definition, Resolution, SCRIPT_ABSOLUTE};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BoundPolicy {
    Final,
    Deferred,
}

fn mapped_global(globals: &[GlobalId], first: usize, symbol: usize) -> Option<GlobalId> {
    symbol
        .checked_sub(first)
        .and_then(|index| globals.get(index))
        .copied()
}

/// `NOCROSSREFS(.a .b)`: none of these output sections may reference
/// another; `NOCROSSREFS_TO(.to .from...)`: none of the `from` sections may
/// reference `.to`. An overlay is the reason the command exists — only one
/// member is resident, so a call into another lands on whatever is loaded
/// there instead. The check is a walk over the relocations of the sections
/// named, and runs only for a link whose script asked for it.
pub fn check<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    placements: &[&'link mut [Placement]],
    outsecs: &[OutputSection],
    base: u64,
    groups: &[(bool, Vec<Vec<u8>>)],
    bounds: BoundPolicy,
) -> Result<()> {
    let outsec_name = |id: OutputSectionId| outsecs[id.index()].name.as_ref();
    for (to_only, sections) in groups {
        // Output section indices in this group, by their position in it.
        let member = |osec: OutputSectionId| -> Option<usize> {
            let name = outsec_name(osec);
            sections.iter().position(|s| s.as_slice() == name)
        };
        for (fi, obj) in files.iter().enumerate() {
            let file_globals = &resolution.file_globals[fi];
            for (shndx, placement) in placements[fi].iter().enumerate() {
                let Some(from_section) = placement.out_sec.output_section() else {
                    continue;
                };
                let Some(from) = member(from_section) else {
                    continue;
                };
                // Under NOCROSSREFS_TO only the sections after the first may
                // not reference it, and only it.
                if *to_only && from == 0 {
                    continue;
                }
                for rela in obj.relas_for(shndx)? {
                    let si = SymbolId::from_u32(rela.sym()).index();
                    // Where the target lives: a global's definition, or the
                    // local symbol's own section.
                    let target_section = match mapped_global(file_globals, obj.first_global, si) {
                        Some(global) => match resolution.globals[global.index()].def {
                            Definition::Section(reference) => files[reference.file.index()]
                                .sym_real_section(reference.sym.index())
                                .and_then(|section| {
                                    placements[reference.file.index()].get(section.index())
                                })
                                .and_then(|placement| placement.out_sec.output_section()),
                            _ => {
                                owner(files, resolution, placements, outsecs, base, bounds, global)
                            }
                        },
                        None => obj
                            .sym_real_section(si)
                            .and_then(|s| placements[fi].get(s.index()))
                            .and_then(|p| p.out_sec.output_section()),
                    };
                    let Some(target_section) = target_section else {
                        continue;
                    };
                    let Some(to) = member(target_section) else {
                        continue;
                    };
                    if to == from || (*to_only && to != 0) {
                        continue;
                    }
                    let sym = if si < obj.symbols.len() {
                        obj.sym_display_name(si).into_owned()
                    } else {
                        String::new()
                    };
                    bail!(
                        "{}: NOCROSSREFS: `{}` in section {} references `{sym}` in section {}",
                        obj.name,
                        String::from_utf8_lossy(obj.section_name(&obj.sections[shndx])),
                        String::from_utf8_lossy(outsec_name(from_section)),
                        String::from_utf8_lossy(outsec_name(target_section)),
                    );
                }
            }
        }
    }
    Ok(())
}

fn owner(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    placements: &[&mut [Placement]],
    outsecs: &[OutputSection],
    base: u64,
    bounds: BoundPolicy,
    mut global: GlobalId,
) -> Option<OutputSectionId> {
    for _ in 0..=resolution.linker_aliases.len() {
        let symbol = &resolution.globals[global.index()];
        if let Definition::Section(reference) = symbol.def {
            return files[reference.file.index()]
                .sym_real_section(reference.sym.index())
                .and_then(|s| placements[reference.file.index()].get(s.index()))
                .and_then(|p| p.out_sec.output_section());
        }
        if let Some(&section) = resolution
            .cross_ref_sections
            .as_ref()
            .and_then(|map| map.get(&global))
        {
            return (section != SCRIPT_ABSOLUTE).then(|| OutputSectionId::from_u32(section));
        }
        if let Some(&(_, target)) = resolution
            .linker_aliases
            .iter()
            .find(|(name, _)| *name == symbol.name)
        {
            global = resolution.lookup_idx(target)?;
            continue;
        }
        if !matches!(symbol.def, Definition::LinkerDefined) || bounds == BoundPolicy::Deferred {
            return None;
        }
        return bald_layout_script_bounds::bound(symbol.name, outsecs, base)
            .and_then(|bound| bound.section(outsecs));
    }
    None
}

pub struct OwnerInputs<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub placements: &'a [&'link mut [Placement]],
    pub script: Option<&'a bald_script_sections::Sections>,
    pub page: u64,
    pub header_size: u64,
    pub symbols: Option<bald_layout_script_state::ScriptSymbols<'a>>,
    pub sections: &'a [OutputSection],
    pub commons: &'a [(GlobalId, u64)],
    pub common: Option<OutputSectionId>,
    pub tls_common: Option<OutputSectionId>,
    pub lld: bool,
}

/// Only invoked for a requested check. Ordinary links neither allocate nor
/// walk symbols for this diagnostic. Explicit absolutes block bound fallback.
pub fn record<'link>(
    resolution: &mut Resolution<'link>,
    input: OwnerInputs<'_, 'link>,
) -> Result<()> {
    use bald_script_expr::{SectionRef, eval::SymbolSection};
    let mut owners = rustc_hash::FxHashMap::default();
    let early = match (input.lld, input.script, input.symbols) {
        (true, Some(script), Some(symbols)) if !symbols.values.is_empty() => {
            Some(early::sections(script, symbols, &input, resolution)?)
        }
        _ => None,
    };
    if let Some(symbols) = input.symbols.filter(|symbols| !symbols.values.is_empty()) {
        let named: rustc_hash::FxHashMap<_, _> = input
            .sections
            .iter()
            .enumerate()
            .map(|(index, section)| (section.name.as_ref(), index as u32))
            .collect();
        for name in symbols.values.keys() {
            let Some(global) = resolution.lookup_idx(name) else {
                continue;
            };
            if !matches!(
                resolution.globals[global.index()].def,
                Definition::LinkerDefined
            ) {
                continue;
            }
            let reference = match early
                .as_ref()
                .and_then(|sections| sections.get(name))
                .or_else(|| symbols.sections.get(name))
            {
                Some(SymbolSection::Section(section)) => Some(section),
                Some(SymbolSection::DotIn(section)) if !input.lld => Some(section),
                _ => None,
            };
            let section = match reference {
                Some(SectionRef::Output(index)) => Some(*index),
                Some(SectionRef::Name(name)) => named.get(name.as_bytes()).copied(),
                Some(SectionRef::Undefined) | None => None,
            };
            owners.insert(global, section.unwrap_or(SCRIPT_ABSOLUTE));
        }
    }
    for &(global, _) in input.commons {
        let definition = &resolution.globals[global.index()];
        if matches!(definition.def, Definition::Common { .. }) {
            let section = if definition.tls & bald_resolve_types::TLS_COMMON != 0 {
                input.tls_common
            } else {
                input.common
            };
            if let Some(section) = section {
                owners.insert(global, section.get());
            }
        }
    }
    resolution.cross_ref_sections = (!owners.is_empty()).then(|| Box::new(owners));
    Ok(())
}

pub struct PartialPolicy<'a> {
    pub script: Option<&'a bald_script_sections::Sections>,
    pub lld: bool,
    pub page: u64,
    pub groups: &'a [(bool, Vec<Vec<u8>>)],
}

pub fn partial<'link>(
    files: &[FileRef<'link>],
    resolution: &mut Resolution<'link>,
    bin: &bald_layout_bin_types::Bin<'link>,
    symbols: Option<bald_layout_script_state::ScriptSymbols<'_>>,
    policy: PartialPolicy<'_>,
) -> Result<()> {
    if policy.groups.is_empty() {
        return Ok(());
    }
    record(
        resolution,
        OwnerInputs {
            files,
            placements: &bin.placements,
            script: policy.script,
            page: policy.page,
            header_size: 0,
            symbols,
            sections: &bin.outsecs.secs,
            commons: &bin.common_offsets,
            common: bin.common_sec,
            tls_common: bin.tls_common_sec,
            lld: policy.lld,
        },
    )?;
    check(
        files,
        resolution,
        &bin.placements,
        &bin.outsecs.secs,
        0,
        policy.groups,
        BoundPolicy::Deferred,
    )
}

#[cfg(test)]
mod tests;
