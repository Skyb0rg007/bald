//! Personality-specific ELF link maps, built only when requested.
mod gnu;
mod lld;
use bald_input_types as input;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement};
use bald_resolve_types::{Definition, Resolution};

#[derive(Clone, Copy)]
pub struct MapLayout<'a, 'link> {
    pub full: Option<&'a bald_layout_types::Layout<'link>>,
    pub order: &'a [OutputSectionId],
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    pub deletions: Option<&'a Deletions>,
    pub regions: &'a [bald_layout_script_types::MemoryRegionUsage],
    pub script: Option<&'a bald_script_sections::Sections>,
}

pub fn render_map(
    files: &[input::FileRef],
    resolution: &Resolution,
    layout: MapLayout<'_, '_>,
    (lld, demangle): (bool, bool),
) -> Vec<u8> {
    if lld {
        lld::render(files, resolution, layout, demangle)
    } else {
        gnu::render(files, resolution, layout, demangle)
    }
}

/// The value `.symtab` gives a global, which GNU ld's map lists: an IFUNC's
/// is its resolver, where references (and `Global::value`) use its stub.
fn symtab_value(files: &[input::FileRef], layout: MapLayout<'_, '_>, global: &bald_resolve_types::Global<'_>) -> u64 {
    if let Definition::Section(origin) = global.def
        && let Some(sym) = files[origin.file.index()].symbols.get(origin.sym.index())
        && sym.sym_type() == bald_elf_types::STT_GNU_IFUNC
        && let Some(section) = files[origin.file.index()].sym_real_section(origin.sym.index())
        && let Some(p) = layout.placements[origin.file.index()].get(section.index())
        && p.out_sec.output_section().is_some()
    {
        let id = input::InputSectionId::new(origin.file, section);
        let value = layout.deletions.map_or(sym.st_value, |d| d.remap(id, sym.st_value));
        return layout.outsecs[p.out_sec.output_index()].addr + p.offset + value;
    }
    global.value.resolved_value()
}

/// Rebuilt input sections retain their ownership through their fragment maps.
fn contribution(
    files: &[input::FileRef],
    layout: MapLayout<'_, '_>,
    id: input::InputSectionId,
) -> Option<(OutputSectionId, u64, u64)> {
    let p = layout.placements[id.file().index()][id.section().index()];
    let size = files[id.file().index()].section_geometry(id.section().index()).0;
    if let Some(output) = p.out_sec.output_section() {
        if layout.full.is_some_and(|full| full.sections.icf_folded.contains(&id)) {
            return None;
        }
        return Some((output, p.offset, size - layout.deletions.map_or(0, |d| d.total(id))));
    }
    let full = layout.full?;
    if p.out_sec == bald_layout_placement::MERGE_SEC {
        let map = full.sections.merge.get(p.merge_map().index())?;
        let offset = map.map_offset(0).ok()?;
        return Some((map.outsec, offset, size));
    }
    if p.out_sec == bald_layout_placement::EH_FRAME_SEC {
        let mut start = u64::MAX;
        let mut end = 0;
        let frags = &full.synthetic.eh.frags;
        let first = frags.partition_point(|frag| frag.section < id);
        for frag in frags[first..].iter().take_while(|frag| frag.section == id) {
            start = start.min(frag.out_off);
            end = end.max(frag.out_off + full.synthetic.eh.output_len(frag));
        }
        if start != u64::MAX {
            return Some((full.synthetic.eh_sec?, full.synthetic.eh.base + start, end - start));
        }
    }
    None
}

fn address_output(layout: MapLayout<'_, '_>, address: u64) -> Option<OutputSectionId> {
    layout.order.iter().copied().find(|&id| {
        let section = &layout.outsecs[id];
        section.addr <= address && address < section.addr.saturating_add(section.size)
    })
}

struct ExtraSymbol<'a> {
    output: OutputSectionId,
    value: u64,
    size: u64,
    align: u64,
    file: Option<usize>,
    name: &'a [u8],
}
fn extra_symbols<'a>(
    files: &[input::FileRef],
    resolution: &Resolution<'a>,
    layout: MapLayout<'_, '_>,
    lld: bool,
) -> Vec<ExtraSymbol<'a>> {
    let mut commons = rustc_hash::FxHashMap::default();
    for (fi, file) in files.iter().enumerate() {
        for (si, symbol) in file.symbols.iter().enumerate().skip(file.first_global) {
            if symbol.st_shndx == bald_elf_types::SHN_COMMON
                && let Some(&global) = resolution.file_globals[fi].get(si - file.first_global)
            {
                commons.entry(global).or_insert(fi);
            }
        }
    }
    let copies =
        layout.full.and_then(|full| full.dynamic.info.as_deref()).map(|info| &info.metadata.copies[..]).unwrap_or(&[]);
    let copies: rustc_hash::FxHashSet<_> = copies.iter().map(|copy| copy.global.index()).collect();
    resolution
        .globals
        .iter()
        .enumerate()
        .filter_map(|(index, global)| {
            let (size, align, file) = match global.def {
                Definition::Common { size, align, .. } => {
                    (size, align, commons.get(&input::GlobalId::from_usize_unchecked(index)).copied())
                }
                Definition::Dynamic { size, .. } if copies.contains(&index) => (size, 1, None),
                Definition::Section(origin) if lld && canonical_ifunc(files, layout, global) => {
                    (files[origin.file.index()].symbols[origin.sym.index()].st_size, 1, None)
                }
                Definition::Section(_)
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => return None,
            };
            let value = global.value.resolved_value();
            Some(ExtraSymbol { output: address_output(layout, value)?, value, size, align, file, name: global.name() })
        })
        .collect()
}

/// Map names follow the same personality-specific spelling as diagnostics.
fn symbol_name<'n>(name: &'n [u8], demangle: bool, lld: bool) -> std::borrow::Cow<'n, [u8]> {
    if demangle {
        let demangled = if lld { bald_demangle::llvm(name) } else { bald_demangle::gnu(name) };
        if let Some(text) = demangled {
            return std::borrow::Cow::Owned(text.into_bytes());
        }
    }
    std::borrow::Cow::Borrowed(name)
}

fn canonical_ifunc(
    files: &[input::FileRef],
    layout: MapLayout<'_, '_>,
    global: &bald_resolve_types::Global<'_>,
) -> bool {
    let Definition::Section(origin) = global.def else { return false };
    files[origin.file.index()].symbols[origin.sym.index()].sym_type() == bald_elf_types::STT_GNU_IFUNC
        && global.value.resolved_value() != symtab_value(files, layout, global)
}

fn thunks(layout: MapLayout<'_, '_>) -> Vec<(OutputSectionId, u64, u64)> {
    let Some(full) = layout.full else { return Vec::new() };
    let shape = bald_output_synthetic::VeneerLayout::of(full);
    full.relocations
        .veneers
        .iter()
        .filter_map(|veneer| {
            let section = if veneer.section == u32::MAX {
                address_output(layout, veneer.address)?
            } else {
                OutputSectionId::from_u32(veneer.section)
            };
            Some((section, veneer.address, shape.veneer_len(veneer)))
        })
        .collect()
}
