//! Personality-specific ELF link maps, built only when requested.
mod gnu;
mod lld;
use bald_input_types as input;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement};
use bald_resolve_types::{Definition, Resolution};

#[derive(Clone, Copy)]
pub struct MapLayout<'a, 'link> {
    pub order: &'a [OutputSectionId],
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    pub deletions: Option<&'a Deletions>,
    pub regions: &'a [bald_layout_script_types::MemoryRegionUsage],
    pub script: Option<&'a bald_script_sections::Sections>,
}

pub fn render_map(files: &[input::FileRef], resolution: &Resolution, layout: MapLayout<'_, '_>, lld: bool) -> Vec<u8> {
    if lld { lld::render(files, resolution, layout) } else { gnu::render(files, resolution, layout) }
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
