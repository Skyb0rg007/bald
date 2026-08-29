use rustc_hash::FxHashMap;

use bald_elf::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS};
use bald_input_types::GlobalId;
use bald_layout_dyn_select::EffectiveDynamic;
use bald_layout_merge_types::align_up;
use bald_layout_script_types::OutSecs;
use bald_layout_types::DynInfo;
use bald_resolve_types::Resolution;

use crate::base::dynamic_metadata;

pub(super) fn allocate(
    info: &mut DynInfo,
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    outsecs: &mut OutSecs,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
) {
    if info.copies.is_empty() {
        return;
    }
    let bss = outsecs.get_sec(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    let mut by_source = FxHashMap::default();
    for index in 0..info.copies.len() {
        let global_index = info.copies[index].global;
        let metadata = dynamic_metadata(global_index.get(), resolution, effective)
            .expect("COPY relocation without a dynamic provider");
        let dso = metadata
            .source
            .dso()
            .expect("COPY relocation without a source DSO");
        let source_value = dsos[dso.index()]
            .defs
            .get(resolution.globals[global_index.index()].name)
            .map(|symbol| symbol.value)
            .unwrap_or(0);
        if let Some(&shared_offset) = by_source.get(&(dso, source_value)) {
            info.copies[index].address = shared_offset;
            continue;
        }
        let alignment = if metadata.size >= 32 { 32 } else { 16 };
        let section = &mut outsecs[bss.index()];
        section.align = section.align.max(alignment);
        section.size = align_up(section.size, alignment);
        info.copies[index].address = section.size;
        section.size += metadata.size;
        by_source.insert((dso, source_value), info.copies[index].address);
    }
}
