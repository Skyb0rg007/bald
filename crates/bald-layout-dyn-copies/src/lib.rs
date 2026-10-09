//! Space in `.bss` for the data an executable copy-relocates from shared
//! libraries: one slot per distinct source address.

use anyhow::Result;
use rustc_hash::FxHashMap;

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS};
use bald_input_types::GlobalId;
use bald_layout_dyn_select::EffectiveDynamic;
use bald_layout_script_types::OutSecs;
use bald_layout_types::CopyRelocation;
use bald_resolve_types::Resolution;

use bald_layout_dyn_strings::base::dynamic_metadata;

pub fn allocate(
    copies: &mut [CopyRelocation],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    outsecs: &mut OutSecs,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
) -> Result<()> {
    if copies.is_empty() {
        return Ok(());
    }
    let bss = outsecs.get_sec(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    let mut by_source = FxHashMap::default();
    for copy in copies {
        let global_index = copy.global;
        let metadata = dynamic_metadata(global_index, resolution, effective).ok_or_else(|| {
            bald_error::internal(format!(
                "internal error: COPY relocation global {} has no dynamic provider",
                global_index.get()
            ))
        })?;
        let dso = metadata.source.dso().ok_or_else(|| {
            bald_error::internal("internal error: COPY relocation provider is not a shared object")
        })?;
        let source = dsos.get(dso.index()).ok_or_else(|| {
            bald_error::internal("internal error: COPY relocation source DSO is out of range")
        })?;
        let global = resolution
            .globals
            .get(global_index.index())
            .ok_or_else(|| {
                bald_error::internal("internal error: COPY relocation global is out of range")
            })?;
        let source_value = source
            .defs
            .get(global.name)
            .map(|symbol| symbol.value)
            .unwrap_or(0);
        if let Some(&shared_offset) = by_source.get(&(dso, source_value)) {
            copy.address = shared_offset;
            continue;
        }
        let alignment = if metadata.size >= 32 { 32 } else { 16 };
        let section = &mut outsecs.secs[bss.index()];
        section.align = section.align.max(alignment);
        section.size = align_up(section.size, alignment);
        copy.address = section.size;
        section.size += metadata.size;
        by_source.insert((dso, source_value), copy.address);
    }
    Ok(())
}
