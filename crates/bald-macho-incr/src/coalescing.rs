//! References that require dyld lookup cannot be patched as local relocations.
use crate::patch::PatchRequest;
use bald_macho_core::{Arch, ImportRef, import_ref_kind};
use bald_macho_ids::{AtomId, InputSymbolId};
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::StateView;
use bald_macho_types::{ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_UNSIGNED};
use rustc_hash::FxHashSet;

pub(crate) fn check(
    request: &PatchRequest<'_, '_, '_>,
    image: &OutputImage,
    state: &StateView<'_>,
    mini: &Mini,
    trie: &[u8],
    old_trie: &[u8],
) -> Result<(), String> {
    let flags = u32::from_le_bytes(image.head[24..28].try_into().unwrap_or_default());
    let dylib_like = request.symbols.header_symbol != b"__mh_execute_header";
    let flat = dylib_like && flags & 0x80 == 0;
    if !flat && (flags & 0x8000 == 0 || (!dylib_like && !state.has_weak_dylib_exports)) {
        return Ok(());
    }
    let existing_got: FxHashSet<_> = if flat || flags & 0x10000 != 0 {
        state.local_got().map(|(name, _)| name.as_bytes()).collect()
    } else {
        FxHashSet::default()
    };
    let mut weak = FxHashSet::default();
    for (oi, object) in mini.objects.iter().enumerate() {
        for (si, section) in object.sections.iter().enumerate() {
            if mini
                .placements
                .get(AtomId::from_indices_unchecked(oi, si))
                .is_none()
                || matches!(section.segname.as_str(), "__DWARF" | "__LD")
                || section.sectname == "__eh_frame"
            {
                continue;
            }
            for r in &section.relocs {
                if !r.is_extern()
                    || !(import_ref_kind(Arch::Arm64, r.r_type()).is_some()
                        || matches!(
                            r.r_type(),
                            ARM64_RELOC_UNSIGNED | ARM64_RELOC_AUTHENTICATED_POINTER
                        ))
                {
                    continue;
                }
                let name = mini.object_names.get(InputSymbolId::from_indices_unchecked(
                    oi,
                    r.symbolnum() as usize,
                ));
                let name = mini.names.get(name);
                let Some(export_flags) = bald_macho_incr_exports::flags(trie, name)? else {
                    continue;
                };
                if matches!(
                    import_ref_kind(Arch::Arm64, r.r_type()),
                    Some(ImportRef::Got)
                ) && existing_got.contains(name)
                    && bald_macho_incr_exports::flags(old_trie, name)? == Some(export_flags)
                {
                    continue;
                }
                if flat {
                    return Err("changed references need flat-namespace dyld lookup".into());
                }
                if export_flags & 4 != 0 {
                    weak.insert(name.to_vec());
                }
            }
        }
    }
    if !dylib_like && !weak.is_empty() {
        let dependencies =
            bald_macho_incr_imports::weak_exports(request.context, image, &request.dylibs)?;
        weak.retain(|name| dependencies.contains(name));
    }
    if weak.is_empty() {
        Ok(())
    } else {
        Err("changed references need weak dyld coalescing".into())
    }
}
