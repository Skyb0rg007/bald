//! Preserve dyld coalescing metadata when incremental imports change.
use crate::{
    classic::{decode_binds, decode_weak_binds},
    relocate::Fixup,
};
use bald_macho_dyld::WeakBind;
use bald_macho_ids::OutputSegmentId;
use bald_macho_incr_image::{image::OutputImage, overlay::Overlay, ranges::Ranges};
use rustc_hash::FxHashSet;

pub fn restream(
    image: &OutputImage,
    old: &[u8],
    normal_bind: &[u8],
    old_atoms: &[(u64, u64)],
    freed: &[(u64, u64)],
    fixups: &[(u64, Fixup)],
    weak_imports: &FxHashSet<Vec<u8>>,
) -> Result<(Vec<u8>, bool), String> {
    if old.is_empty() && weak_imports.is_empty() {
        return Ok((Vec::new(), false));
    }
    let (old, definitions) = decode_weak_binds(old).ok_or("the weak-bind stream is unreadable")?;
    // Imported weak pointers occur in both streams; local coalescing sites
    // have no normal bind and retain the predecessor's atom-range proof.
    let imported: FxHashSet<_> = if old.is_empty() {
        FxHashSet::default()
    } else {
        decode_binds(normal_bind)
            .ok_or("the bind stream is unreadable")?
            .into_iter()
            .map(|bind| (bind.seg, bind.seg_off))
            .collect()
    };
    let old_atoms = Ranges::new(old_atoms);
    let freed = Ranges::new(freed);
    let mut binds = Vec::with_capacity(old.len());
    for bind in old {
        let at = image
            .segments
            .get(bind.seg.index())
            .ok_or("a weak pointer names an unknown segment")?
            .vmaddr
            + bind.seg_off;
        let imported = imported.contains(&(bind.seg, bind.seg_off));
        if !imported && old_atoms.contains(at) {
            return Err("a changed object's old pointer is weak-bound".into());
        }
        if imported && freed.contains(at) {
            continue;
        }
        binds.push(WeakBind {
            seg: bind.seg,
            seg_off: bind.seg_off,
            name: bind.name,
            addend: bind.addend,
            auth: bind.auth,
        });
    }
    for (at, fixup) in fixups {
        let Fixup::Bind {
            name, addend, auth, ..
        } = fixup
        else {
            continue;
        };
        if !weak_imports.contains(name) {
            continue;
        }
        let (index, segment) = image
            .segments
            .iter()
            .enumerate()
            .find(|(_, segment)| *at >= segment.vmaddr && *at < segment.vmaddr + segment.vmsize)
            .ok_or("a weak pointer lies outside every segment")?;
        binds.push(WeakBind {
            seg: OutputSegmentId::from_usize_unchecked(index),
            seg_off: at - segment.vmaddr,
            name: name.clone(),
            addend: *addend,
            auth: *auth,
        });
    }
    let binds_to_weak = !binds.is_empty();
    let definitions: Vec<_> = definitions.iter().map(Vec::as_slice).collect();
    let bytes = bald_macho_dyld::encode_weak_bind(binds, &definitions)
        .map_err(|error| error.to_string())?;
    Ok((bytes, binds_to_weak))
}

pub fn mark_header(
    image: &OutputImage,
    overlay: &mut Overlay<'_, '_>,
    needed: bool,
) -> Result<(), String> {
    let mut flags = u32::from_le_bytes(image.head[24..28].try_into().unwrap());
    flags = (flags & !0x10000) | if needed { 0x10000 } else { 0 };
    overlay
        .write(24, &flags.to_le_bytes())
        .ok_or_else(|| "the weak-binding header cannot be updated".into())
}
