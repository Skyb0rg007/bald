//! Sparse-owner proofs of the relative order and alignment of private boundaries.
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_UNINITIALIZED_DATA, align_of_characteristics,
};
use bald_pe_comdat::Comdat;

pub fn output_key(output: u32) -> u128 {
    twox_hash::XxHash3_128::oneshot_with_seed(0x5045_424f_554e_4453, &output.to_le_bytes())
}
pub fn owner_key(owner: u32, output: u32) -> u128 {
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&owner.to_le_bytes());
    bytes[4..].copy_from_slice(&output.to_le_bytes());
    twox_hash::XxHash3_128::oneshot_with_seed(0x5045_424f_574e_4552, &bytes)
}
/// The maximum output alignment is a power of two. Changing a contribution
/// length by a multiple of it preserves every later alignment residue. Prove
/// both native and slotted lengths, because cold and hot owners differ.
/// Exact identities and zero/nonzero transitions also preserve adjacency.
/// `lookup` maps canonical output names; adjacent input subsections share it.
pub fn shape(
    object: &CoffObject<'_>,
    roles: &[Option<Comdat<'_>>],
    output: u32,
    alignment: u32,
    lookup: impl Fn(&[u8]) -> Option<u32>,
) -> u128 {
    shape_selected(object, roles, output, alignment, lookup, |_| true)
}
/// Full-link placement can exclude live, unfolded contributions whose canonical
/// output differs. Discarded and folded contributions still need their raw
/// names, including their effect on same-name section numbering.
pub fn shape_selected(
    object: &CoffObject<'_>,
    roles: &[Option<Comdat<'_>>],
    output: u32,
    alignment: u32,
    lookup: impl Fn(&[u8]) -> Option<u32>,
    include: impl Fn(usize) -> bool,
) -> u128 {
    assert!(alignment.is_power_of_two());
    let mut bytes = Vec::new();
    let mut previous = None;
    let mut ordinals = rustc_hash::FxHashMap::<&[u8], usize>::default();
    for (si, header) in object.sections.iter().enumerate() {
        if !include(si) {
            continue;
        }
        let name = object.section_name_at(si);
        let base = bald_pe_write_plan::canonical(name);
        let mapped = match previous {
            Some((old, mapped)) if old == base => mapped,
            _ => {
                let mapped = lookup(base);
                previous = Some((base, mapped));
                mapped
            }
        };
        if mapped != Some(output) {
            continue;
        }
        // Numbering includes discarded sections with the same input name.
        // Unrelated output contributions need neither an identity nor storage.
        let ordinal = if bald_pe_incr_model::keys::numbered(roles[si]) {
            let next = ordinals.entry(name).or_default();
            let ordinal = *next;
            *next += 1;
            ordinal
        } else {
            0
        };
        if object.is_droppable_section(si) {
            continue;
        }
        let key = bald_pe_incr_model::keys::section_key(object, roles, si, ordinal);
        bald_cache_codec::write_blob(&mut bytes, name);
        bald_cache_codec::write_blob(&mut bytes, &key);
        bytes.extend_from_slice(&align_of_characteristics(header.characteristics).to_le_bytes());
        let flags =
            header.characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_UNINITIALIZED_DATA);
        bytes.extend_from_slice(&flags.to_le_bytes());
        let size = if flags & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            header.size_of_raw_data.max(header.virtual_size)
        } else {
            header.size_of_raw_data
        };
        bytes.push(u8::from(size == 0));
        bytes.extend_from_slice(&(size % alignment).to_le_bytes());
        bytes.extend_from_slice(
            &(bald_pe_write_plan::incremental_slot(object, si) % u64::from(alignment))
                .to_le_bytes(),
        );
        bytes.extend_from_slice(&object.hotpatch_padding.to_le_bytes());
    }
    if bytes.is_empty() {
        0
    } else {
        twox_hash::XxHash3_128::oneshot(&bytes)
    }
}
