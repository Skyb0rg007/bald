//! Stable contribution identities across edits.
use bald_coff::CoffObject;
use rustc_hash::FxHashMap;
/// A section's identity across edits of its object: its name, then its
/// COMDAT leader, its associative parent's identity, or its ordinal among
/// the object's other sections of that name.
pub fn section_keys(
    object: &CoffObject<'_>,
    comdats: &[Option<bald_pe_comdat::Comdat<'_>>],
) -> Vec<Vec<u8>> {
    use bald_pe_comdat::Comdat;
    let mut ordinals: FxHashMap<&[u8], usize> = FxHashMap::default();
    let mut keys: Vec<Vec<u8>> = (0..object.sections.len())
        .map(|si| {
            let name = object.section_name_at(si);
            let mut key = name.to_vec();
            match comdats.get(si).copied().flatten() {
                // Only a COMDAT another object may share is marked one; one
                // with no duplicates is a plain definition by another name.
                Some(Comdat::Leader {
                    key: leader,
                    selection,
                }) => {
                    if selection == bald_coff_types::IMAGE_COMDAT_SELECT_NODUPLICATES {
                        key.extend_from_slice(b"\0u\0");
                    } else {
                        key.extend_from_slice(b"\0c\0");
                    }
                    key.extend_from_slice(leader);
                }
                Some(Comdat::Associative { .. }) => {}
                _ => {
                    let ordinal = ordinals.entry(name).or_default();
                    key.extend_from_slice(format!("\0#{ordinal}").as_bytes());
                    *ordinal += 1;
                }
            }
            key
        })
        .collect();
    for si in 0..keys.len() {
        if let Some(Some(Comdat::Associative { parent })) = comdats.get(si) {
            let parent = keys[parent.index()].clone();
            keys[si].extend_from_slice(b"\0a\0");
            keys[si].extend_from_slice(&parent);
        }
    }
    // A COMDAT's key holds its long leader name: keep a hash of it, with
    // the mark that says it is one.
    for key in &mut keys {
        for mark in [b"\0c\0", b"\0u\0"] {
            if key.windows(3).any(|w| w == mark) {
                let hash = twox_hash::XxHash3_128::oneshot(key).to_le_bytes();
                *key = [mark.as_slice(), &hash].concat();
                break;
            }
        }
    }
    keys
}
