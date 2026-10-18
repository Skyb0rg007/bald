//! Stable contribution identities across edits.
use bald_coff::CoffObject;
use bald_pe_comdat::Comdat;
use rustc_hash::FxHashMap;

/// Plain and discarded contributions are numbered among equal section names.
pub fn numbered(role: Option<Comdat<'_>>) -> bool {
    !matches!(
        role,
        Some(Comdat::Leader { .. } | Comdat::Associative { .. })
    )
}
fn base_key(
    object: &CoffObject<'_>,
    role: Option<Comdat<'_>>,
    si: usize,
    ordinal: usize,
) -> Vec<u8> {
    let name = object.section_name_at(si);
    let mut key = name.to_vec();
    match role {
        Some(Comdat::Leader {
            key: leader,
            selection,
        }) => {
            key.extend_from_slice(
                if selection == bald_coff_types::IMAGE_COMDAT_SELECT_NODUPLICATES {
                    b"\0u\0"
                } else {
                    b"\0c\0"
                },
            );
            key.extend_from_slice(leader);
        }
        Some(Comdat::Associative { .. }) => {}
        _ => key.extend_from_slice(format!("\0#{ordinal}").as_bytes()),
    }
    key
}
fn compact(key: &mut Vec<u8>) {
    for mark in [b"\0c\0", b"\0u\0"] {
        if key.windows(3).any(|w| w == mark) {
            let hash = twox_hash::XxHash3_128::oneshot(key).to_le_bytes();
            *key = [mark.as_slice(), &hash].concat();
            break;
        }
    }
}

/// A section's stable name/ordinal or COMDAT/associative identity.
pub fn section_keys(object: &CoffObject<'_>, comdats: &[Option<Comdat<'_>>]) -> Vec<Vec<u8>> {
    let mut ordinals: FxHashMap<&[u8], usize> = FxHashMap::default();
    let mut keys: Vec<_> = (0..object.sections.len())
        .map(|si| {
            let role = comdats.get(si).copied().flatten();
            let ordinal = if numbered(role) {
                let next = ordinals.entry(object.section_name_at(si)).or_default();
                let value = *next;
                *next += 1;
                value
            } else {
                0
            };
            base_key(object, role, si, ordinal)
        })
        .collect();
    for si in 0..keys.len() {
        if let Some(Some(Comdat::Associative { parent })) = comdats.get(si) {
            let parent = keys[parent.index()].clone();
            keys[si].extend_from_slice(b"\0a\0");
            keys[si].extend_from_slice(&parent);
        }
    }
    for key in &mut keys {
        compact(key);
    }
    keys
}

/// Build one identity without allocating keys for unrelated contributions.
/// `ordinal` counts preceding numbered sections with this same input name.
pub fn section_key(
    object: &CoffObject<'_>,
    comdats: &[Option<Comdat<'_>>],
    si: usize,
    ordinal: usize,
) -> Vec<u8> {
    fn expanded(
        object: &CoffObject<'_>,
        roles: &[Option<Comdat<'_>>],
        si: usize,
        ordinal: usize,
    ) -> Vec<u8> {
        let role = roles.get(si).copied().flatten();
        let mut key = base_key(object, role, si, ordinal);
        if let Some(Comdat::Associative { parent }) = role {
            let parent = parent.index();
            let prole = roles.get(parent).copied().flatten();
            let ordinal = if numbered(prole) {
                (0..parent)
                    .filter(|&i| {
                        numbered(roles.get(i).copied().flatten())
                            && object.section_name_at(i) == object.section_name_at(parent)
                    })
                    .count()
            } else {
                0
            };
            // Preserve the canonical pass's input-order expansion: later
            // associative parents still have their unexpanded base key.
            let parent = if parent < si {
                expanded(object, roles, parent, ordinal)
            } else {
                base_key(object, prole, parent, ordinal)
            };
            key.extend_from_slice(b"\0a\0");
            key.extend_from_slice(&parent);
        }
        key
    }
    let mut key = expanded(object, comdats, si, ordinal);
    compact(&mut key);
    key
}
