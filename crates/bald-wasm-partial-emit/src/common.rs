use bald_wasm_binary::Ref;
use bald_wasm_object::object::Object;
use hashbrown::{HashMap, HashSet};

pub(super) fn custom_comdats(object: &Object<'_>) -> HashSet<usize> {
    object
        .comdats
        .iter()
        .flat_map(|group| &group.entries)
        .filter(|&&(kind, _)| kind == 5)
        .map(|&(_, index)| index as usize)
        .collect()
}

/// Large common sets need one metadata scan. Small sets keep the direct
/// path, and only retained names occupy temporary storage.
pub(super) fn sizes<'a>(
    objects: &[Object<'a>],
    live: &[(usize, &Object<'a>)],
    refs: &[Ref],
) -> Option<HashMap<&'a str, (u64, u32)>> {
    let commons = refs
        .iter()
        .map(|&(oi, si)| &objects[oi].symbols[si])
        .filter(|s| s.common() && s.kind == 1 && !s.undefined());
    if commons.clone().take(9).count() <= 8 {
        return None;
    }
    let mut sizes: HashMap<_, _> = commons.map(|s| (s.name, (s.size, s.alignment))).collect();
    for &(_, object) in live {
        for s in &object.symbols {
            if s.common()
                && let Some((size, alignment)) = sizes.get_mut(s.name)
            {
                *size = (*size).max(s.size);
                *alignment = (*alignment).max(s.alignment);
            }
        }
    }
    Some(sizes)
}
