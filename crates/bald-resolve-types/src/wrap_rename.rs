use crate::WrapRenames;
use rustc_hash::FxHashMap;

/// Build the undefined-reference renames implied by --wrap. Both archive
/// extraction and final resolution must use this exact mapping.
pub fn build_wrap_rename<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    wrap: &[String],
) -> WrapRenames<'link> {
    build_wrap_rename_mode(storage, wrap, false)
}

pub fn build_wrap_rename_mode<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    wrap: &[String],
    lld: bool,
) -> WrapRenames<'link> {
    let mut rename = FxHashMap::default();
    for w in wrap {
        let orig: &'link [u8] = storage.retain(w.clone().into_bytes());
        let wrapped: &'link [u8] = storage.retain(format!("__wrap_{w}").into_bytes());
        let real: &'link [u8] = storage.retain(format!("__real_{w}").into_bytes());
        rename.insert(orig, wrapped);
        if lld {
            rename.insert(real, orig);
        } else {
            rename.entry(real).or_insert(orig);
        }
    }
    let (lengths, max_len) = rename.keys().fold((0u64, 0usize), |(bits, max), name| {
        (bits | (1 << (name.len() % 64)), max.max(name.len()))
    });
    WrapRenames {
        names: rename,
        lengths,
        max_len,
    }
}
