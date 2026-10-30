use bald_input_types::FileRef;
use bald_resolve_types::{Resolution, StrongReference};
pub fn files<'a>(
    files: &[FileRef<'a>],
    resolution: &Resolution<'a>,
) -> rustc_hash::FxHashMap<&'a [u8], usize> {
    let mut map = rustc_hash::FxHashMap::default();
    for (index, o) in files.iter().enumerate() {
        for s in &o.symbols[o.first_global..] {
            if s.is_undef() && s.binding() != bald_elf_types::STB_WEAK {
                let name = o.sym_name(s);
                if resolution
                    .lookup(name)
                    .is_some_and(|g| g.strong_reference() == Some(StrongReference::Forced))
                {
                    map.entry(name).or_insert(index);
                }
            }
        }
    }
    map
}
