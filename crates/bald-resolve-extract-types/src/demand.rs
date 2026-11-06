//! First-read facts distinguish plugin references from native ELF references.

#[derive(Clone, Copy)]
pub enum Kind {
    Reference,
    PluginReference,
    WeakDefinition,
    StrongDefinition,
    Common,
}
const _: [(); 16] = [(); std::mem::size_of::<(usize, Kind)>()];

pub fn plugin_references(hits: &mut [(usize, Kind)]) {
    for (_, kind) in hits {
        if matches!(kind, Kind::Reference) {
            *kind = Kind::PluginReference;
        }
    }
}
