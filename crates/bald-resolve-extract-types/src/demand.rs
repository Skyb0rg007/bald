//! First-read facts distinguish plugin references from native ELF references.
use bald_dynamic::DsoSym;

#[derive(Clone, Copy)]
pub enum Kind {
    Reference,
    PluginReference,
    WeakDefinition,
    StrongDefinition,
    Common,
}
const _: [(); 16] = [(); std::mem::size_of::<(usize, Kind)>()];

#[derive(Clone, Default)]
pub struct FirstSeen {
    pub reference: Vec<usize>,
    /// Allocated only when a plugin input actually contributes a reference.
    pub plugin_reference: Vec<usize>,
    pub definition: Vec<usize>,
    pub common: Vec<usize>,
    pub strong_definition: Vec<usize>,
}
impl FirstSeen {
    #[inline]
    pub fn reference(&self, slot: usize, name: &[u8], symbol: &DsoSym<'_>) -> usize {
        let native = self.reference[slot];
        if self.plugin_reference.is_empty() {
            return native;
        }
        let plugin = self.plugin_reference.get(slot).copied().unwrap_or(usize::MAX);
        if plugin >= native {
            return native;
        }
        // GNU's default-version indirect alias copies native reference flags,
        // but not ref_ir_nonweak. Explicit version requests are direct names.
        if symbol.version.is_some() && !name.contains(&b'@') { native } else { plugin }
    }
}

pub fn plugin_references(hits: &mut [(usize, Kind)]) {
    for (_, kind) in hits {
        if matches!(kind, Kind::Reference) {
            *kind = Kind::PluginReference;
        }
    }
}
