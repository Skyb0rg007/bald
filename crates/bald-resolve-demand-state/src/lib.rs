pub mod candidates;
pub mod catalog;

use bald_dynamic::DsoSym;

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
    pub fn new(slots: usize) -> Self {
        Self {
            reference: vec![usize::MAX; slots],
            definition: vec![usize::MAX; slots],
            common: vec![usize::MAX; slots],
            strong_definition: vec![usize::MAX; slots],
            ..Self::default()
        }
    }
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

/// Compiler-only helper references become visible at the plugin's trailing
/// library rescan. IR references retain their original input positions.
#[derive(Clone)]
pub struct PluginRescan {
    pub inputs: std::ops::Range<usize>,
    pub boundary: usize,
    pub names: Vec<(u64, usize)>,
    pub original: rustc_hash::FxHashSet<usize>,
}
impl PluginRescan {
    #[inline]
    pub fn bind(&mut self, slots: &rustc_hash::FxHashMap<(u64, usize), usize>) {
        self.original = self.names.iter().filter_map(|name| slots.get(name).copied()).collect();
    }
}
