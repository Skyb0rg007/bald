/// Where the live regular inputs first reference (strongly) and first
/// define each name of interest.
#[derive(Clone)]
pub struct FirstSeen {
    pub reference: Vec<usize>,
    pub definition: Vec<usize>,
    pub common: Vec<usize>,
    pub strong_definition: Vec<usize>,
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
