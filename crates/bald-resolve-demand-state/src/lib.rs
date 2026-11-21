pub mod candidates;
pub mod catalog;
pub mod definers;
pub mod hits;

use bald_dso_definitions::DsoSym;

#[derive(Clone, Default)]
pub struct FirstSeen {
    pub reference: Vec<usize>,
    /// Allocated only when a plugin input actually contributes a reference.
    pub plugin_reference: Vec<usize>,
    /// Sorted (slot, arrival) pairs of native weak referrers.
    pub weak_reference: Vec<(usize, usize)>,
    /// Dependency queries preserve flags from IR read before this library.
    pub retain_ir_dependencies: bool,
    pub definition: Vec<usize>,
    pub common: Vec<usize>,
    pub strong_definition: Vec<usize>,
    /// Loaded strong IR providers settle dependency-only IR demand before codegen.
    pub plugin_definition: rustc_hash::FxHashSet<usize>,
}
/// For queries over the inputs `seen` covers, or fewer: per library (the
/// catalog `slots` of its definitions), whether none can keep it (see
/// [`FirstSeen::unreferenced`]), and the positions of the definitions `seen`
/// finds referenced or COMMON, the only ones such a query can find demanded.
pub fn focus(seen: &FirstSeen, slots: &[Vec<usize>], shared: &[bool]) -> (Vec<bool>, Vec<Vec<u32>>) {
    let used = |slot: usize| seen.reference[slot] != usize::MAX || seen.common[slot] != usize::MAX;
    let never = slots.iter().map(|slots| seen.unreferenced(slots, shared)).collect();
    let focus = (slots.iter())
        .map(|slots| (slots.iter().enumerate()).filter(|&(_, &slot)| used(slot)).map(|(at, _)| at as u32).collect())
        .collect();
    (never, focus)
}
impl FirstSeen {
    /// Whether no input `self` scanned references a library's definitions
    /// (their `slots`) or holds them as COMMON, and no library references
    /// them strongly (`shared`): no query over those inputs keeps it.
    pub(crate) fn unreferenced(&self, slots: &[usize], shared: &[bool]) -> bool {
        self.plugin_reference.is_empty()
            && (slots.iter())
                .all(|&slot| self.reference[slot] == usize::MAX && self.common[slot] == usize::MAX && !shared[slot])
    }
    pub fn new(slots: usize) -> Self {
        Self {
            reference: vec![usize::MAX; slots],
            definition: vec![usize::MAX; slots],
            common: vec![usize::MAX; slots],
            strong_definition: vec![usize::MAX; slots],
            ..Self::default()
        }
    }
    /// Only an empty-span pre-codegen replay proves these are first-pass definitions.
    /// Actual generated spans can publish later archive loads at earlier coordinates.
    pub fn settled_before_plugin(&self, slot: Option<usize>, policy: Option<&PluginRescan>) -> bool {
        policy.is_some_and(|policy| {
            policy.inputs.is_empty() && slot.is_some_and(|slot| self.definition[slot] < policy.boundary)
        })
    }
    /// A command root supplies the regular flag copied to its default-version alias.
    pub fn root_ir_reference(&mut self, slot: usize, library: usize) {
        if let Some(&at) = self.plugin_reference.get(slot)
            && at < library
            && self.definition[slot] >= library
            && !self.replaced_ir(slot, library, library)
        {
            self.reference[slot] = self.reference[slot].min(at);
        }
    }
    pub fn forget_inputs(&mut self) {
        self.reference.fill(usize::MAX);
        self.definition.fill(usize::MAX);
        self.common.fill(usize::MAX);
        self.strong_definition.fill(usize::MAX);
        self.plugin_reference.clear();
        self.weak_reference.clear();
        self.plugin_definition.clear();
    }
    #[inline]
    pub fn reference(&self, slot: usize, name: &[u8], symbol: &DsoSym<'_>) -> usize {
        self.reference_at(slot, name, symbol, usize::MAX, usize::MAX)
    }
    #[inline]
    pub fn reference_at(
        &self,
        slot: usize,
        name: &[u8],
        symbol: &DsoSym<'_>,
        library: usize,
        boundary: usize,
    ) -> usize {
        let native = self.reference[slot];
        if self.plugin_reference.is_empty() {
            return native;
        }
        let plugin = self.plugin_reference.get(slot).copied().unwrap_or(usize::MAX);
        if plugin >= native {
            return native;
        }
        // GNU's default-version indirect alias copies native reference
        // flags, but not ref_ir_nonweak. Explicit version names are direct.
        if symbol.version.is_some() && !name.contains(&b'@') {
            return native;
        }
        if self.retain_ir_dependencies && plugin < library && !self.plugin_definition.contains(&slot) {
            return plugin;
        }
        if self.weak_reference.is_empty() {
            return plugin;
        }
        let boundary = if plugin < library { library } else { boundary };
        let weak = self.weak_reference.partition_point(|&(other, at)| (other, at) <= (slot, plugin));
        if self.weak_reference.get(weak).is_some_and(|&(other, at)| other == slot && at < boundary) {
            native
        } else {
            plugin
        }
    }
    /// A later native weak reference replaced the original nonweak IR flag
    /// before this library's relevant input/group boundary.
    pub fn replaced_ir(&self, slot: usize, library: usize, boundary: usize) -> bool {
        let plugin = self.plugin_reference.get(slot).copied().unwrap_or(usize::MAX);
        if plugin >= self.reference[slot] {
            return false;
        }
        let boundary = if plugin < library { library } else { boundary };
        let weak = self.weak_reference.partition_point(|&(other, at)| (other, at) <= (slot, plugin));
        self.weak_reference.get(weak).is_some_and(|&(other, at)| other == slot && at < boundary)
    }
    pub fn order_weak_references(&mut self) {
        self.weak_reference.sort_unstable();
        self.weak_reference.dedup();
    }
    pub fn weak_replaced_ir(&self) -> bool {
        self.weak_reference.iter().any(|&(slot, weak)| {
            self.plugin_reference.get(slot).is_some_and(|&ir| ir < weak && ir < self.reference[slot])
        })
    }
    pub fn plugin_reference_slot(&mut self, slot: usize, generated: bool) -> &mut usize {
        if generated {
            return &mut self.reference[slot];
        }
        if self.plugin_reference.is_empty() {
            self.plugin_reference.resize(self.reference.len(), usize::MAX);
        }
        &mut self.plugin_reference[slot]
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
