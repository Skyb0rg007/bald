//! GNU --as-needed retention with cached first-read facts and DT_NEEDED-aware DSO references.
use bald_dynamic::{DsoRef, DsoRefKind, SharedObject};
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym, ObjectFile};
use bald_resolve_demand_preparation as preparation;
use bald_resolve_demand_state::candidates::{Candidates, Referrers};
use bald_resolve_demand_state::catalog::Names;
use bald_resolve_demand_state::hits::HitCache;
use bald_resolve_demand_state::{FirstSeen, PluginRescan};
use bald_resolve_extract_types::demand::{Kind as DemandKind, group_limit, plugin_references, settled_shared};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::LazyTable;
use bald_resolve_types::name_confirm;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::Arc;
/// Whether ascending `libraries` are needed given the inputs `live` now.
pub fn as_needed_libraries_demanded<'link, T: ExtractionInput<'link>>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    libraries: &[usize],
    live: &[bool],
    cache: &mut Option<DemandScan>,
) -> Vec<bool> {
    let mut demand = Demand::new(name_hash_keys, files, live, cache, true);
    demand.evaluate(libraries, Some(cache));
    if let Some(scan) = cache {
        scan.kept = demand.known.iter().filter(|&(_, &kept)| kept).map(|(&library, _)| library).collect();
    }
    libraries.iter().map(|library| demand.known.get(library).copied().unwrap_or(true)).collect()
}
pub fn as_needed_libraries_demanded_at_read<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    library: usize,
    live: &[bool],
    cache: &mut Option<DemandScan>,
) -> bool {
    at_read_with_kept(keys, files, library, live, cache, &[])
}
/// Query a batch at its original first read, expanding missing catalog names once.
pub fn first_read_libraries<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    libraries: &[usize],
    live: &[bool],
    cache: &mut Option<DemandScan>,
) -> Vec<bool> {
    let mut demand = Demand::new(keys, files, live, cache, false);
    demand.evaluate(libraries, Some(cache));
    libraries.iter().map(|library| demand.known.get(library).copied().unwrap_or(false)).collect()
}
/// Reuse prior first-read proofs in a live input set without COMMON symbols. Publish them only on explicit queries; hidden, current and future inputs are ignored.
pub fn at_read_with_kept<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    library: usize,
    live: &[bool],
    cache: &mut Option<DemandScan>,
    kept: &[usize],
) -> bool {
    let mut demand = Demand::new(keys, files, live, cache, false);
    demand.prior_kept = (!kept.is_empty()).then_some((library, kept));
    demand.evaluate(&[library], Some(cache));
    demand.known.get(&library).copied().unwrap_or(false)
}
/// Reconsider one conditional DSO at a specific chronological group visit.
pub fn at_group_read<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    library: usize,
    live: &[bool],
    cache: &mut Option<DemandScan>,
) -> bool {
    let mut demand = Demand::new(keys, files, live, cache, files[library].group_event_pass() != 0);
    for (index, file) in files.iter().enumerate() {
        if index != library && file.group_input_kept() && matches!(file.extraction_view(), ExtractionView::Dso(_)) {
            demand.known.insert(index, true);
        }
    }
    demand.evaluate(&[library], Some(cache));
    demand.known.get(&library).copied().unwrap_or(false)
}
#[derive(Clone)]
struct Interest {
    names: Arc<Names>,
    renames: FxHashMap<(u64, usize), (u64, usize)>,
    /// Each input's matches against these names and renames.
    hits: Arc<HitCache<(usize, DemandKind)>>,
}
impl Interest {
    fn new(keys: &NameHashKeys, dsos: &[&SharedObject<'_>], weak: bool) -> (Self, Vec<Vec<usize>>) {
        let total: usize = dsos.iter().map(|dso| dso.defs.len()).sum();
        let largest = dsos.iter().map(|dso| dso.defs.len()).max().unwrap_or(0);
        let parallel = preparation::selected(total, largest);
        let mut names = Names::new(total, largest, weak);
        let by_library = if parallel {
            preparation::hashes(keys, dsos)
                .into_iter()
                .map(|hashes| hashes.into_iter().map(|(hash, len)| names.insert(hash, len)).collect())
                .collect()
        } else {
            dsos.iter()
                .map(|dso| dso.defs.keys().map(|name| names.insert(name_confirm(keys, name), name.len())).collect())
                .collect()
        };
        (Self { names: Arc::new(names), renames: FxHashMap::default(), hits: Arc::default() }, by_library)
    }
}
/// Cached --as-needed names and facts; later queries scan only new live inputs.
#[derive(Clone)]
pub struct DemandScan {
    asked: Vec<usize>,
    libraries: Arc<Vec<usize>>,
    interest: Interest,
    slots: Arc<Vec<Vec<usize>>>,
    seen: Arc<FirstSeen>,
    scanned: Vec<bool>,
    arrivals: Vec<(usize, usize)>,
    kept: Vec<usize>,
    plugin_rescan: Option<Arc<PluginRescan>>,
    /// The strong-referrer index, with the input count and DSOs it covers.
    referrers: Option<Arc<Referrers>>,
    /// Which libraries define each name a query has asked about.
    definers: Arc<bald_resolve_demand_state::definers::Definers>,
    /// While queries see only inputs some superset scan saw: per library,
    /// the positions of the definitions that scan found referenced or COMMON.
    focus: Option<Arc<Vec<Vec<u32>>>>,
}
pub struct DemandCatalog {
    scan: DemandScan,
}
impl DemandCatalog {
    pub fn kept(&self) -> &[usize] {
        &self.scan.kept
    }
    /// Only modeled GNU rescans need an initial retention query; symbol facts stay cached.
    pub fn initial_retention<'link, T: ExtractionInput<'link>>(
        self,
        keys: &NameHashKeys,
        files: &[T],
        live: &[bool],
    ) -> Self {
        let libraries = self.scan.libraries.clone();
        let mut scan = Some(self.scan);
        as_needed_libraries_demanded(keys, files, &libraries, live, &mut scan);
        Self { scan: scan.unwrap() }
    }
    /// Reindex unchanged DSOs after removing regular inputs; reject removals or reordered libraries.
    pub fn remapped(mut self, positions: &[Option<usize>]) -> Option<Self> {
        let libraries: Option<Vec<_>> =
            self.scan.libraries.iter().map(|&i| positions.get(i).copied().flatten()).collect();
        let libraries = libraries?;
        if libraries.windows(2).any(|pair| pair[0] >= pair[1]) {
            return None;
        }
        self.scan.kept = self.scan.kept.iter().filter_map(|&i| positions.get(i).copied().flatten()).collect();
        self.scan.libraries = Arc::new(libraries);
        Some(self)
    }
    /// Begin a fresh query using the same link keys and unchanged DSO definition order.
    pub fn fresh_scan<'link, T: ExtractionInput<'link>>(self, files: &[T]) -> Option<DemandScan> {
        let scan = self.scan;
        for (&library, slots) in scan.libraries.iter().zip(scan.slots.iter()) {
            if !matches!(files.get(library).map(ExtractionInput::extraction_view),
                Some(ExtractionView::Dso(dso)) if dso.defs.len() == slots.len())
            {
                return None;
            }
        }
        let limit = group_limit(files, *scan.libraries.last()?);
        Some(DemandScan::empty(scan.interest, scan.slots, scan.libraries, limit))
    }
}
impl DemandScan {
    /// Configure original wrapped IR references before recording first-read facts.
    pub fn with_renames(cache: &mut Option<Self>, keys: &NameHashKeys, renames: &bald_resolve_types::WrapRenames<'_>) {
        if renames.is_empty() {
            return;
        }
        let scan = cache.get_or_insert_with(|| {
            let (interest, slots) = Interest::new(keys, &[], true);
            Self::empty(interest, Arc::new(slots), Arc::new(Vec::new()), 0)
        });
        scan.interest.renames = renames
            .iter()
            .map(|(from, to)| ((name_confirm(keys, from), from.len()), (name_confirm(keys, to), to.len())))
            .collect();
        scan.interest.hits = Arc::default();
    }
    pub fn omit_ir_reference(&mut self, keys: &NameHashKeys, name: &[u8]) {
        if let Some(slot) = self.interest.names.find(name_confirm(keys, name), name.len())
            && let Some(at) = Arc::make_mut(&mut self.seen).plugin_reference.get_mut(slot)
        {
            *at = usize::MAX;
        }
    }
    pub fn script_events(&mut self, keys: &NameHashKeys, events: &[(&[u8], usize, bool)]) {
        self.kept.retain(|library| !events.iter().any(|&(_, at, defined)| defined && at <= *library));
        for &(name, at, defined) in events {
            if let Some(slot) = self.interest.names.find(name_confirm(keys, name), name.len()) {
                let seen = Arc::make_mut(&mut self.seen);
                let position = if defined { &mut seen.definition[slot] } else { &mut seen.reference[slot] };
                *position = (*position).min(if defined { at.saturating_sub(1) } else { at });
            }
        }
    }
    pub fn root_ir_reference(&mut self, keys: &NameHashKeys, name: &[u8], library: usize) {
        if let Some(slot) = self.interest.names.find(name_confirm(keys, name), name.len()) {
            Arc::make_mut(&mut self.seen).root_ir_reference(slot, library);
        }
    }
    pub fn retain_ir_dependencies(&mut self) -> bool {
        if self.seen.retain_ir_dependencies || !self.seen.weak_replaced_ir() {
            return false;
        }
        Arc::make_mut(&mut self.seen).retain_ir_dependencies = true;
        true
    }
    pub fn replaced_ir(&self, keys: &NameHashKeys, (name, library, end): (&[u8], usize, usize)) -> bool {
        self.interest
            .names
            .find(name_confirm(keys, name), name.len())
            .is_some_and(|slot| self.seen.replaced_ir(slot, library, end))
    }
    pub fn catalog(&self) -> DemandCatalog {
        self.clone().into_catalog()
    }
    pub fn into_catalog(self) -> DemandCatalog {
        DemandCatalog { scan: self }
    }
    #[cold]
    pub fn for_group_libraries<'link, T: ExtractionInput<'link>>(
        keys: &NameHashKeys,
        files: &[T],
        live: &[bool],
        cache: &mut Option<Self>,
    ) -> Box<Option<Self>> {
        let demand = Demand::new(keys, files, live, &None, false);
        let libraries: Vec<_> =
            demand.shared.iter().filter_map(|&i| demand.dso(i).filter(|d| d.as_needed).map(|dso| (i, dso))).collect();
        let scan = cache.get_or_insert_with(|| Self::new(&demand, Vec::new(), &[], FxHashMap::default(), None));
        let total = libraries.iter().map(|(_, dso)| dso.defs.len()).sum::<usize>();
        let largest = libraries.iter().map(|(_, dso)| dso.defs.len()).max().unwrap_or(0);
        let bits = (total * 16).next_power_of_two().max(64);
        scan.interest.hits = Arc::default();
        let names = Arc::make_mut(&mut scan.interest.names);
        names.track_weak |= demand.track_weak;
        names.slots.reserve(largest.saturating_sub(names.slots.len()));
        names.resize_bloom(bits);
        let mut old = Arc::unwrap_or_clone(std::mem::take(&mut scan.libraries)).into_iter().peekable();
        let mut old_slots = Arc::unwrap_or_clone(std::mem::take(&mut scan.slots)).into_iter();
        scan.libraries = Arc::new(libraries.iter().map(|&(library, _)| library).collect());
        scan.slots = Arc::new(
            libraries
                .into_iter()
                .map(|(library, dso)| {
                    if old.next_if_eq(&library).is_some() {
                        old_slots.next().unwrap()
                    } else {
                        dso.defs.keys().map(|name| names.insert(name_confirm(keys, name), name.len())).collect()
                    }
                })
                .collect(),
        );
        debug_assert!(old.next().is_none());
        let count = names.slots.len();
        scan.seen = Arc::new(FirstSeen::new(count));
        scan.scanned.resize(group_limit(files, *scan.libraries.last().unwrap_or(&0)), false);
        let mut group = scan.restarted_with(scan.seen.clone());
        group.asked.clone_from(&group.libraries);
        group.plugin_rescan = None;
        Box::new(Some(group))
    }
    /// Until [`Self::unfocus`], queries see only some of `live`: see
    /// [`bald_resolve_demand_state::focus`]. Per input: whether it is a
    /// library no such query can keep.
    pub fn focus_on<'link, T: ExtractionInput<'link>>(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        live: &[bool],
    ) -> Vec<bool> {
        self.focus = None;
        let mut never = vec![false; files.len()];
        let plain = self.plugin_rescan.is_none() && self.interest.renames.is_empty();
        let Some(referrers) = self.referrers.clone().filter(|index| plain && index.files == files.len()) else {
            return never;
        };
        let mut probe = Some(self.clone());
        let demand = Demand::new(keys, files, live, &probe, false);
        let Some(probe) = probe.as_mut() else { return never };
        probe.prepare_group_query(live);
        probe.update(&demand);
        if !probe.seen.plugin_reference.is_empty() {
            return never;
        }
        let names = &self.interest.names;
        let shared =
            referrers.referenced_slots(names.slots.len(), |name| names.find(name_confirm(keys, name), name.len()));
        let (never_at, focus) = bald_resolve_demand_state::focus(&probe.seen, &self.slots, &shared);
        for (&library, never_at) in self.libraries.iter().zip(never_at) {
            never[library] = never_at;
        }
        self.focus = Some(Arc::new(focus));
        never
    }
    pub fn unfocus(&mut self) {
        self.focus = None;
    }
    pub fn prepare_group_query(&mut self, live: &[bool]) {
        self.kept.clear();
        if !self.scanned.iter().zip(live).any(|(&scanned, &live)| scanned && !live) {
            return;
        }
        Arc::make_mut(&mut self.seen).forget_inputs();
        self.scanned.fill(false);
    }
    pub fn after_loads(&self, loads: &[(usize, usize)]) -> Self {
        let mut scan = self.restarted();
        scan.interest.renames = self.interest.renames.clone();
        scan.arrivals = loads.to_vec();
        scan.arrivals.sort_unstable_by_key(|load| load.0);
        scan
    }
    pub fn plugin_rescan(
        &mut self,
        keys: &NameHashKeys,
        inputs: std::ops::Range<usize>,
        references: &[String],
        boundary: usize,
    ) {
        self.scanned.resize(boundary, false);
        let names = references
            .iter()
            .map(|name| {
                let raw = (name_confirm(keys, name.as_bytes()), name.len());
                self.interest.renames.get(&raw).copied().unwrap_or(raw)
            })
            .collect();
        let mut policy = PluginRescan { inputs, boundary, names, original: FxHashSet::default() };
        policy.bind(&self.interest.names.slots);
        self.plugin_rescan = Some(Arc::new(policy));
    }
    pub fn force_archive_roots<'link, T: ExtractionInput<'link>>(
        scan: &mut Option<Self>,
        files: &[T],
        undefined: &[bald_script_name::Name],
        forced: &[bald_script_name::Name],
        (keys, lazy): (&NameHashKeys, &LazyTable),
    ) {
        if undefined.is_empty() && forced.is_empty() {
            return;
        }
        let Some(scan) = scan else {
            return;
        };
        for (index, file) in files.iter().enumerate() {
            if let ExtractionView::Dso(dso) = file.extraction_view()
                && dso.archive_mode.is_some()
                && !scan.kept.contains(&index)
                && scan.asked.binary_search(&index).is_ok()
            {
                let Some(position) = scan.position(index) else {
                    continue;
                };
                let rooted = dso
                    .defs
                    .keys()
                    .zip(&scan.slots[position])
                    .any(|(&name, &slot)| {
                        scan.seen.definition[slot] >= index
                            && undefined
                                .iter()
                                .chain(forced)
                                .any(|root| root.as_bytes() == name)
                            && lazy
                                .entry_by_name(keys, name)
                                .is_none_or(|entry| entry.as_match(lazy).member.index() >= index)
                            && !files[..index].iter().enumerate().any(|(prior, file)| {
                                matches!(file.extraction_view(), ExtractionView::Dso(other)
                                    if (!other.as_needed || scan.kept.contains(&prior)) && other.defs.contains_key(name))
                            })
                    });
                if rooted {
                    scan.kept.push(index);
                }
            }
        }
    }
    fn new<'a, 'link: 'a, T: ExtractionInput<'link>>(
        demand: &Demand<'a, T>,
        libraries: Vec<usize>,
        dsos: &[&SharedObject<'link>],
        renames: FxHashMap<(u64, usize), (u64, usize)>,
        plugin_rescan: Option<Arc<PluginRescan>>,
    ) -> Self {
        let (mut interest, slots) = Interest::new(demand.name_hash_keys, dsos, demand.track_weak);
        interest.renames = renames;
        let limit = group_limit(demand.files, libraries.last().copied().unwrap_or(0))
            .max(plugin_rescan.as_ref().map_or(0, |policy| policy.boundary));
        let mut scan = Self::empty(interest, Arc::new(slots), Arc::new(libraries), limit);
        scan.plugin_rescan = plugin_rescan;
        if let Some(policy) = &mut scan.plugin_rescan {
            Arc::make_mut(policy).bind(&scan.interest.names.slots);
        }
        scan.update(demand);
        scan
    }
    fn empty(interest: Interest, slots: Arc<Vec<Vec<usize>>>, libraries: Arc<Vec<usize>>, limit: usize) -> Self {
        Self {
            asked: libraries.as_ref().clone(),
            libraries,
            seen: Arc::new(FirstSeen::new(interest.names.slots.len())),
            interest,
            slots,
            scanned: vec![false; limit],
            arrivals: Vec::new(),
            kept: Vec::new(),
            plugin_rescan: None,
            referrers: None,
            definers: Arc::default(),
            focus: None,
        }
    }
    fn update<'a, 'link: 'a, T: ExtractionInput<'link>>(&mut self, demand: &Demand<'a, T>) {
        let limit = self.scanned.len();
        if limit <= demand.files.len() && self.scanned == demand.live[..limit] {
            return;
        }
        let hits = demand.hits(&self.interest, limit, &self.scanned);
        self.merge(hits.into_iter());
        self.scanned.copy_from_slice(&demand.live[..limit]);
    }
    pub fn restarted(&self) -> Self {
        self.restarted_with(Arc::new(FirstSeen::new(self.interest.names.slots.len())))
    }
    fn restarted_with(&self, seen: Arc<FirstSeen>) -> Self {
        Self {
            asked: self.asked.clone(),
            libraries: self.libraries.clone(),
            interest: self.interest.clone(),
            slots: self.slots.clone(),
            seen,
            scanned: vec![false; self.scanned.len()],
            arrivals: self.arrivals.clone(),
            kept: Vec::new(),
            plugin_rescan: self.plugin_rescan.clone(),
            referrers: self.referrers.clone(),
            definers: self.definers.clone(),
            focus: self.focus.clone(),
        }
    }
    pub fn for_candidates<'link, T: ExtractionInput<'link>>(
        name_hash_keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        renames: &bald_resolve_types::WrapRenames<'_>,
        plugin_libraries: bool,
        values: &[bald_resolve_extract_types::expressions::Provide],
    ) -> Option<Self> {
        if lazy.order().is_lld() {
            return None;
        }
        let names = bald_resolve_extract_types::demand::script_names(values);
        let mut libraries = Vec::new();
        let mut dsos = Vec::new();
        let mut candidates = Vec::new();
        let mut track_weak = plugin_libraries;
        let mut common = false;
        for (index, file) in files.iter().enumerate() {
            if !common
                && file.is_plugin_input()
                && matches!(file.extraction_view(), ExtractionView::Summary { meta, .. }
                    if meta.first().is_some_and(|row| row.flags & GsymMeta::PLUGIN_HAS_COMMON != 0))
            {
                common = true;
                libraries.clear();
                dsos.clear();
                candidates.clear();
                for (prior, file) in files[..index].iter().enumerate() {
                    if let ExtractionView::Dso(dso) = file.extraction_view()
                        && dso.as_needed
                    {
                        libraries.push(prior);
                        dsos.push(dso);
                        candidates.push((prior, dso, true));
                    }
                }
            }
            if !track_weak {
                track_weak = file.is_plugin_input();
            }
            let ExtractionView::Dso(dso) = file.extraction_view() else {
                continue;
            };
            let candidate = dso.as_needed
                && (common
                    || names.iter().any(|name| dso.definition(name).is_some())
                    || dso.refs.iter().any(|reference| {
                        !reference.versioned
                            && (reference.kind == DsoRefKind::Strong
                                && lazy.entry_by_name(name_hash_keys, reference.name).is_some()
                                || names.contains(reference.name))
                    }));
            if names.is_empty() {
                if candidate {
                    libraries.push(index);
                    dsos.push(dso);
                }
            } else if dso.as_needed {
                candidates.push((index, dso, candidate));
            }
        }
        if !names.is_empty() {
            (libraries, dsos) = bald_resolve_extract_types::demand::script_predecessors(candidates);
        }
        let limit = match libraries.last() {
            Some(&last) => group_limit(files, last),
            None if plugin_libraries => 0,
            None => return None,
        };
        let (mut interest, slots) = Interest::new(name_hash_keys, &dsos, track_weak);
        interest.renames = renames
            .iter()
            .map(|(from, to)| {
                ((name_confirm(name_hash_keys, from), from.len()), (name_confirm(name_hash_keys, to), to.len()))
            })
            .collect();
        Some(Self::empty(interest, Arc::new(slots), Arc::new(libraries), limit))
    }
    pub fn note_object(
        &self,
        name_hash_keys: &NameHashKeys,
        object: &ObjectFile<'_>,
        hits: &mut Vec<(usize, DemandKind)>,
    ) {
        preparation::object::scan_object(name_hash_keys, object, (&self.interest.names, &self.interest.renames), hits);
    }
    pub fn note_summary<const PLUGIN: bool>(
        &self,
        name_hash_keys: &NameHashKeys,
        syms: &[LazySym<'_>],
        meta: &[GsymMeta],
        hits: &mut Vec<(usize, DemandKind)>,
    ) {
        preparation::summary::scan::<PLUGIN>(
            name_hash_keys,
            syms,
            meta,
            &self.interest.names,
            &self.interest.renames,
            hits,
        );
    }
    pub fn absorb(&mut self, hits: impl Iterator<Item = Vec<(usize, DemandKind)>>, live: &[bool], rescan: bool) {
        self.merge(hits);
        let limit = self.scanned.len();
        if rescan {
            self.scanned.fill(false);
        } else {
            self.scanned.copy_from_slice(&live[..limit]);
        }
    }
    fn merge(&mut self, hits: impl Iterator<Item = Vec<(usize, DemandKind)>>) {
        if self.plugin_rescan.is_some() || !self.arrivals.is_empty() {
            self.merge_impl::<true>(hits);
        } else {
            self.merge_impl::<false>(hits);
        }
    }
    fn merge_impl<const LATE: bool>(&mut self, hits: impl Iterator<Item = Vec<(usize, DemandKind)>>) {
        let mut weak = false;
        for (file, hits) in hits.enumerate().filter(|(_, hits)| !hits.is_empty()) {
            let seen = Arc::make_mut(&mut self.seen);
            let policy = self.plugin_rescan.as_ref().filter(|policy| LATE && policy.inputs.contains(&file));
            let arrival = if LATE {
                self.arrivals.binary_search_by_key(&file, |load| load.0).map_or(file, |index| self.arrivals[index].1)
            } else {
                file
            };
            for (slot, kind) in hits {
                let (first, at) = match kind {
                    DemandKind::WeakReference => {
                        seen.weak_reference.push((slot, arrival));
                        weak = true;
                        continue;
                    }
                    DemandKind::PluginWeakReference => continue,
                    DemandKind::Reference => (&mut seen.reference[slot], arrival),
                    DemandKind::PluginReference => {
                        let at =
                            policy.filter(|policy| !policy.original.contains(&slot)).map_or(arrival, |p| p.boundary);
                        (seen.plugin_reference_slot(slot, policy.is_some()), at)
                    }
                    DemandKind::PluginDefinition => {
                        seen.plugin_definition.insert(slot);
                        (&mut seen.definition[slot], arrival)
                    }
                    DemandKind::WeakDefinition | DemandKind::StrongDefinition | DemandKind::Common => {
                        (&mut seen.definition[slot], arrival)
                    }
                };
                *first = (*first).min(at);
                let first = match kind {
                    DemandKind::Common => &mut seen.common[slot],
                    DemandKind::StrongDefinition | DemandKind::PluginDefinition => &mut seen.strong_definition[slot],
                    DemandKind::Reference
                    | DemandKind::PluginReference
                    | DemandKind::WeakReference
                    | DemandKind::PluginWeakReference
                    | DemandKind::WeakDefinition => continue,
                };
                *first = (*first).min(at);
            }
        }
        if weak {
            Arc::make_mut(&mut self.seen).order_weak_references();
        }
    }
    fn position(&self, library: usize) -> Option<usize> {
        self.libraries.binary_search(&library).ok()
    }
}
struct Demand<'a, T> {
    name_hash_keys: &'a NameHashKeys,
    files: &'a [T],
    live: &'a [bool],
    plugin_rescan: Option<Arc<PluginRescan>>,
    known: FxHashMap<usize, bool>,
    prior_kept: Option<(usize, &'a [usize])>,
    shared: Vec<usize>,
    track_weak: bool,
    group_definitions: FxHashMap<usize, FxHashSet<&'a [u8]>>,
    rescan_groups: bool,
}
impl<'a, 'link: 'a, T: ExtractionInput<'link>> Demand<'a, T> {
    fn new(keys: &'a NameHashKeys, files: &'a [T], live: &'a [bool], cache: &Option<DemandScan>, rescan: bool) -> Self {
        let (shared, track_weak) = bald_resolve_extract_types::demand::shared_inputs(
            files,
            cache.as_ref().is_some_and(|scan| scan.interest.names.track_weak),
        );
        Self {
            name_hash_keys: keys,
            files,
            live,
            rescan_groups: rescan,
            plugin_rescan: cache.as_ref().and_then(|scan| scan.plugin_rescan.clone()),
            known: if rescan {
                cache.as_ref().map(|s| s.kept.iter().map(|&i| (i, true)).collect()).unwrap_or_default()
            } else {
                FxHashMap::default()
            },
            prior_kept: None,
            shared,
            track_weak,
            group_definitions: FxHashMap::default(),
        }
    }
}
impl<'a, 'link: 'a, T: ExtractionInput<'link>> Demand<'a, T> {
    fn boundary(&self, library: usize) -> usize {
        let original = if self.rescan_groups { group_limit(self.files, library) } else { library };
        self.plugin_rescan
            .as_ref()
            .filter(|p| self.rescan_groups && !p.inputs.is_empty() && library >= p.inputs.start)
            .map_or(original, |p| original.max(p.boundary + 1))
    }
    fn dso(&self, index: usize) -> Option<&'a SharedObject<'link>> {
        match self.files[index].extraction_view() {
            ExtractionView::Dso(dso) => Some(dso),
            ExtractionView::Object(_) | ExtractionView::Summary { .. } => None,
        }
    }
    fn kept(&self, index: usize, dso: &SharedObject<'_>) -> bool {
        !dso.as_needed || self.known.get(&index).copied().unwrap_or(false)
    }
    fn evaluate(&mut self, libraries: &[usize], cache: Option<&mut Option<DemandScan>>) {
        let mut asked = Vec::new();
        let mut dsos = Vec::new();
        for &library in libraries {
            if self.known.contains_key(&library) {
                continue;
            }
            if self.prior_kept.is_some_and(|(boundary, kept)| library < boundary && kept.contains(&library))
                && self.dso(library).is_some_and(|dso| dso.as_needed)
            {
                self.known.insert(library, true);
                continue;
            }
            match self.dso(library) {
                Some(dso) => {
                    asked.push(library);
                    dsos.push(dso);
                }
                None => {
                    self.known.insert(library, true);
                }
            }
        }
        if asked.is_empty() {
            return;
        }
        let mut own = None;
        let cache = cache.unwrap_or(&mut own);
        // Queries share one index of every DSO seen so far; each filters it by
        // the DSOs it sees. It grows only when a query sees a new one.
        let previous =
            (cache.as_ref().and_then(|scan| scan.referrers.clone())).filter(|index| index.files == self.files.len());
        let referrers = match previous {
            Some(index) if self.shared.iter().all(|dso| index.indexed.binary_search(dso).is_ok()) => index,
            _ => {
                // Index every library, shown at this pass or not, for later passes
                // to reuse: queries filter referrers by the libraries they see.
                let mut indexed: Vec<usize> = (self.files.iter().enumerate())
                    .filter(|(_, file)| matches!(file.unfiltered_view(), ExtractionView::Dso(_)))
                    .map(|(index, _)| index)
                    .collect();
                indexed.extend_from_slice(&self.shared);
                indexed.sort_unstable();
                indexed.dedup();
                let index = bald_resolve_extract_types::demand::strong_referrers(self.files, &indexed);
                Arc::new(Referrers::new(self.files.len(), indexed, index))
            }
        };
        match cache {
            Some(scan) if asked.iter().all(|library| scan.asked.binary_search(library).is_ok()) => {
                scan.update(self);
            }
            Some(scan) if asked.iter().all(|library| scan.position(*library).is_some()) => {
                (scan.asked, scan.kept) = (asked.clone(), Vec::new());
                scan.update(self);
            }
            _ => {
                let renames = cache.as_ref().map(|scan| scan.interest.renames.clone()).unwrap_or_default();
                let mut tracked = cache.as_ref().map(|scan| scan.libraries.as_ref().clone()).unwrap_or_default();
                tracked.extend_from_slice(&asked);
                tracked.sort_unstable();
                tracked.dedup();
                let tracked_dsos: Vec<_> = tracked.iter().filter_map(|&library| self.dso(library)).collect();
                let plugin_rescan =
                    cache.as_ref().and_then(|scan| scan.plugin_rescan.clone()).or_else(|| self.plugin_rescan.clone());
                let mut scan = if tracked_dsos.len() == tracked.len() {
                    DemandScan::new(self, tracked, &tracked_dsos, renames, plugin_rescan)
                } else {
                    DemandScan::new(self, asked.clone(), &dsos, renames, plugin_rescan)
                };
                scan.asked = asked.clone();
                *cache = Some(scan);
            }
        }
        if let Some(scan) = cache.as_mut() {
            scan.referrers = Some(referrers.clone());
        }
        let Some(scan) = cache.as_ref() else {
            return;
        };
        for &library in &asked {
            self.known.insert(library, false);
        }
        let boundaries: Vec<usize> = asked.iter().map(|&library| self.boundary(library)).collect();
        let keys = self.name_hash_keys;
        let plugin_policy = self.plugin_rescan.as_deref();
        let files = self.files;
        let candidates: Vec<Option<Candidates<'link>>> = {
            use rayon::prelude::*;
            (asked.par_iter().zip(&dsos).zip(&boundaries))
                .map(|((&library, dso), &boundary)| {
                    let position = scan.position(library)?;
                    let slots = &scan.slots[position];
                    let focus = scan.focus.as_ref().map(|focus| &focus[position][..]);
                    let original = if plugin_policy.is_some() { group_limit(files, library) } else { boundary };
                    // Only DSOs replayed after the first claimed IR can see later
                    // DSO demand. Regular and COMMON facts keep original order.
                    let referrers_until = plugin_policy
                        .filter(|policy| library >= policy.inputs.start)
                        .map_or(original, |policy| original.max(policy.boundary));
                    Some(Candidates::of(
                        &scan.seen,
                        (&referrers, &self.shared),
                        |name| scan.interest.names.find(name_confirm(keys, name), name.len()),
                        (library, boundary, referrers_until, original),
                        dso,
                        (slots, focus),
                    ))
                })
                .collect()
        };
        loop {
            let mut changed = false;
            for ((&library, dso), candidates) in asked.iter().zip(&dsos).zip(&candidates) {
                if self.known[&library] {
                    continue;
                }
                let Some(candidates) = candidates else {
                    continue;
                };
                let demanded = self.demanded(scan, library, dso, candidates);
                if demanded {
                    self.known.insert(library, true);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }
    fn hits(&self, interest: &Interest, limit: usize, scanned: &[bool]) -> Vec<Vec<(usize, DemandKind)>> {
        self.files[..limit]
            .par_iter()
            .zip(&self.live[..limit])
            .zip(scanned)
            .enumerate()
            .map(|(index, ((file, &live), &scanned))| {
                if !live || scanned {
                    return Vec::new();
                }
                let plugin = file.is_plugin_input()
                    || self.plugin_rescan.as_ref().is_some_and(|policy| policy.inputs.contains(&index));
                let identity = match file.extraction_view() {
                    ExtractionView::Object(object) => std::ptr::from_ref(object) as usize,
                    ExtractionView::Summary { syms, .. } => syms.as_ptr() as usize,
                    ExtractionView::Dso(_) => 0,
                };
                interest.hits.get_or_scan((self.files.len(), index), (plugin, identity), || {
                    let mut hits = Vec::new();
                    match file.extraction_view() {
                        ExtractionView::Object(object) => {
                            preparation::object::scan_object(
                                self.name_hash_keys,
                                object,
                                (&interest.names, &interest.renames),
                                &mut hits,
                            );
                            if plugin {
                                plugin_references(&mut hits);
                            }
                        }
                        ExtractionView::Summary { syms, meta, .. } => {
                            if plugin {
                                preparation::summary::scan::<true>(
                                    self.name_hash_keys,
                                    syms,
                                    meta,
                                    &interest.names,
                                    &interest.renames,
                                    &mut hits,
                                );
                            } else {
                                preparation::summary::scan::<false>(
                                    self.name_hash_keys,
                                    syms,
                                    meta,
                                    &interest.names,
                                    &interest.renames,
                                    &mut hits,
                                );
                            }
                        }
                        ExtractionView::Dso(_) => {}
                    }
                    hits
                })
            })
            .collect()
    }
    fn shared_before(&self, library: usize) -> impl Iterator<Item = (usize, &'a SharedObject<'link>)> {
        bald_resolve_extract_types::demand::preceding_shared(self.files, &self.shared, library)
    }
    fn shared_definition_before(&mut self, scan: &DemandScan, library: usize, name: &[u8]) -> bool {
        let mut unasked = Vec::new();
        let hash = bald_dso_definitions::name_hash(name);
        let libraries = (self.files.iter().enumerate()).filter_map(|(index, file)| match file.extraction_view() {
            ExtractionView::Dso(dso) => Some((index, dso)),
            ExtractionView::Object(_) | ExtractionView::Summary { .. } => None,
        });
        let definers = scan.definers.of(name, self.files.len(), libraries);
        for (index, dso) in self.shared_before(library) {
            if self.known.get(&index) == Some(&false)
                || !bald_resolve_demand_state::definers::defines(&definers, index, dso, name, hash)
            {
                continue;
            }
            if self.kept(index, dso) {
                return true;
            }
            unasked.push(index);
        }
        self.evaluate_cached(&unasked, scan);
        unasked.into_iter().any(|index| self.known.get(&index) == Some(&true))
    }
    fn demanded(
        &mut self,
        scan: &DemandScan,
        library: usize,
        dso: &SharedObject<'link>,
        candidates: &Candidates<'link>,
    ) -> bool {
        let seen = &scan.seen;
        let boundary = self.boundary(library);
        let common_boundary = if self.plugin_rescan.is_some() { group_limit(self.files, library) } else { boundary };
        let regular = candidates.guarded.iter().any(|&(name, symbol, slot)| {
            let first_reference = seen.reference_at(slot, name, symbol, library, boundary);
            let reference = first_reference < boundary
                && seen.definition[slot] >= library
                && (first_reference < library
                    || seen.definition[slot] >= boundary
                    || !self.settled_at_group_end(boundary, name))
                && !self.shared_definition_before(scan, library, name);
            let common = seen.common[slot] < common_boundary
                && dso.displaces_common(symbol)
                && seen.strong_definition[slot] >= if seen.common[slot] < library { library } else { common_boundary }
                && !self.shared_before(library).any(|(index, earlier)| {
                    self.kept(index, earlier)
                        && earlier.definition(name).is_some_and(|symbol| earlier.displaces_common(symbol))
                });
            reference || common
        });
        regular || self.demanded_by_shared(scan, library, dso, &candidates.referrers)
    }
    #[cold]
    fn settled_at_group_end(&mut self, boundary: usize, name: &[u8]) -> bool {
        let files = self.files;
        let source = self.live;
        let rescan = self.plugin_rescan.as_ref().is_some_and(|p| !p.inputs.is_empty() && boundary > p.boundary);
        self.group_definitions
            .entry(boundary)
            .or_insert_with(|| {
                let mut original;
                let live = if rescan {
                    original = source.to_vec();
                    for (live, file) in original.iter_mut().zip(files) {
                        *live &= !matches!(file.extraction_view(), ExtractionView::Summary { lazy: true, .. });
                    }
                    &original
                } else {
                    source
                };
                bald_resolve_extract_types::demand::regular_definitions(files, live, boundary.min(files.len()))
            })
            .contains(name)
    }
    fn demanded_by_shared(
        &mut self,
        scan: &DemandScan,
        library: usize,
        dso: &SharedObject<'link>,
        candidates: &[usize],
    ) -> bool {
        let soname = dso.soname.as_slice();
        let referrers: Vec<(usize, &'a SharedObject<'link>)> = (candidates.iter().copied())
            .filter_map(|other| self.dso(other).map(|dso| (other, dso)))
            .filter(|(_, other)| !other.needed.contains(&soname))
            .collect();
        let unasked: Vec<usize> = referrers
            .iter()
            .filter(|(index, other)| other.as_needed && !self.known.contains_key(index))
            .map(|&(index, _)| index)
            .collect();
        self.evaluate_cached(&unasked, scan);
        referrers.into_iter().any(|(index, other)| {
            let backward_plugin = self.plugin_rescan.is_some() && index > library;
            self.kept(index, other)
                && other.refs.iter().any(|reference| {
                    self.leaves(&scan.interest, &scan.seen, library, dso, reference)
                        && (!backward_plugin
                            || !(settled_shared(self.files, &self.shared, &scan.kept, reference.name)
                                || scan.seen.settled_before_plugin(
                                    scan.interest
                                        .names
                                        .find(name_confirm(self.name_hash_keys, reference.name), reference.name.len()),
                                    self.plugin_rescan.as_deref(),
                                )))
                        && !self.shared_definition_before(scan, library, reference.name)
                })
        })
    }
    fn evaluate_cached(&mut self, libraries: &[usize], scan: &DemandScan) {
        if !libraries.is_empty() {
            let mut cache = Some(scan.clone());
            self.evaluate(libraries, Some(&mut cache));
        }
    }
    fn leaves(
        &self,
        interest: &Interest,
        seen: &FirstSeen,
        library: usize,
        dso: &SharedObject<'link>,
        reference: &DsoRef<'_>,
    ) -> bool {
        reference.kind == DsoRefKind::Strong
            && dso.defs.contains_key(reference.name)
            && interest
                .names
                .find(name_confirm(self.name_hash_keys, reference.name), reference.name.len())
                .is_none_or(|slot| seen.definition[slot] >= library)
    }
}
