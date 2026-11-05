//! Whether GNU ld keeps an --as-needed shared library: something read
//! before it strongly references a name it defines that nothing earlier
//! defines. A regular input's reference counts, and so does one from a
//! shared library the link keeps, unless that library lists the other among
//! its own DT_NEEDED entries. Only libraries whose references would still
//! extract an archive member are asked, and the seed pass notes what the
//! eager inputs reference and define of their names as it reads them, so
//! only members extracted since are read again.

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::Arc;

use bald_dynamic::{DsoRef, DsoRefKind, DsoSym, SharedObject};
use bald_elf_types::STB_WEAK;
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym, ObjectFile};
use bald_resolve_extract_types::demand::{FirstSeen, Kind as DemandKind, plugin_references};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::LazyTable;
use bald_resolve_types::name_confirm;

mod preparation;

const NOWHERE: usize = usize::MAX;

/// For each --as-needed shared library at the ascending input indices
/// `libraries`, whether the link keeps it given the inputs `live` now.
pub fn as_needed_libraries_demanded<'link, T: ExtractionInput<'link>>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    libraries: &[usize],
    live: &[bool],
    cache: &mut Option<DemandScan>,
) -> Vec<bool> {
    let mut demand = Demand {
        name_hash_keys,
        files,
        live,
        plugin_rescan: cache.as_ref().and_then(|scan| scan.plugin_rescan.clone()),
        known: cache
            .as_ref()
            .map(|scan| scan.kept.iter().map(|&library| (library, true)).collect())
            .unwrap_or_default(),
        group_definitions: FxHashMap::default(),
        rescan_groups: true,
        strong_referrers: None,
        shared: (0..files.len())
            .filter(|&index| matches!(files[index].extraction_view(), ExtractionView::Dso(_)))
            .collect(),
    };
    demand.evaluate(libraries, Some(cache));
    if let Some(scan) = cache {
        // A library kept once stays kept: later questions see it as such.
        scan.kept = demand.known.iter().filter(|&(_, &kept)| kept).map(|(&library, _)| library).collect();
    }
    libraries.iter().map(|library| demand.known.get(library).copied().unwrap_or(true)).collect()
}

/// Reuse the filtered demand facts, but distinguish first-read activation
/// from a grouped library that becomes needed only on the group's rescan.
pub fn as_needed_libraries_demanded_at_read<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    library: usize,
    live: &[bool],
    cache: &mut Option<DemandScan>,
) -> bool {
    let mut demand = Demand {
        name_hash_keys: keys,
        files,
        live,
        plugin_rescan: cache.as_ref().and_then(|scan| scan.plugin_rescan.clone()),
        known: FxHashMap::default(),
        shared: (0..files.len())
            .filter(|&index| matches!(files[index].extraction_view(), ExtractionView::Dso(_)))
            .collect(),
        group_definitions: FxHashMap::default(),
        rescan_groups: false,
        strong_referrers: None,
    };
    demand.evaluate(&[library], Some(cache));
    demand.known.get(&library).copied().unwrap_or(false)
}

/// The names some libraries define, keyed by keyed identity hash and length
/// as the extraction table is, behind a Bloom filter: most symbols of the
/// regular inputs die at one bit test.
#[derive(Clone)]
struct Interest {
    slots: FxHashMap<(u64, usize), usize>,
    bloom: Vec<u64>,
    mask: u64,
    renames: FxHashMap<(u64, usize), (u64, usize)>,
}

impl Interest {
    fn new<'link>(name_hash_keys: &NameHashKeys, libraries: &[&SharedObject<'link>]) -> (Self, Vec<Vec<usize>>) {
        let total: usize = libraries.iter().map(|dso| dso.defs.len()).sum();
        let largest = libraries.iter().map(|dso| dso.defs.len()).max().unwrap_or(0);
        let parallel = preparation::selected(total, largest);
        let bits = (total * 16).next_power_of_two().max(64);
        let mut interest = Self {
            slots: FxHashMap::default(),
            renames: FxHashMap::default(),
            bloom: vec![0; bits / 64],
            mask: bits as u64 - 1,
        };
        let by_library = if parallel {
            interest.slots.reserve(largest);
            preparation::hashes(name_hash_keys, libraries)
                .into_iter()
                .map(|names| names.into_iter().map(|(hash, len)| interest.insert(hash, len)).collect())
                .collect()
        } else {
            libraries
                .iter()
                .map(|dso| {
                    dso.defs
                        .keys()
                        .map(|name| interest.insert(name_confirm(name_hash_keys, name), name.len()))
                        .collect()
                })
                .collect()
        };
        (interest, by_library)
    }

    fn insert(&mut self, confirm: u64, len: usize) -> usize {
        let bit = confirm & self.mask;
        self.bloom[(bit / 64) as usize] |= 1 << (bit % 64);
        let next = self.slots.len();
        *self.slots.entry((confirm, len)).or_insert(next)
    }

    #[inline(always)]
    fn may_contain(&self, confirm: u64) -> bool {
        let bit = confirm & self.mask;
        self.bloom.get((bit / 64) as usize).is_some_and(|word| word & (1 << (bit % 64)) != 0)
    }

    #[inline]
    fn find(&self, confirm: u64, len: usize) -> Option<usize> {
        if !self.may_contain(confirm) {
            return None;
        }
        self.slots.get(&(confirm, len)).copied()
    }
}

/// One scan of the regular inputs for the names some --as-needed libraries
/// define. A drain only makes more inputs live, so a later question about
/// the same libraries scans just the members it extracted.
#[derive(Clone)]
pub struct DemandScan {
    /// The libraries this scan answers for: the last set asked, or the
    /// candidates. Asking about others restarts it, with nothing kept.
    asked: Vec<usize>,
    /// The libraries whose names it tracks: every set asked so far. Facts
    /// for one library do not depend on the others tracked, so a restart
    /// that asks about tracked libraries needs no new scan of the inputs.
    libraries: Vec<usize>,
    interest: Interest,
    slots: Vec<Vec<usize>>,
    seen: FirstSeen,
    scanned: Vec<bool>,
    /// The --as-needed libraries found needed so far.
    kept: Vec<usize>,
    plugin_rescan: Option<Arc<preparation::PluginRescan>>,
}

impl DemandScan {
    /// Preserve the compiler's original IR reference positions while generated
    /// library calls are first read at its requested library rescan.
    pub fn plugin_rescan(
        &mut self,
        keys: &NameHashKeys,
        inputs: std::ops::Range<usize>,
        references: &[String],
        boundary: usize,
    ) {
        let names = references
            .iter()
            .map(|name| {
                let raw = (name_confirm(keys, name.as_bytes()), name.len());
                self.interest.renames.get(&raw).copied().unwrap_or(raw)
            })
            .collect();
        let mut policy = preparation::PluginRescan { inputs, boundary, names, original: FxHashSet::default() };
        policy.bind(&self.interest.slots);
        self.plugin_rescan = Some(Arc::new(policy));
    }
    /// Command-line extraction roots retain archive DSOs, even though they
    /// do not retain ordinary --as-needed libraries.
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
        plugin_rescan: Option<Arc<preparation::PluginRescan>>,
    ) -> Self {
        let (mut interest, slots) = Interest::new(demand.name_hash_keys, dsos);
        interest.renames = renames;
        let limit = group_limit(demand.files, libraries.last().copied().unwrap_or(0));
        let mut scan = Self {
            asked: libraries.clone(),
            libraries,
            seen: FirstSeen {
                reference: vec![NOWHERE; interest.slots.len()],
                plugin_reference: Vec::new(),
                definition: vec![NOWHERE; interest.slots.len()],
                common: vec![NOWHERE; interest.slots.len()],
                strong_definition: vec![NOWHERE; interest.slots.len()],
            },
            interest,
            slots,
            scanned: vec![false; limit],
            kept: Vec::new(),
            plugin_rescan: None,
        };
        scan.plugin_rescan = plugin_rescan;
        if let Some(policy) = &mut scan.plugin_rescan {
            Arc::make_mut(policy).bind(&scan.interest.slots);
        }
        scan.update(demand);
        scan
    }

    /// Scan the live inputs not scanned yet.
    fn update<'a, 'link: 'a, T: ExtractionInput<'link>>(&mut self, demand: &Demand<'a, T>) {
        let limit = self.scanned.len();
        let hits = demand.hits(&self.interest, limit, &self.scanned);
        self.merge(hits.into_iter());
        self.scanned.copy_from_slice(&demand.live[..limit]);
    }

    /// The scan a fresh question about the same libraries starts from, for
    /// an input set that may also have lost members: no input scanned,
    /// nothing kept, and no renames, as a newly built scan has. The name
    /// tables, which depend only on the libraries, are kept.
    pub fn restarted(&self) -> Self {
        let slots = self.interest.slots.len();
        let mut interest = self.interest.clone();
        interest.renames = FxHashMap::default();
        Self {
            asked: self.asked.clone(),
            libraries: self.libraries.clone(),
            interest,
            slots: self.slots.clone(),
            seen: FirstSeen {
                reference: vec![NOWHERE; slots],
                plugin_reference: Vec::new(),
                definition: vec![NOWHERE; slots],
                common: vec![NOWHERE; slots],
                strong_definition: vec![NOWHERE; slots],
            },
            scanned: vec![false; self.scanned.len()],
            kept: Vec::new(),
            plugin_rescan: self.plugin_rescan.clone(),
        }
    }

    /// A scan for every --as-needed library that strongly references a name
    /// an archive member defines, the only ones the extraction asks about,
    /// or none. The seed pass fills it as it reads the eager inputs.
    pub fn for_candidates<'link, T: ExtractionInput<'link>>(
        name_hash_keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        renames: &bald_resolve_types::WrapRenames<'_>,
        plugin_libraries: bool,
    ) -> Option<Self> {
        if lazy.order().is_lld() {
            return None;
        }
        let mut libraries = Vec::new();
        let mut dsos = Vec::new();
        for (index, file) in files.iter().enumerate() {
            let ExtractionView::Dso(dso) = file.extraction_view() else {
                continue;
            };
            let candidate = dso.as_needed
                && dso.refs.iter().any(|reference| {
                    reference.kind == DsoRefKind::Strong
                        && !reference.versioned
                        && lazy.entry_by_name(name_hash_keys, reference.name).is_some()
                });
            if candidate {
                libraries.push(index);
                dsos.push(dso);
            }
        }
        let limit = match libraries.last() {
            Some(&last) => group_limit(files, last),
            None if plugin_libraries => 0,
            None => return None,
        };
        let (mut interest, slots) = Interest::new(name_hash_keys, &dsos);
        interest.renames = renames
            .iter()
            .map(|(from, to)| {
                ((name_confirm(name_hash_keys, from), from.len()), (name_confirm(name_hash_keys, to), to.len()))
            })
            .collect();
        Some(Self {
            asked: libraries.clone(),
            libraries,
            seen: FirstSeen {
                reference: vec![NOWHERE; interest.slots.len()],
                plugin_reference: Vec::new(),
                definition: vec![NOWHERE; interest.slots.len()],
                common: vec![NOWHERE; interest.slots.len()],
                strong_definition: vec![NOWHERE; interest.slots.len()],
            },
            interest,
            slots,
            scanned: vec![false; limit],
            kept: Vec::new(),
            plugin_rescan: None,
        })
    }

    pub fn note_object(
        &self,
        name_hash_keys: &NameHashKeys,
        object: &ObjectFile<'_>,
        hits: &mut Vec<(usize, DemandKind)>,
    ) {
        scan_object(name_hash_keys, object, &self.interest, hits);
    }

    pub fn note_summary(&self, syms: &[LazySym<'_>], meta: &[GsymMeta], hits: &mut Vec<(usize, DemandKind)>) {
        scan_summary(syms, meta, &self.interest, hits);
    }

    /// Take in what the seed pass saw of the inputs `live` before it.
    pub fn absorb(&mut self, hits: impl Iterator<Item = Vec<(usize, DemandKind)>>, live: &[bool]) {
        self.merge(hits);
        let limit = self.scanned.len();
        self.scanned.copy_from_slice(&live[..limit]);
    }
    fn merge(&mut self, hits: impl Iterator<Item = Vec<(usize, DemandKind)>>) {
        if self.plugin_rescan.is_some() {
            self.merge_impl::<true>(hits);
        } else {
            self.merge_impl::<false>(hits);
        }
    }
    fn merge_impl<const LATE: bool>(&mut self, hits: impl Iterator<Item = Vec<(usize, DemandKind)>>) {
        for (file, hits) in hits.enumerate().filter(|(_, hits)| !hits.is_empty()) {
            let policy = self.plugin_rescan.as_ref().filter(|policy| LATE && policy.inputs.contains(&file));
            for (slot, kind) in hits {
                let (first, at) = match kind {
                    DemandKind::Reference => (&mut self.seen.reference[slot], file),
                    DemandKind::PluginReference => {
                        if self.seen.plugin_reference.is_empty() {
                            self.seen.plugin_reference.resize(self.seen.reference.len(), NOWHERE);
                        }
                        let at = policy.filter(|policy| !policy.original.contains(&slot)).map_or(file, |p| p.boundary);
                        (&mut self.seen.plugin_reference[slot], at)
                    }
                    DemandKind::WeakDefinition | DemandKind::StrongDefinition | DemandKind::Common => {
                        (&mut self.seen.definition[slot], file)
                    }
                };
                *first = (*first).min(at);
                let first = match kind {
                    DemandKind::Common => &mut self.seen.common[slot],
                    DemandKind::StrongDefinition => &mut self.seen.strong_definition[slot],
                    DemandKind::Reference | DemandKind::PluginReference | DemandKind::WeakDefinition => continue,
                };
                *first = (*first).min(file);
            }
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
    plugin_rescan: Option<Arc<preparation::PluginRescan>>,
    known: FxHashMap<usize, bool>,
    /// The shared libraries' input indices, ascending.
    shared: Vec<usize>,
    group_definitions: FxHashMap<usize, FxHashSet<&'a [u8]>>,
    rescan_groups: bool,
    /// For each name, the shared libraries (ascending) that strongly
    /// reference it, built on first use.
    strong_referrers: Option<FxHashMap<&'a [u8], Vec<usize>>>,
}
/// What `demanded` needs of one library beyond the evolving kept set.
struct Candidates<'link> {
    /// Definitions in table order whose positions allow reference or COMMON demand.
    guarded: Vec<(&'link [u8], &'link DsoSym<'link>, usize)>,
    /// Earlier shared libraries (ascending) referring to otherwise undefined
    /// names here: the `leaves` followed by `demanded_by_shared`.
    referrers: Vec<usize>,
}
impl<'link> Candidates<'link> {
    fn of(
        seen: &FirstSeen,
        index: &FxHashMap<&[u8], Vec<usize>>,
        (keys, interest): (&NameHashKeys, &Interest),
        (library, boundary): (usize, usize),
        dso: &SharedObject<'link>,
        slots: &[usize],
    ) -> Self {
        if seen.plugin_reference.is_empty() {
            Self::of_impl::<false>(seen, index, (keys, interest), (library, boundary), dso, slots)
        } else {
            Self::of_impl::<true>(seen, index, (keys, interest), (library, boundary), dso, slots)
        }
    }
    fn of_impl<const PLUGIN: bool>(
        seen: &FirstSeen,
        index: &FxHashMap<&[u8], Vec<usize>>,
        (keys, interest): (&NameHashKeys, &Interest),
        (library, boundary): (usize, usize),
        dso: &SharedObject<'link>,
        slots: &[usize],
    ) -> Self {
        let guarded = (dso.defs.iter().zip(slots))
            .filter(|&((&name, symbol), &slot)| {
                (seen.reference[slot] < boundary
                    || PLUGIN
                        && seen
                            .plugin_reference
                            .get(slot)
                            .is_some_and(|&at| at < boundary && (symbol.version.is_none() || name.contains(&b'@'))))
                    && seen.definition[slot] >= library
                    || seen.common[slot] < boundary
                        && dso.displaces_common(symbol)
                        && seen.strong_definition[slot] >= if seen.common[slot] < library { library } else { boundary }
            })
            .map(|((&name, &symbol), &slot)| (name, symbol, slot))
            .collect();
        let mut referrers: Vec<usize> = if index.len() < dso.defs.len() {
            let mut referrers = Vec::new();
            for (&name, libraries) in index {
                // Raw names recover the same Interest slots without replaying wraps.
                if dso.defs.contains_key(name)
                    && interest
                        .find(name_confirm(keys, name), name.len())
                        .is_some_and(|slot| seen.definition[slot] >= library)
                {
                    referrers.extend(libraries.iter().copied().filter(|&other| other < boundary && other != library));
                }
            }
            referrers
        } else {
            (dso.defs.keys().zip(slots))
                .filter(|&(_, &slot)| seen.definition[slot] >= library)
                .filter_map(|(name, _)| index.get(name))
                .flatten()
                .copied()
                .filter(|&other| other < boundary && other != library)
                .collect()
        };
        referrers.sort_unstable();
        referrers.dedup();
        Self { guarded, referrers }
    }
}
impl<'a, 'link: 'a, T: ExtractionInput<'link>> Demand<'a, T> {
    fn boundary(&self, library: usize) -> usize {
        if self.rescan_groups { group_limit(self.files, library) } else { library }
    }
    fn dso(&self, index: usize) -> Option<&'a SharedObject<'link>> {
        match self.files[index].extraction_view() {
            ExtractionView::Dso(dso) => Some(dso),
            ExtractionView::Object(_) | ExtractionView::Summary { .. } => None,
        }
    }
    /// Whether the link keeps the shared library at `index`, as far as it is
    /// known: an --as-needed one not asked yet is taken as dropped.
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
                let mut tracked = cache.as_ref().map(|scan| scan.libraries.clone()).unwrap_or_default();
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
        let Some(scan) = cache.as_ref() else {
            return;
        };
        // Mark this batch before following shared-reference chains, so
        // mutually dependent as-needed DSOs cannot recurse indefinitely.
        for &library in &asked {
            self.known.insert(library, false);
        }
        // The first-seen tests depend only on the scan: find each library's
        // definitions that pass them, and its earlier strong referrers, in
        // parallel; the rounds below then visit only those.
        let boundaries: Vec<usize> = asked.iter().map(|&library| self.boundary(library)).collect();
        let keys = self.name_hash_keys;
        let referrers = self.strong_referrers();
        let candidates: Vec<Option<Candidates<'link>>> = {
            use rayon::prelude::*;
            (asked.par_iter().zip(&dsos).zip(&boundaries))
                .map(|((&library, dso), &boundary)| {
                    let slots = &scan.slots[scan.position(library)?];
                    Some(Candidates::of(&scan.seen, referrers, (keys, &scan.interest), (library, boundary), dso, slots))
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
                let demanded = self.demanded(&scan.interest, &scan.seen, library, dso, candidates);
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
    /// Every live regular input before `limit` not scanned yet, by the
    /// names of interest it references strongly or defines.
    fn hits(&self, interest: &Interest, limit: usize, scanned: &[bool]) -> Vec<Vec<(usize, DemandKind)>> {
        self.files[..limit]
            .par_iter()
            .zip(&self.live[..limit])
            .zip(scanned)
            .enumerate()
            .map(|(index, ((file, &live), &scanned))| {
                let mut hits = Vec::new();
                if live && !scanned {
                    match file.extraction_view() {
                        ExtractionView::Object(object) => {
                            scan_object(self.name_hash_keys, object, interest, &mut hits);
                        }
                        ExtractionView::Summary { syms, meta, .. } => {
                            scan_summary(syms, meta, interest, &mut hits);
                        }
                        ExtractionView::Dso(_) => {}
                    }
                    if file.is_plugin_input()
                        || self.plugin_rescan.as_ref().is_some_and(|policy| policy.inputs.contains(&index))
                    {
                        plugin_references(&mut hits);
                    }
                }
                hits
            })
            .collect()
    }
    /// The shared libraries before `library`.
    fn shared_before(&self, library: usize) -> impl Iterator<Item = (usize, &'a SharedObject<'link>)> {
        let end = self.shared.partition_point(|&index| index < library);
        let files = self.files;
        self.shared[..end].iter().filter_map(move |&index| match files[index].extraction_view() {
            ExtractionView::Dso(dso) => Some((index, dso)),
            ExtractionView::Object(_) | ExtractionView::Summary { .. } => None,
        })
    }
    /// Whether a kept shared library before `library` defines `name`.
    fn shared_definition_before(&mut self, library: usize, name: &[u8]) -> bool {
        // A preceding provider can be needed even when none of its references
        // extracts an archive member, so the ordinary candidate scan never
        // asked about it. Resolve only the providers of this queried name.
        let mut unasked = Vec::new();
        for (index, dso) in self.shared_before(library) {
            if self.known.get(&index) == Some(&false) || !dso.defs.contains_key(name) {
                continue;
            }
            if self.kept(index, dso) {
                return true;
            }
            unasked.push(index);
        }
        self.evaluate(&unasked, None);
        unasked.into_iter().any(|index| self.known.get(&index) == Some(&true))
    }
    /// For each name, the shared libraries (ascending) that strongly
    /// reference it.
    fn strong_referrers(&mut self) -> &FxHashMap<&'a [u8], Vec<usize>> {
        if self.strong_referrers.is_none() {
            let mut index: FxHashMap<&'a [u8], Vec<usize>> = FxHashMap::default();
            for &shared in &self.shared {
                let Some(other) = self.dso(shared) else {
                    continue;
                };
                for reference in other.refs.iter().filter(|reference| reference.kind == DsoRefKind::Strong) {
                    let libraries = index.entry(reference.name).or_default();
                    if libraries.last() != Some(&shared) {
                        libraries.push(shared);
                    }
                }
            }
            self.strong_referrers = Some(index);
        }
        self.strong_referrers.as_ref().unwrap_or_else(|| unreachable!())
    }
    fn demanded(
        &mut self,
        interest: &Interest,
        seen: &FirstSeen,
        library: usize,
        dso: &SharedObject<'link>,
        candidates: &Candidates<'link>,
    ) -> bool {
        let boundary = self.boundary(library);
        let regular = candidates.guarded.iter().any(|&(name, symbol, slot)| {
            let first_reference = seen.reference(slot, name, symbol);
            let reference = first_reference < boundary
                && seen.definition[slot] >= library
                && (first_reference < library
                    || seen.definition[slot] >= boundary
                    || !self.settled_at_group_end(boundary, name, dso))
                && !self.shared_definition_before(library, name);
            // An initialized definition supplies a preceding tentative demand,
            // while NOBITS/weak/TLS providers and hidden COMMONs do not.
            let common = seen.common[slot] < boundary
                && dso.displaces_common(symbol)
                && seen.strong_definition[slot] >= if seen.common[slot] < library { library } else { boundary }
                && !self.shared_before(library).any(|(index, earlier)| {
                    self.kept(index, earlier)
                        && earlier.definition(name).is_some_and(|symbol| earlier.displaces_common(symbol))
                });
            reference || common
        });
        regular || self.demanded_by_shared(interest, seen, library, dso, &candidates.referrers)
    }
    #[cold]
    fn settled_at_group_end(&mut self, boundary: usize, name: &[u8], dso: &SharedObject<'_>) -> bool {
        let files = self.files;
        let live = self.live;
        let definitions = self.group_definitions.entry(boundary).or_insert_with(|| {
            let mut definitions = FxHashSet::default();
            for (file, &live) in files[..boundary].iter().zip(live) {
                if !live {
                    continue;
                }
                match file.extraction_view() {
                    ExtractionView::Object(object) => {
                        for symbol in &object.symbols[object.first_global..] {
                            if !symbol.is_undef() && !symbol.is_common() {
                                definitions.insert(object.sym_name(symbol));
                            }
                        }
                    }
                    ExtractionView::Summary { syms, .. } => {
                        for symbol in syms {
                            if let LazySym::Def(name) | LazySym::StrongDef(name) = symbol {
                                definitions.insert(*name);
                            }
                        }
                    }
                    ExtractionView::Dso(_) => {}
                }
            }
            definitions
        });
        definitions.contains(name) || dso.definition(name).is_none_or(|symbol| !dso.displaces_common(symbol))
    }
    /// Whether a kept shared library before `library` strongly references a
    /// name it defines that nothing earlier defines. An --as-needed one is
    /// asked first, which only a link with such a chain does.
    fn demanded_by_shared(
        &mut self,
        interest: &Interest,
        seen: &FirstSeen,
        library: usize,
        dso: &SharedObject<'link>,
        candidates: &[usize],
    ) -> bool {
        let soname = dso.soname.as_slice();
        // A library that needs this one by DT_NEEDED does not make it
        // needed; one whose own dependencies are missing still does (GNU
        // ld's rule).
        let referrers: Vec<(usize, &'a SharedObject<'link>)> = (candidates.iter().copied())
            .filter_map(|other| self.dso(other).map(|dso| (other, dso)))
            .filter(|(_, other)| !other.needed.contains(&soname))
            .collect();
        let unasked: Vec<usize> = referrers
            .iter()
            .filter(|(index, other)| other.as_needed && !self.known.contains_key(index))
            .map(|&(index, _)| index)
            .collect();
        self.evaluate(&unasked, None);
        referrers.into_iter().any(|(index, other)| {
            self.kept(index, other)
                && other.refs.iter().any(|reference| {
                    self.leaves(interest, seen, library, dso, reference)
                        && !self.shared_definition_before(library, reference.name)
                })
        })
    }
    /// Whether `reference` is a strong one to a name the library `dso` at
    /// `library` defines that no regular input before it defines.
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
                .find(name_confirm(self.name_hash_keys, reference.name), reference.name.len())
                .is_none_or(|slot| seen.definition[slot] >= library)
    }
}
fn scan_object(
    name_hash_keys: &NameHashKeys,
    object: &ObjectFile<'_>,
    interest: &Interest,
    hits: &mut Vec<(usize, DemandKind)>,
) {
    let first_global = object.first_global.min(object.symbols.len());
    let globals = object.symbols.len() - first_global;
    let metadata = object.gsym_meta_all();
    let mut note = |index: usize, slot: usize| {
        let symbol = &object.symbols[index];
        let kind = if symbol.is_undef() {
            if symbol.binding() == STB_WEAK {
                return;
            }
            DemandKind::Reference
        } else if symbol.is_common() {
            if symbol.st_other & 3 != 0 { DemandKind::StrongDefinition } else { DemandKind::Common }
        } else if symbol.binding() == STB_WEAK {
            DemandKind::WeakDefinition
        } else {
            DemandKind::StrongDefinition
        };
        hits.push((slot, kind));
    };
    // Most symbols die at the Bloom filter on their compact metadata.
    if metadata.len() >= globals {
        for (offset, meta) in metadata[..globals].iter().enumerate() {
            let raw = (meta.c, meta.len as usize);
            let (confirm, len) = if !interest.renames.is_empty() && object.symbols[first_global + offset].is_undef() {
                interest.renames.get(&raw).copied().unwrap_or(raw)
            } else {
                raw
            };
            if interest.may_contain(confirm)
                && let Some(slot) = interest.find(confirm, len)
            {
                note(first_global + offset, slot);
            }
        }
        return;
    }
    for index in first_global..object.symbols.len() {
        let (name, _, confirm) = object.sym_name_hashed2_at(name_hash_keys, index);
        let (confirm, len) = if object.symbols[index].is_undef() {
            interest.renames.get(&(confirm, name.len())).copied().unwrap_or((confirm, name.len()))
        } else {
            (confirm, name.len())
        };
        if let Some(slot) = interest.find(confirm, len) {
            note(index, slot);
        }
    }
}
fn scan_summary(syms: &[LazySym<'_>], meta: &[GsymMeta], interest: &Interest, hits: &mut Vec<(usize, DemandKind)>) {
    for (meta, symbol) in meta.iter().zip(syms) {
        let (confirm, len) =
            if !interest.renames.is_empty() && matches!(symbol, LazySym::StrongUndef(_) | LazySym::WeakUndef(_)) {
                interest.renames.get(&(meta.c, meta.len as usize)).copied().unwrap_or((meta.c, meta.len as usize))
            } else {
                (meta.c, meta.len as usize)
            };
        if !interest.may_contain(confirm) {
            continue;
        }
        let kind = match symbol {
            LazySym::StrongUndef(_) => DemandKind::Reference,
            LazySym::WeakUndef(_) => continue,
            LazySym::Common(_) if meta.flags & GsymMeta::LOCAL_REFERENCE != 0 => DemandKind::StrongDefinition,
            LazySym::Common(_) => DemandKind::Common,
            LazySym::Def(_) => DemandKind::WeakDefinition,
            LazySym::StrongDef(_) => DemandKind::StrongDefinition,
        };
        if let Some(slot) = interest.find(confirm, len) {
            hits.push((slot, kind));
        }
    }
}
/// A grouped DSO is reconsidered after every input sharing its scan rank.
fn group_limit<'link, T: ExtractionInput<'link>>(files: &[T], library: usize) -> usize {
    if !matches!(files[library].extraction_view(), ExtractionView::Dso(dso) if dso.grouped) {
        return library;
    }
    let rank = files[library].rank();
    let mut end = library + 1;
    while end < files.len() && files[end].rank() == rank {
        end += 1;
    }
    end
}
