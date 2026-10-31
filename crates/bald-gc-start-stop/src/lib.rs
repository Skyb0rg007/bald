//! `__start_SEC`/`__stop_SEC` under `--gc-sections`: which sections the
//! linker-defined markers select, and which sections refer to them.
//!
//! GNU ld keeps the sections a marker selects when a section it keeps
//! refers to the marker (`-z nostart-stop-gc`, its default): a reference is
//! an edge from the referring section, not a root, so a dead section's
//! reference keeps nothing.

pub mod exports;
pub mod repeated;
use bald_args_elf::Unresolved;
use bald_elf_types::{SHF_ALLOC, SHF_LINK_ORDER};
use bald_gc_edges::GcEdgeTarget;
use bald_gc_pre::GcPre;
use bald_input_types::{FileRef, GlobalId, InputSectionId, ObjectFile};
use bald_parallel_write::prefetch_read;
use bald_resolve_types::{Definition, DynamicSource, Resolution};
use bald_section_class::names::identifier_prefix;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// Export nomination and GC retention have different GNU marker policies.
pub struct DynamicGlobals {
    pub cache: Vec<Option<GlobalId>>,
    marker_roots: Option<Vec<Option<GlobalId>>>,
}

impl DynamicGlobals {
    pub fn roots(&self) -> &[Option<GlobalId>] {
        self.marker_roots.as_deref().unwrap_or(&self.cache)
    }
}

/// Reuse the complete name lookup list for exports, while GNU automatic
/// markers nominated only by DSO definitions do not root their sections.
pub fn dynamic_globals(
    resolution: &mut Resolution<'_>,
    dsos: &[bald_dynamic::SharedObject<'_>],
    needed: &[bald_dynamic::SharedObject<'_>],
    (lld, enabled, keep_exported): (bool, bool, bool),
) -> DynamicGlobals {
    let mut result = DynamicGlobals {
        cache: std::mem::take(&mut resolution.dso_name_globals),
        marker_roots: None,
    };
    if !enabled || keep_exported || dsos.is_empty() {
        result.marker_roots = (!result.cache.is_empty()).then(Vec::new);
        return result;
    }
    if result.cache.is_empty() {
        result.cache = bald_dynamic::export_candidate_names(dsos, needed)
            .par_iter()
            .map(|name| resolution.lookup_idx(name))
            .collect();
    }
    if resolution.start_stop_defined.is_empty() {
        return result;
    }
    let mut marker_ids = None;
    let mut candidates = Vec::new();
    let mut position = 0;
    for dso in dsos.iter().chain(needed) {
        let references = dso
            .refs
            .iter()
            .filter(|reference| reference.kind != bald_dynamic::DsoRefKind::Needed)
            .count();
        // GNU definitions may nominate markers without retaining storage;
        // actual references use the old root list directly. LLD does neither.
        let count = dso.defs.len() + if lld { references } else { 0 };
        for offset in position..position + count {
            let Some(id) = result.cache[offset] else {
                continue;
            };
            let global = &resolution.globals[id.index()];
            if !matches!(global.def, Definition::LinkerDefined) {
                continue;
            }
            let markers: &FxHashSet<GlobalId> = marker_ids.get_or_insert_with(|| {
                resolution
                    .start_stop_defined
                    .iter()
                    .copied()
                    .filter(|&id| !resolution.is_defsym_alias(id))
                    .collect()
            });
            if markers.contains(&id) {
                candidates.push((offset, global.name));
            }
        }
        position += dso.defs.len() + references;
    }
    if candidates.is_empty() {
        return result;
    }
    let referenced: FxHashSet<_> = dsos
        .iter()
        .chain(needed)
        .flat_map(|dso| &dso.refs)
        .filter(|reference| !lld && reference.kind != bald_dynamic::DsoRefKind::Needed)
        .map(|reference| reference.name)
        .collect();
    for (position, name) in candidates {
        if lld || !referenced.contains(name) {
            result
                .marker_roots
                .get_or_insert_with(|| result.cache.clone())[position] = None;
        }
    }
    result
}

/// The linker-defined markers and what they select.
pub struct StartStop<'a> {
    /// Marker globals, sorted, with the index of the section name each
    /// selects in `names`.
    markers: Vec<(GlobalId, u32)>,
    /// One bit per marker's global index modulo 64, to rule symbols out
    /// before the search.
    filter: u64,
    names: Vec<&'a [u8]>,
    /// Per name, the input sections it selects.
    pub targets: Vec<Vec<InputSectionId>>,
}

/// The markers the link defined itself, each with the index of the section
/// name it selects in the names that come with them.
fn defined_markers<'a>(
    resolution: &Resolution<'a>,
    include_renamed: bool,
) -> (Vec<(GlobalId, u32)>, Vec<&'a [u8]>) {
    // Resolve records the (rare) start/stop encapsulation globals as it
    // defines them, so this reads a short list instead of scanning every
    // global in the link.
    let mut names: Vec<&[u8]> = Vec::new();
    let mut markers: Vec<(GlobalId, u32)> = Vec::new();
    for &gi in &resolution.start_stop_defined {
        let global = &resolution.globals[gi.index()];
        if !matches!(global.def, Definition::LinkerDefined) || resolution.is_defsym_alias(gi) {
            continue;
        }
        let Some(suffix) = bald_resolve_types::start_stop_suffix(global.name) else {
            continue;
        };
        let name = resolution.start_stop_section(suffix);
        // --start-stop synthesizes non-identifier markers without making
        // their sections GC roots. They still become undefined if collected.
        if !include_renamed && name != suffix {
            continue;
        }
        let index = names.iter().position(|n| *n == name).unwrap_or_else(|| {
            names.push(name);
            names.len() - 1
        });
        markers.push((gi, index as u32));
    }
    (markers, names)
}

/// Leave the markers whose sections were all collected undefined (weak),
/// in GNU mode. LLD shared links preserve eligible dynamic references.
pub fn unbracket_collected(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    resolution: &mut Resolution,
    lld_shared: bool,
    no_undefined: bool,
    unresolved: Unresolved,
    script: Option<&bald_script_sections::Sections>,
) {
    let (markers, names) = defined_markers(resolution, true);
    if markers.is_empty() {
        return;
    }
    let mut live = surviving_names(files, discarded, &names);
    keep_explicit(script, &names, &mut live);
    restore_markers(
        files,
        resolution,
        markers,
        &live,
        lld_shared,
        no_undefined,
        unresolved,
    );
}

fn restore_markers(
    files: &[FileRef],
    resolution: &mut Resolution,
    markers: Vec<(GlobalId, u32)>,
    live: &[bool],
    lld_shared: bool,
    no_undefined: bool,
    unresolved: Unresolved,
) {
    let allow_dynamic = (!no_undefined
        || matches!(
            unresolved,
            Unresolved::IgnoreAll | Unresolved::IgnoreInObjectFiles
        ))
        && !matches!(
            unresolved,
            Unresolved::ReportAll | Unresolved::IgnoreInSharedLibs
        );
    // Restore input visibility once, only for collected markers in LLD DSOs.
    let mut visibility: FxHashMap<GlobalId, u8> = if lld_shared {
        markers
            .iter()
            .filter(|(_, name)| !live[*name as usize])
            .map(|&(gi, _)| (gi, 0))
            .collect()
    } else {
        FxHashMap::default()
    };
    if !visibility.is_empty() {
        let filter = visibility
            .keys()
            .fold(0u64, |bits, gi| bits | 1u64 << (gi.index() % 64));
        for (fi, object) in files.iter().enumerate() {
            for (slot, id) in resolution.file_globals[fi].iter().enumerate() {
                if filter & (1u64 << (id.index() % 64)) == 0 {
                    continue;
                }
                if let Some(old) = visibility.get_mut(id) {
                    let input = object.symbols[object.first_global + slot].st_other & 3;
                    if input != 0 {
                        *old = if *old == 0 { input } else { (*old).min(input) };
                    }
                }
            }
        }
    }
    for (gi, name) in markers {
        if !live[name as usize] {
            let global = &mut resolution.globals[gi.index()];
            global.def = Definition::WeakUndef;
            global.rank = bald_resolve_types::RANK_UNDEF;
            if !resolution.undefined.contains(&gi) {
                resolution.undefined.push(gi);
            }
            if lld_shared {
                // Undo the synthesized marker visibility; explicit input
                // declarations still constrain an undefined dynamic reference.
                global.visibility = visibility[&gi];
                let weak = global.strong_ref.is_none();
                if global.visibility == 0 && (allow_dynamic || weak) {
                    global.def = Definition::Dynamic {
                        source: DynamicSource::UNRESOLVED,
                        sym_type: global.undef_type,
                        size: 0,
                        weak,
                    };
                    if !weak {
                        resolution.strong_dynamic_references.push(gi);
                    }
                }
            }
        }
    }
}

/// Weak markers name output sections, even when a script renames their inputs.
pub fn unbracket_script(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    resolution: &mut Resolution,
    script: &bald_script_sections::Sections,
    lld_shared: bool,
    no_undefined: bool,
    unresolved: Unresolved,
) {
    let (mut markers, names) = defined_markers(resolution, true);
    markers.retain(|(id, _)| resolution.globals[id.index()].strong_ref.is_none());
    if markers.is_empty() {
        return;
    }
    let mut live = vec![false; names.len()];
    keep_explicit(Some(script), &names, &mut live);
    for (fi, file) in files.iter().enumerate() {
        for (si, header) in file.sections.iter().enumerate().skip(1) {
            if header.sh_flags & SHF_ALLOC == 0
                || discarded[fi].as_ref().is_some_and(|mask| mask[si])
            {
                continue;
            }
            let input = file.section_name(header);
            let output = match bald_layout_bin_names::script_place::<true>(
                script,
                file,
                input,
                header.sh_flags,
            ) {
                Some(bald_script_sections::Place::Discard) => continue,
                Some(bald_script_sections::Place::Into { name, .. }) => name,
                None => input,
            };
            if (script.lld || input == output)
                && let Some(index) = names.iter().position(|name| *name == output)
            {
                live[index] = true;
            }
        }
    }
    restore_markers(
        files,
        resolution,
        markers,
        &live,
        lld_shared,
        no_undefined,
        unresolved,
    );
}

/// LLD defines encapsulation bounds for an explicit identifier description,
/// including when it contributes no input payload.
fn keep_explicit(
    script: Option<&bald_script_sections::Sections>,
    names: &[&[u8]],
    live: &mut [bool],
) {
    let Some(script) = script.filter(|script| script.lld) else {
        return;
    };
    for (index, command) in script.commands().iter().enumerate() {
        if !script.dropped(index)
            && let bald_script_sections::Command::Output(output) = command
            && let Some(index) = names
                .iter()
                .position(|name| *name == output.name.as_bytes())
        {
            live[index] = true;
        }
    }
}

impl<'a> StartStop<'a> {
    /// The markers the link defined itself, and the sections they select.
    pub fn new(files: &[FileRef], resolution: &Resolution<'a>) -> Self {
        Self::with_script(files, resolution, None)
    }

    pub fn with_script(
        files: &[FileRef],
        resolution: &Resolution<'a>,
        script: Option<&bald_script_sections::Sections>,
    ) -> Self {
        Self::with_policy(files, resolution, script, false)
    }

    pub fn with_policy(
        files: &[FileRef],
        resolution: &Resolution<'a>,
        script: Option<&bald_script_sections::Sections>,
        include_link_order: bool,
    ) -> Self {
        let (mut markers, mut names) = defined_markers(resolution, false);
        if let Some(script) = script {
            for (name, provide, _) in script.symbols() {
                if !script.lld && !provide {
                    continue;
                }
                let Some(global) = resolution.lookup_idx(name) else {
                    continue;
                };
                if !matches!(
                    resolution.globals[global.index()].def,
                    Definition::LinkerDefined
                        | Definition::Absolute { .. }
                        | Definition::Section(_)
                ) || markers.iter().any(|&(known, _)| known == global)
                {
                    continue;
                }
                let Some(suffix) =
                    bald_resolve_types::start_stop_target(resolution.globals[global.index()].name)
                else {
                    continue;
                };
                let index = names
                    .iter()
                    .position(|known| *known == suffix)
                    .unwrap_or_else(|| {
                        names.push(suffix);
                        names.len() - 1
                    });
                markers.push((global, index as u32));
            }
        }
        markers.sort_unstable_by_key(|&(gi, _)| gi.index());
        let filter = (markers.iter()).fold(0, |bits, (gi, _)| bits | 1u64 << (gi.index() % 64));
        let mut targets = vec![Vec::new(); names.len()];
        for (index, section) in selected(files, &names, include_link_order) {
            targets[index].push(section);
        }
        Self {
            markers,
            filter,
            names,
            targets,
        }
    }

    /// LLD always applies marker retention to glibc identifier sets.
    pub fn libc_only(&mut self) {
        self.markers
            .retain(|&(_, name)| self.names[name as usize].starts_with(b"__libc_"));
        self.filter = self
            .markers
            .iter()
            .fold(0, |bits, (id, _)| bits | 1u64 << (id.index() % 64));
        for (name, targets) in self.names.iter().zip(&mut self.targets) {
            if !name.starts_with(b"__libc_") {
                targets.clear();
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.markers.is_empty()
    }

    /// Only loader-visible markers root their sections merely by export.
    /// Hidden or version-local markers still need a live referring section.
    /// Returns whether all targets were rooted, making edges redundant.
    pub fn root_exports(
        &self,
        resolution: &Resolution<'_>,
        script: Option<&bald_version_script::VersionScript>,
        roots: &mut Vec<InputSectionId>,
    ) -> bool {
        let mut rooted = vec![false; self.targets.len()];
        for &(id, name) in &self.markers {
            let global = &resolution.globals[id.index()];
            if matches!(global.visibility(), 0 | 3)
                && script.is_none_or(|script| {
                    script
                        .classify_global(&resolution.globals, id.index(), global.name, true)
                        .is_some()
                })
            {
                rooted[name as usize] = true;
            }
        }
        self.root(&rooted, roots)
    }

    /// An executable exports the markers its shared libraries name (in
    /// `dynamic_globals`), and GNU ld keeps an export's sections.
    pub fn root_dynamic(
        &self,
        dynamic_globals: &[Option<GlobalId>],
        roots: &mut Vec<InputSectionId>,
    ) -> bool {
        let mut rooted = vec![false; self.targets.len()];
        for &global in dynamic_globals.iter().flatten() {
            if let Some(name) = self.marker(global) {
                rooted[name as usize] = true;
            }
        }
        self.root(&rooted, roots)
    }

    /// Root the targets of each `rooted` name; whether that was all of them.
    fn root(&self, rooted: &[bool], roots: &mut Vec<InputSectionId>) -> bool {
        for (targets, &exported) in self.targets.iter().zip(rooted) {
            if exported {
                roots.extend(targets);
            }
        }
        rooted.iter().all(|&exported| exported)
    }

    /// The index in `targets` of what a marker global selects.
    pub fn marker(&self, gi: GlobalId) -> Option<u32> {
        if self.filter & 1u64 << (gi.index() % 64) == 0 {
            return None;
        }
        let at = (self.markers).binary_search_by_key(&gi.index(), |(g, _)| g.index());
        at.ok().map(|at| self.markers[at].1)
    }

    /// Each allocated section that refers to a marker, with the name its
    /// marker selects.
    pub fn referrers(
        &self,
        files: &[FileRef],
        resolution: &Resolution,
        pre: &GcPre,
    ) -> Vec<(InputSectionId, u32)> {
        if self.is_empty() {
            return Vec::new();
        }
        (files.par_iter().enumerate())
            .flat_map_iter(|(fi, obj)| {
                // The dense indices the file's edges give its referenced
                // markers: the rank of their bits in `referenced`.
                let globals = resolution.file_globals.get(fi).map_or(&[][..], |g| &g[..]);
                let mut dense: Vec<(u32, u32)> = Vec::new();
                let mut rank = 0u32;
                for (word_index, &word) in pre.referenced[fi].iter().enumerate() {
                    let mut bits = word;
                    while bits != 0 {
                        let symbol = word_index * 64 + bits.trailing_zeros() as usize;
                        bits &= bits - 1;
                        let name = (symbol.checked_sub(obj.first_global))
                            .and_then(|local| globals.get(local))
                            .and_then(|&gi| self.marker(gi));
                        if let Some(name) = name {
                            dense.push((rank, name));
                        }
                        rank += 1;
                    }
                }
                let mut found = Vec::new();
                if dense.is_empty() {
                    return found;
                }
                let graph = &pre.per_file[fi];
                let offsets = graph.offsets();
                for si in 0..graph.section_count() {
                    let edges = &graph.edges()[offsets[si] as usize..offsets[si + 1] as usize];
                    let section = InputSectionId::from_usize_unchecked(fi, si);
                    for edge in edges {
                        if let GcEdgeTarget::Global(index) = edge.target()
                            && let Some(&(_, name)) =
                                dense.iter().find(|&&(d, _)| d as usize == index)
                        {
                            found.push((section, name));
                        }
                    }
                }
                found
            })
            .collect()
    }
}

/// The allocated sections named as `names` are, as (name index, section):
/// what their markers select. A SHF_LINK_ORDER section hangs off another
/// instead, as in lld, and counts only with `link_order`.
fn name_lengths(names: &[&[u8]]) -> u64 {
    names
        .iter()
        .fold(0, |bits, name| bits | 1u64 << name.len().min(63))
}

fn may_select(object: &ObjectFile<'_>, name: &[u8], link_order: bool) -> bool {
    !name.first().is_some_and(identifier_prefix)
        || if link_order {
            object.section_features.may_have_identifier(name)
        } else {
            object.section_features.may_have_root_identifier(name)
        }
}

fn surviving_names(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    names: &[&[u8]],
) -> Vec<bool> {
    if names.is_empty() {
        return Vec::new();
    }
    if names.len() > 64 {
        let mut live = vec![false; names.len()];
        for (name, section) in selected(files, names, true) {
            let (file, index) = (section.file().index(), section.section().index());
            live[name] |= !discarded[file].as_ref().is_some_and(|mask| mask[index]);
        }
        return live;
    }
    let lengths = name_lengths(names);
    let live = files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let possible = names.iter().enumerate().fold(0, |bits, (index, name)| {
                bits | if may_select(obj, name, true) {
                    1u64 << index
                } else {
                    0
                }
            });
            if possible == 0 {
                return 0;
            }
            let mut live = 0u64;
            for (name, section) in selected_file(fi, obj, names, true, lengths) {
                if !discarded[fi]
                    .as_ref()
                    .is_some_and(|mask| mask[section.section().index()])
                {
                    live |= 1u64 << name;
                    if live == possible {
                        break;
                    }
                }
            }
            live
        })
        .reduce(|| 0, |left, right| left | right);
    (0..names.len())
        .map(|name| live & (1u64 << name) != 0)
        .collect()
}

fn selected(files: &[FileRef], names: &[&[u8]], link_order: bool) -> Vec<(usize, InputSectionId)> {
    if names.is_empty() {
        return Vec::new();
    }
    let lengths = name_lengths(names);
    files
        .par_iter()
        .enumerate()
        .filter(|(_, obj)| names.iter().any(|name| may_select(obj, name, link_order)))
        .flat_map_iter(|(fi, obj)| selected_file(fi, obj, names, link_order, lengths))
        .collect()
}

fn selected_file<'a>(
    fi: usize,
    obj: &'a ObjectFile<'_>,
    names: &'a [&[u8]],
    link_order: bool,
    lengths: u64,
) -> impl Iterator<Item = (usize, InputSectionId)> + 'a {
    // Cached lengths reject most sections without reading headers or names.
    let may_match = move |length: Option<usize>| {
        length.is_none_or(|length| lengths & 1u64 << length.min(63) != 0)
    };
    // The length test, then SHF_ALLOC from the dense class
    // table: the unmeasured relocation and symbol tables pass
    // the length test and are never allocated.
    let candidate = move |si: usize| {
        let shdr = obj.sections.get(si)?;
        (obj.sec_name_lens
            .get(si)
            .is_none_or(|length| may_match(length.get()))
            && obj
                .sec_class
                .get(si)
                .map_or(shdr.sh_flags & SHF_ALLOC != 0, |class| class.alloc()))
        .then_some(shdr)
    };
    // Sparse candidates defeat the hardware prefetcher: each
    // section's test runs `AHEAD` sections early, prefetching
    // a candidate's header, and its result waits in a ring.
    const AHEAD: usize = 8;
    let mut ring = [false; AHEAD];
    for (si, slot) in ring.iter_mut().enumerate() {
        *slot = candidate(si).inspect(|shdr| prefetch_read(*shdr)).is_some();
    }
    (0..obj.sections.len()).filter_map(move |si| {
        let ahead = candidate(si + AHEAD);
        if let Some(shdr) = ahead {
            prefetch_read(shdr);
        }
        let here = std::mem::replace(&mut ring[si % AHEAD], ahead.is_some());
        let shdr = obj.sections.get(si).filter(|_| here)?;
        if !link_order && shdr.sh_flags & SHF_LINK_ORDER != 0 {
            return None;
        }
        let name = obj.section_name(shdr);
        let index = names.iter().position(|n| *n == name)?;
        Some((index, InputSectionId::from_usize_unchecked(fi, si)))
    })
}

/// Collected executable markers import real DSO providers; missing providers
/// remain ordinary undefined references and must reach undefined diagnostics.
pub fn unbind_unprovided_markers(
    resolution: &mut Resolution<'_>,
    dsos: &[bald_dynamic::SharedObject<'_>],
) {
    let mut changed = false;
    for &id in &resolution.start_stop_defined {
        let global = &mut resolution.globals[id.index()];
        if matches!(global.def, Definition::Dynamic { source, .. } if source == DynamicSource::UNRESOLVED)
            && !dsos.iter().any(|dso| dso.defs.contains_key(global.name))
        {
            global.def = Definition::WeakUndef;
            global.rank = bald_resolve_types::RANK_UNDEF;
            if !resolution.undefined.contains(&id) {
                resolution.undefined.push(id);
            }
            changed = true;
        }
    }
    if changed {
        resolution.strong_dynamic_references.retain(|id| {
            matches!(
                resolution.globals[id.index()].def,
                Definition::Dynamic { .. }
            )
        });
    }
}
