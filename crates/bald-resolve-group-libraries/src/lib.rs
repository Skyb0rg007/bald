//! GNU ld's --as-needed libraries in a group: the group pass at which each is kept.
use bald_input_name::NameHashKeys;
use bald_input_types::LazySym;
use bald_resolve_extract_chosen::Chosen;
use bald_resolve_extract_demand::{DemandScan, at_group_read, at_read_with_kept};
use bald_resolve_extract_seed_inputs::FileSeed;
use bald_resolve_extract_types::group_input::Input;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::LazyTable;
use bald_resolve_scan_order::Visit;
use rustc_hash::FxHashMap;
/// The last query point, the shown inputs by read, and how far the shown
/// inputs and the members (by visit) are reached.
type Window = (Visit, Vec<(Visit, usize)>, usize, usize);
#[derive(Default)]
pub struct Libraries {
    pub passes: Vec<Option<u32>>,
    scan: Option<Box<Option<DemandScan>>>,
}
impl Libraries {
    pub fn new<'link, T: ExtractionInput<'link>>(
        keys: &NameHashKeys,
        files: &[T],
        seeds: &[FileSeed<'link, '_>],
        lazy: &LazyTable,
        live: &[bool],
        scan: &mut Option<DemandScan>,
    ) -> Self {
        if lazy.order().is_lld()
            || !lazy.order().has_explicit_groups()
            || !files.iter().zip(seeds).any(|(file, seed)| {
                file.grouped() && seed.as_needed && (!seed.queue.is_empty() || !seed.codegen_shadows.is_empty())
            })
        {
            return Self::default();
        }
        let common = files.iter().zip(live).any(|(file, &live)| {
            live && match file.extraction_view() {
                ExtractionView::Object(obj) => obj.symbols.iter().skip(obj.first_global).any(|s| s.is_common()),
                ExtractionView::Summary { syms, .. } => syms.iter().any(|s| matches!(s, LazySym::Common(_))),
                ExtractionView::Dso(_) => false,
            }
        });
        let mut result = Self {
            passes: seeds.iter().map(|seed| (!seed.as_needed).then_some(0)).collect(),
            scan: Some(DemandScan::for_group_libraries(keys, files, live, scan)),
        };
        let mut kept = Vec::new();
        let mut views = result.inputs(files);
        for (input, _) in seeds.iter().enumerate().filter(|(_, seed)| seed.as_needed) {
            views[input].visible = true;
            let needed = at_read_with_kept(keys, &views, input, live, result.scan.as_deref_mut().unwrap(), &kept);
            result.passes[input] = needed.then_some(0);
            kept.extend((needed && !common).then_some(input));
            views[input].visible = needed;
        }
        result
    }
    pub fn inputs<'a, T>(&self, files: &'a [T]) -> Vec<Input<'a, T>> {
        files
            .iter()
            .zip(&self.passes)
            .map(|(file, &pass)| Input { file, visible: pass.is_some(), pass: pass.unwrap_or(0) })
            .collect()
    }
    pub fn update<'link, T: ExtractionInput<'link>>(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        live: &[bool],
        chosen: &Chosen<'_>,
    ) -> bool {
        let Some(visits) = chosen.visits().filter(|_| !self.passes.is_empty()) else {
            return false;
        };
        let never = self.scan.as_deref_mut().and_then(Option::as_mut).map(|scan| scan.focus_on(keys, files, live));
        let mut changed = false;
        let mut last_by_rank: FxHashMap<u32, u32> = FxHashMap::default();
        for visit in visits {
            let (rank, pass) = visit.group_pass();
            let last = last_by_rank.entry(rank).or_insert(0);
            *last = (*last).max(pass);
        }
        let last_pass = visits.iter().map(|visit| visit.group_pass().1).max().unwrap_or(0) + 1;
        let reads: Vec<_> = (0..files.len()).map(|index| lazy.order().read(index)).collect();
        let kinds: Vec<(bool, bool)> = (files.iter())
            .map(|file| match file.extraction_view() {
                ExtractionView::Summary { lazy: true, .. } => (true, false),
                ExtractionView::Dso(_) => (false, true),
                ExtractionView::Object(_) | ExtractionView::Summary { .. } => (false, false),
            })
            .collect();
        let mut before = vec![false; files.len()];
        let mut views = self.inputs(files);
        // Members in the order their visits come: a later query point
        // reaches more of them.
        let mut by_visit: Vec<(Visit, usize)> =
            (0..files.len()).filter(|&index| kinds[index].0).map(|index| (visits[index], index)).collect();
        by_visit.sort_unstable();
        // The views and `before` of the last query point, and the shown inputs
        // by read; `None` once a library is kept.
        let mut window: Option<Window> = None;
        for pass in 0..=last_pass {
            for (input, file) in files.iter().enumerate() {
                if self.passes[input].is_some() || !file.grouped() || never.as_ref().is_some_and(|never| never[input]) {
                    continue;
                }
                let rank = reads[input].group_pass().0;
                if pass > last_by_rank.get(&rank).copied().unwrap_or(0) + 1 {
                    continue;
                }
                let at = reads[input].with_group_pass(pass);
                let joins = |index: usize, visible: bool| {
                    let (member, dso) = kinds[index];
                    live[index] && (!member || visits[index] <= at) && visible && !dso
                };
                match &mut window {
                    // Within a pass the query point only moves on: only
                    // inputs it passes since the last one change.
                    Some((last, by_read, read, visit)) if *last <= at => {
                        while let Some(&(key, index)) = by_read.get(*read).filter(|&&(key, _)| key <= at) {
                            views[index].visible = true;
                            before[index] = joins(index, key <= at);
                            *read += 1;
                        }
                        while let Some(&(_, index)) = by_visit.get(*visit).filter(|&&(key, _)| key <= at) {
                            before[index] = joins(index, views[index].visible);
                            *visit += 1;
                        }
                        *last = at;
                    }
                    _ => {
                        let mut by_read = Vec::new();
                        for (index, (view, before)) in views.iter_mut().zip(&mut before).enumerate() {
                            let (shown, pass) = (self.passes[index].is_some(), self.passes[index].unwrap_or(0));
                            let key = reads[index].with_group_pass(pass);
                            view.visible = shown && key <= at;
                            view.pass = pass;
                            *before = joins(index, view.visible);
                            if shown {
                                by_read.push((key, index));
                            }
                        }
                        by_read.sort_unstable();
                        let read = by_read.partition_point(|&(key, _)| key <= at);
                        let visit = by_visit.partition_point(|&(key, _)| key <= at);
                        window = Some((at, by_read, read, visit));
                    }
                }
                views[input].visible = true;
                views[input].pass = pass;
                let scan = self.scan.as_deref_mut().unwrap();
                scan.as_mut().unwrap().prepare_group_query(&before);
                let kept = at_group_read(keys, &views, input, &before, scan);
                (views[input].visible, views[input].pass) = (false, 0);
                if kept {
                    self.passes[input] = Some(pass);
                    changed = true;
                    window = None;
                }
            }
        }
        if let Some(scan) = self.scan.as_deref_mut().and_then(Option::as_mut) {
            scan.unfocus();
        }
        changed
    }
}
/// A selection's live inputs, extraction order and recorded triggers.
type Selected<'s> = (&'s [bool], &'s [usize], Option<&'s [(usize, usize)]>);
/// Whether showing the libraries `kept` newly keeps leaves the last
/// selection: none brings references to unread members, and none defines a
/// name that drew a selected member in (any of its names when no trigger is
/// known) or that a selected member holds as COMMON. Then replaying the
/// drain draws in the same members in the same order.
pub fn selection_stands<'a, 'link: 'a, T: ExtractionInput<'link>>(
    (keys, files, seeds, lazy): (&NameHashKeys, &[T], &[FileSeed<'link, '_>], &'a LazyTable),
    kept: &[usize],
    (live, order, triggers): Selected<'_>,
    entries: impl Fn(usize) -> &'a [Option<bald_resolve_lazy_table::EntryRef<'a>>],
) -> bool {
    let mut defined = rustc_hash::FxHashSet::default();
    for &library in kept {
        let ExtractionView::Dso(dso) = files[library].extraction_view() else {
            return false;
        };
        if seeds[library].queue.iter().any(|entry| !live[entry.target()]) {
            return false;
        }
        defined.extend(dso.defs.keys().filter_map(|name| lazy.entry_by_name(keys, name)).map(|entry| entry.key()));
    }
    let mut trigger = vec![usize::MAX; if triggers.is_some() { files.len() } else { 0 }];
    for &(member, key) in triggers.unwrap_or_default() {
        trigger[member] = key;
    }
    !order.iter().any(|&member| {
        let ExtractionView::Summary { syms, lazy: true, .. } = files[member].extraction_view() else {
            return false;
        };
        let key = trigger.get(member).copied().unwrap_or(usize::MAX);
        syms.iter().zip(entries(member)).any(|(symbol, entry)| {
            entry.is_some_and(|entry| {
                defined.contains(&entry.key())
                    && (key == usize::MAX || entry.key() == key || matches!(symbol, LazySym::Common(_)))
            })
        })
    })
}
