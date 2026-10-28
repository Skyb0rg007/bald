//! Actual ELF input arrival, independent of archive position and GNU group rank.
use bald_elf_types::STB_WEAK;
use bald_input_materialize::PreParsed;
use bald_input_storage::LinkStorage;
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView, WhyExtract, WhyReferrer};
use bald_resolve_scan_order::{ScanOrder, Visit};
use rustc_hash::FxHashMap;

/// The LLD drain already knows which input it is reading. Record just that
/// chronology; no name lookups, input reads, or recursive scans are needed.
pub struct Arrival {
    eager: Vec<bool>,
    events: Vec<usize>,
    next: usize,
}
impl Arrival {
    pub fn new(eager: Vec<bool>) -> Self {
        Self {
            events: Vec::with_capacity(eager.len()),
            eager,
            next: 0,
        }
    }
    pub fn advance(&mut self, input: usize) {
        let stop = input.saturating_add(1).min(self.eager.len());
        while self.next < stop {
            if self.eager[self.next] {
                self.events.push(self.next);
            }
            self.next += 1;
        }
    }
    pub fn member(&mut self, member: usize) {
        self.events.push(member);
    }
    pub fn finish(mut self) -> Vec<usize> {
        self.advance(self.eager.len());
        self.events
    }
}

/// Merge regular input visits with the existing exact GNU member order.
pub fn gnu_order(live: &[bool], visits: &[Visit], members: &[usize]) -> Vec<usize> {
    let mut sequence = vec![0usize; live.len()];
    for (position, &member) in members.iter().enumerate() {
        sequence[member] = position + 1;
    }
    let mut events: Vec<_> = live
        .iter()
        .enumerate()
        .filter_map(|(i, &yes)| yes.then_some(i))
        .collect();
    events.sort_unstable_by_key(|&i| (visits[i], sequence[i]));
    events
}

/// Retained chronology must be a unique permutation of every live input.
pub fn complete(live: &[bool], order: &[usize]) -> bool {
    if order.len() != live.iter().filter(|&&yes| yes).count() {
        return false;
    }
    let mut seen = vec![false; live.len()];
    for &input in order {
        if !live.get(input).copied().unwrap_or(false) || seen[input] {
            return false;
        }
        seen[input] = true;
    }
    true
}

/// Only cross eager/archive ties can change command-position ownership.
/// The ordinary no-archive path never calls this predicate.
pub fn may_need<'link, T: ExtractionInput<'link>>(files: &[T]) -> bool {
    let mut lazy = false;
    let mut eager = false;
    let mut common = false;
    let mut dso = false;
    for file in files {
        match file.extraction_view() {
            ExtractionView::Object(obj) => {
                if !eager {
                    eager = !obj.comdat_groups.is_empty();
                    if !eager && !(common && dso) {
                        for symbol in &obj.symbols[obj.first_global..] {
                            if !symbol.is_undef() && symbol.binding() == STB_WEAK {
                                eager = true;
                                break;
                            }
                            common |= symbol.is_common();
                        }
                    }
                }
            }
            ExtractionView::Summary { lazy: true, .. } => lazy = true,
            ExtractionView::Dso(_) => dso = true,
            ExtractionView::Summary { .. } => {}
        }
        if lazy && (eager || (common && dso)) {
            return true;
        }
    }
    false
}

/// An extraction cause supplies a conservative latest arrival. If that
/// path already reaches the member before the regular definition, the
/// winner is unchanged and no ordered retry is needed. GNU backwards
/// group visits wait until the first pass has read every group input.
fn upper_bounds<'link, T: ExtractionInput<'link>>(
    files: &[T],
    why: &[WhyExtract<'_>],
    lld: bool,
) -> Vec<usize> {
    let order = ScanOrder::new(files);
    let mut upper = vec![usize::MAX; files.len()];
    for (i, file) in files.iter().enumerate() {
        if !matches!(
            file.extraction_view(),
            ExtractionView::Summary { lazy: true, .. }
        ) {
            upper[i] = i;
        }
    }
    for cause in why {
        let member = cause.member.index();
        let mut arrival = match cause.referrer {
            WhyReferrer::CommandLine => member,
            WhyReferrer::File(file) => {
                let from = file.index();
                let mut bound = upper[from].max(member);
                if !lld
                    && order.archive_start(member) < order.archive_start(from)
                    && order.read(member).group_pass().0 == order.read(from).group_pass().0
                {
                    let rank = order.read(from).group_pass().0;
                    bound = bound.max(
                        (from..files.len())
                            .take_while(|&i| order.read(i).group_pass().0 == rank)
                            .last()
                            .unwrap_or(from),
                    );
                }
                bound
            }
        };
        if arrival >= files.len() {
            arrival = usize::MAX;
        }
        upper[member] = upper[member].min(arrival);
    }
    upper
}

/// Called only for selected cross-eager/archive candidates. Existing mapped
/// bytes and prehashed parser slots are reused by the retry and materializer.
pub fn ambiguous<'link, T: ExtractionInput<'link>>(
    storage: &'link LinkStorage,
    files: &[T],
    live: &[bool],
    pre: &PreParsed<'link>,
    why: &[WhyExtract<'_>],
    lld: bool,
) -> bool {
    let mut weak = FxHashMap::default();
    let mut groups = FxHashMap::default();
    let dsos = files
        .iter()
        .any(|f| matches!(f.extraction_view(), ExtractionView::Dso(_)));
    for (i, file) in files.iter().enumerate() {
        if let ExtractionView::Object(obj) = file.extraction_view() {
            for group in obj.comdat_groups.iter().filter(|g| g.comdat) {
                groups.entry((group.confirm, group.sig_len)).or_insert(i);
            }
            for symbol in &obj.symbols[obj.first_global..] {
                if !symbol.is_undef()
                    && (symbol.binding() == STB_WEAK || (dsos && symbol.is_common()))
                {
                    weak.entry(obj.sym_name(symbol)).or_insert(i);
                }
            }
        }
    }
    if weak.is_empty() && groups.is_empty() {
        return false;
    }
    let upper = upper_bounds(files, why, lld);
    for (i, file) in files.iter().enumerate().filter(|&(i, _)| live[i]) {
        let ExtractionView::Summary {
            name,
            data,
            syms,
            meta,
            lazy: true,
            ..
        } = file.extraction_view()
        else {
            continue;
        };
        if syms.iter().any(|symbol| {
            matches!(symbol, LazySym::Def(name)
            if weak.get(name).is_some_and(|&regular| i < regular && upper[i] >= regular))
        }) {
            return true;
        }
        if groups
            .values()
            .all(|&regular| i >= regular || upper[i] < regular)
        {
            continue;
        }
        pre.remember_globals(i, meta);
        let Some(obj) = pre.fill(
            storage,
            i,
            name,
            data,
            (file.archive_name_len(), file.rank()),
        ) else {
            continue;
        };
        if obj.comdat_groups.iter().any(|group| {
            group.comdat
                && groups
                    .get(&(group.confirm, group.sig_len))
                    .is_some_and(|&regular| i < regular && upper[i] >= regular)
        }) {
            return true;
        }
    }
    false
}
