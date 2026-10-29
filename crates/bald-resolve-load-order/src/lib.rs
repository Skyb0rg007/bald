//! Exact load ranks only for native ownership shapes crossing eager inputs.
use bald_input_types::{FileRef, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_scan_order::{ScanOrder, Visit};

pub mod eligibility;

/// Standard object-then-library links retain speculative extraction. A lazy
/// input preceding an eager weak/common/COMDAT/linkonce definition can change
/// equal-rank ownership across that eager input and needs its exact frontier.
pub fn needed<'link>(files: &[impl ExtractionInput<'link>], gnu: bool, order: &ScanOrder) -> bool {
    let mut archive = false;
    let mut uncertain_dso = false;
    let mut unread = files.iter();
    while let Some(file) = unread.next() {
        match file.extraction_view() {
            ExtractionView::Summary { lazy: true, .. } => archive = true,
            ExtractionView::Object(object) if archive => {
                if !object.comdat_groups.is_empty()
                    || object.section_features.has_linkonce()
                    || object.symbols[object.first_global..].iter().any(|symbol| {
                        symbol.is_common()
                            || !symbol.is_undef() && symbol.binding() == bald_elf_types::STB_WEAK
                    })
                {
                    return true;
                }
            }
            ExtractionView::Summary {
                syms, lazy: false, ..
            } if archive => {
                if syms
                    .iter()
                    .any(|symbol| matches!(symbol, LazySym::Def(_) | LazySym::Common(_)))
                {
                    return true;
                }
            }
            // A later DSO can change regular binding at its load moment, even
            // when the participating COMMON or weak definition is still lazy.
            ExtractionView::Dso(dso) if gnu => {
                uncertain_dso |= dso.grouped || !dso.refs.is_empty() || !dso.needed.is_empty();
                if archive {
                    return uncertain_dso
                        || !eligibility::plain_native_inputs(files, order, unread.as_slice());
                }
            }
            ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => {
            }
        }
    }
    false
}

pub fn ranks(
    live: &[bool],
    extracted: &[usize],
    gnu: Option<&[Visit]>,
    lld: Option<&[usize]>,
) -> anyhow::Result<Vec<u32>> {
    anyhow::ensure!(
        live.len() < 0x8000_0000,
        "too many inputs for native load ranks"
    );
    let mut ordinal = vec![0u32; live.len()];
    for (index, &file) in extracted.iter().enumerate() {
        ordinal[file] = index as u32 + 1;
    }
    let mut order: Vec<usize> = (0..live.len()).filter(|&file| live[file]).collect();
    if let Some(frontiers) = lld {
        // Depth-first extraction normally supplies its exact monotone stream.
        // Merge it with eager arrivals instead of sorting the same chronology.
        let monotone = extracted
            .iter()
            .enumerate()
            .all(|(index, &file)| ordinal[file] == index as u32 + 1)
            && extracted
                .iter()
                .copied()
                .filter(|&file| live[file])
                .map(|file| frontiers[file])
                .is_sorted()
            && order
                .iter()
                .copied()
                .filter(|&file| ordinal[file] == 0)
                .map(|file| frontiers[file])
                .is_sorted();
        if monotone {
            order.clear();
            let mut members = extracted
                .iter()
                .copied()
                .filter(|&file| live[file])
                .peekable();
            for file in (0..live.len()).filter(|&file| live[file] && ordinal[file] == 0) {
                while members
                    .peek()
                    .is_some_and(|&member| frontiers[member] < frontiers[file])
                {
                    order.push(members.next().unwrap());
                }
                order.push(file);
            }
            order.extend(members);
        } else {
            order.sort_unstable_by_key(|&file| {
                (frontiers[file] as u128) << 64
                    | (u128::from(ordinal[file] != 0) << 63)
                    | u128::from(ordinal[file])
            });
        }
    } else {
        order.sort_unstable_by_key(|&file| gnu.unwrap()[file].sweep_key(ordinal[file]));
    }
    // The old ordinals are dead after ordering; reuse their allocation.
    ordinal.fill(0);
    for (index, file) in order.into_iter().enumerate() {
        ordinal[file] = index as u32 + 1;
    }
    Ok(ordinal)
}

/// Reorder only the ownership walk, retaining physical section concatenation.
/// Without exact eager frontiers, only the archive slots change order: any
/// eager ownership-sensitive input after them would have requested frontiers.
pub fn group_files(files: &[FileRef<'_>]) -> Option<Vec<usize>> {
    let exact = files
        .iter()
        .any(|file| file.origin.extraction_order() == 0 && file.origin.load_order() != 0);
    let sensitive = |file: usize| {
        !files[file].comdat_groups.is_empty() || files[file].section_features.has_linkonce()
    };
    let key = |file: usize| {
        if exact {
            files[file].origin.load_order()
        } else {
            files[file].origin.extraction_order()
        }
    };
    let selected =
        |file: usize| sensitive(file) && (exact || files[file].origin.extraction_order() != 0);
    let mut previous = 0;
    if (0..files.len()).filter(|&file| selected(file)).all(|file| {
        let rank = key(file);
        let forward = rank > previous;
        previous = rank;
        forward
    }) {
        return None;
    }
    let slots: Vec<usize> = (0..files.len()).filter(|&file| selected(file)).collect();
    let mut members = slots.clone();
    members.sort_unstable_by_key(|&file| key(file));
    let mut order: Vec<usize> = (0..files.len()).collect();
    for (slot, member) in slots.into_iter().zip(members) {
        order[slot] = member;
    }
    Some(order)
}

/// Dynamic dependency selection needs the same native load moments as binding.
/// Convert the existing per-link position vectors; physical layout stays put.
pub fn positions(ranks: Option<Vec<u32>>, files: &mut [usize], dsos: &mut [usize]) {
    if let Some(ranks) = ranks {
        for position in files.iter_mut().chain(dsos) {
            *position = ranks
                .get(*position)
                .map_or(ranks.len() + *position, |&rank| rank as usize);
        }
    }
}

// Standalone chronology utilities retained for their ordering/validation tests.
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
