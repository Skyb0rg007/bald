//! Physical overlap diagnostics and page-consistent implicit script LOAD groups.
use bald_layout_merge_types::OutputSection;

/// Backwards script order cannot allocate a second file page over bytes
/// already mapped at that virtual page. Allocate in VMA order and union
/// permission groups sharing a page, preserving distinct physical deltas.
/// A group that directly follows the lower one in script order and starts
/// past its end is laid out after it in the file either way, so it keeps
/// its own LOAD (and its own permissions) on the shared page, as in a
/// forward layout, unless a group out of script order maps that page too:
/// then every LOAD over the page is one, with all of its permissions.
/// Groups whose union would span the load image a script placed for
/// loading apart from its addresses (`AT`, `AT>`; `placed(section)`) stay
/// apart, as in lld: one LOAD over it would give that image's bytes twice,
/// the second time as this LOAD's filler.
pub fn backwards_pages(
    groups: &mut Vec<Vec<(usize, usize)>>,
    outputs: &[OutputSection],
    page: u64,
    placed: &dyn Fn(usize) -> bool,
) -> bool {
    let mut ordered: Vec<(usize, Vec<(usize, usize)>)> = std::mem::take(groups).into_iter().enumerate().collect();
    ordered.sort_by_key(|(_, group)| outputs[group[0].1].addr);
    // Each group's loaded bytes, by load address: (start, end, script
    // index, load address less address).
    let images: Vec<(u64, u64, usize, u64)> = ordered
        .iter()
        .flat_map(|(index, group)| {
            let loaded = move |&&(_, s): &&(usize, usize)| !outputs[s].is_nobits() && outputs[s].size != 0;
            group.iter().filter(loaded).filter(|&&(_, s)| placed(s)).map(move |&(_, s)| {
                let start = outputs[s].lma.get();
                (start, start.saturating_add(outputs[s].size), *index, start.wrapping_sub(outputs[s].addr))
            })
        })
        .collect();
    // Each group's pages: (first, last, script index).
    let pages: Vec<(u64, u64, usize)> = ordered
        .iter()
        .map(|(index, group)| {
            let low = group.iter().map(|&(_, s)| outputs[s].addr).min().unwrap();
            let high = group.iter().map(|&(_, s)| outputs[s].addr.saturating_add(outputs[s].size)).max().unwrap();
            (low / page, high.saturating_sub(1).max(low) / page, *index)
        })
        .collect();
    let span = |group: &[(usize, usize)]| {
        let loaded = group.iter().filter(|&&(_, s)| !outputs[s].is_nobits() && outputs[s].size != 0);
        loaded.fold((u64::MAX, 0), |(low, high), &(_, s)| {
            let start = outputs[s].lma.get();
            (low.min(start), high.max(start.saturating_add(outputs[s].size)))
        })
    };
    // The script indices of the groups each merged group holds.
    let mut members: Vec<Vec<usize>> = Vec::with_capacity(ordered.len());
    let mut merged: Vec<Vec<(usize, usize)>> = Vec::with_capacity(ordered.len());
    let mut end = 0u64;
    // Script-order index of the group last appended to `merged`.
    let mut last_index = usize::MAX;
    let mut coalesced = false;
    for (index, group) in ordered {
        let first = &outputs[group[0].1];
        let group_end = group.iter().map(|&(_, s)| outputs[s].addr.saturating_add(outputs[s].size)).max().unwrap();
        if let Some(previous) = merged.last_mut() {
            let lead = &outputs[previous[0].1];
            let same_page = end.saturating_sub(1) / page >= first.addr / page;
            // Laid out after the lower group in the file, it shares only
            // that group's last page, as in a forward layout; one that
            // starts inside the lower group's extent maps those pages again.
            // Only while the groups mapping that page, by address, are one
            // run of script order: no group out of order maps it too.
            let shared = first.addr / page;
            let own = members.last().unwrap();
            let alone = || {
                let on = pages.iter().filter(|&&(low, high, _)| low <= shared && shared <= high);
                on.map(|&(_, _, other)| other).collect::<Vec<_>>().windows(2).all(|w| w[0] + 1 == w[1])
            };
            let follows = last_index.checked_add(1) == Some(index) && first.addr >= end && alone();
            let ((low, high), (from, to)) = (span(previous), span(&group));
            let (low, high) = (low.min(from), high.max(to));
            let delta = lead.lma.get().wrapping_sub(lead.addr);
            let covers = || {
                images.iter().any(|&(start, end, other, apart)| {
                    apart != delta && other != index && !own.contains(&other) && start < high && low < end
                })
            };
            if same_page
                && !follows
                && lead.lma.get().wrapping_sub(lead.addr) == first.lma.get().wrapping_sub(first.addr)
                && !covers()
            {
                members.last_mut().unwrap().push(index);
                previous.extend(group);
                coalesced = true;
                end = end.max(group_end);
                last_index = index;
                continue;
            }
        }
        end = group_end;
        last_index = index;
        members.push(vec![index]);
        merged.push(group);
    }
    for group in &mut merged {
        group.sort_by_key(|&(_, s)| outputs[s].addr);
    }
    *groups = merged;
    coalesced
}

pub fn original_lmas(group: &[(usize, usize)], outputs: &[OutputSection], diagnostics: &mut Vec<(bool, String)>) {
    let mut previous: Option<(usize, u128)> = None;
    for &(_, index) in group {
        let section = &outputs[index];
        if section.is_nobits() || section.size == 0 {
            continue;
        }
        let start = u128::from(section.lma.get());
        let end = start + u128::from(section.size);
        if let Some((prior, prior_end)) = previous
            && start < prior_end
        {
            diagnostics.push((
                true,
                format!(
                    "section {} LMA [{start:#x},{:#x}] overlaps section {} LMA [{:#x},{:#x}]",
                    String::from_utf8_lossy(&section.name),
                    end - 1,
                    String::from_utf8_lossy(&outputs[prior].name),
                    outputs[prior].lma.get(),
                    prior_end - 1
                ),
            ));
        }
        if previous.is_none_or(|(_, prior_end)| end > prior_end) {
            previous = Some((index, end));
        }
    }
}
