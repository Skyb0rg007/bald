//! Physical overlap diagnostics and page-consistent implicit script LOAD groups.
use bald_layout_merge_types::OutputSection;

/// Backwards script order cannot allocate a second file page over bytes
/// already mapped at that virtual page. Allocate in VMA order and union
/// permission groups sharing a page, preserving distinct physical deltas.
pub fn backwards_pages(groups: &mut Vec<Vec<(usize, usize)>>, outputs: &[OutputSection], page: u64) -> bool {
    groups.sort_by_key(|group| outputs[group[0].1].addr);
    let mut merged: Vec<Vec<(usize, usize)>> = Vec::with_capacity(groups.len());
    let mut end = 0u64;
    let mut coalesced = false;
    for group in std::mem::take(groups) {
        let first = &outputs[group[0].1];
        let group_end = group.iter().map(|&(_, s)| outputs[s].addr.saturating_add(outputs[s].size)).max().unwrap();
        if let Some(previous) = merged.last_mut() {
            let lead = &outputs[previous[0].1];
            let same_page = end.saturating_sub(1) / page >= first.addr / page;
            if same_page && lead.lma.get().wrapping_sub(lead.addr) == first.lma.get().wrapping_sub(first.addr) {
                previous.extend(group);
                coalesced = true;
                end = end.max(group_end);
                continue;
            }
        }
        end = group_end;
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
