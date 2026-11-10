//! LLD reports a recursively extracted member when its read completes.
use bald_resolve_extract_types::{WhyExtract, WhyReferrer};
use rustc_hash::FxHashMap;

pub(super) fn reorder(records: &mut [WhyExtract<'_>], frontiers: &[usize]) {
    order(records, |child, parent| child <= frontiers[parent]);
}

fn order(records: &mut [WhyExtract<'_>], immediate: impl Fn(usize, usize) -> bool) {
    let members: FxHashMap<_, _> = records.iter().enumerate().map(|(i, record)| (record.member, i)).collect();
    let mut children = vec![Vec::new(); records.len()];
    let mut nested = vec![false; records.len()];
    for (i, record) in records.iter().enumerate() {
        if let WhyReferrer::File(parent) = record.referrer
            && let Some(&at) = members.get(&parent)
            && at < i
            && immediate(record.member.index(), parent.index())
        {
            children[at].push(i);
            nested[i] = true;
        }
    }
    let mut stack = Vec::new();
    let mut ordered = Vec::with_capacity(records.len());
    for (root, &is_nested) in nested.iter().enumerate() {
        if is_nested {
            continue;
        }
        stack.push((root, false));
        while let Some((i, complete)) = stack.pop() {
            if complete {
                let record = &records[i];
                ordered.push(WhyExtract { member: record.member, referrer: record.referrer, symbol: record.symbol });
            } else {
                stack.push((i, true));
                stack.extend(children[i].iter().rev().map(|&child| (child, false)));
            }
        }
    }
    for (record, completed) in records.iter_mut().zip(ordered) {
        *record = completed;
    }
}

#[cfg(test)]
mod tests {
    use super::order;
    use bald_input_types::FileId;
    use bald_resolve_extract_types::{WhyExtract, WhyReferrer};

    fn record(member: usize, parent: usize) -> WhyExtract<'static> {
        WhyExtract {
            member: FileId::from_usize_unchecked(member),
            referrer: WhyReferrer::File(FileId::from_usize_unchecked(parent)),
            symbol: b"symbol",
        }
    }

    #[test]
    fn nested_reads_complete_before_their_parent_without_reversing_roots() {
        let mut records = vec![record(1, 0), record(2, 1), record(3, 2), record(4, 0), record(5, 4)];
        order(&mut records, |_, _| true);
        assert_eq!(records.iter().map(|r| r.member.index()).collect::<Vec<_>>(), [3, 2, 1, 5, 4]);
    }

    #[test]
    fn a_reference_to_an_archive_not_yet_read_completes_later() {
        let mut records = vec![record(1, 0), record(2, 1), record(3, 2), record(4, 0), record(5, 4), record(6, 1)];
        order(&mut records, |child, _| child != 6);
        assert_eq!(records.iter().map(|r| r.member.index()).collect::<Vec<_>>(), [3, 2, 1, 5, 4, 6]);
    }
}
