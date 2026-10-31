use bald_layout_script_types::{ScriptItem, ScriptOrderGroup};
/// Put slot-table contents first when the description has no prefix commands.
/// Notes and `.eh_frame` retain their pattern positions.
pub fn own_contents_first(
    items: &mut Vec<ScriptItem>,
    order_groups: &mut [ScriptOrderGroup],
    name: &'static [u8],
) {
    if name == b".eh_frame" {
        return;
    }
    let Some(from) = items
        .iter()
        .position(|item| matches!(item, ScriptItem::Synthetic { name: n } if *n == name))
    else {
        return;
    };
    let to = items
        .iter()
        .position(|item| !matches!(item, ScriptItem::Symbol { .. } | ScriptItem::Fill { .. }))
        .unwrap_or(0);
    if to >= from {
        return;
    }
    let item = items.remove(from);
    items.insert(to, item);
    // Items in `to..from` moved up one.
    for group in order_groups {
        if let ScriptOrderGroup::Sorted(sorted) = group
            && sorted.range.contains(&from)
        {
            sorted.keys.remove(from - sorted.range.start);
        }
        let range = group.range_mut();
        if (to..=from).contains(&range.start) {
            range.start += 1;
        }
        if to < range.end && range.end <= from {
            range.end += 1;
        }
    }
}

/// Separate backend payload identities from script hosts before address replay.
pub fn script_hosts(
    outputs: &mut Vec<bald_layout_merge_types::OutputSection>,
    plans: &mut [bald_layout_script_types::ScriptSecPlan],
) {
    for plan in plans {
        let id = plan.out_sec;
        if plan
            .items
            .iter()
            .any(|item| matches!(item, ScriptItem::ClassSlot { .. }))
            || !outputs[id.index()].backend_metadata.produced()
            || bald_layout_script_types::metadata_name(&outputs[id.index()].name)
            || !plan.items.iter().any(|i| {
                matches!(
                    i,
                    ScriptItem::Data { .. }
                        | ScriptItem::Align(_)
                        | ScriptItem::Advance(_)
                        | ScriptItem::SetDot { .. }
                )
            })
        {
            continue;
        }
        let mut host = outputs[id.index()].clone();
        let new = bald_layout_merge_types::OutputSectionId::from_usize_unchecked(outputs.len());
        outputs[id.index()].script_command = None;
        host.backend_metadata = Default::default();
        outputs.push(host);
        plan.out_sec = new;
    }
}
