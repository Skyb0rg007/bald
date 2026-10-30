use bald_layout_script_types::{ScriptItem, ScriptOrderGroup};
/// Move the contents the linker makes for output section `name` ahead of
/// whatever else its body places, behind only its leading symbols and fill
/// commands: slot-table writers fill their
/// section from the start. Notes and `.eh_frame` retain their pattern positions.
/// ld would put the slot tables where their pattern stands —
/// `.got : { *(.got.plt) *(.igot.plt) *(.got) *(.igot) }`, its `-z now`
/// script, leads with the PLT's slots — and bald keeps the slot tables
/// apart instead. `order_groups` index `items` and are kept pointing at the
/// same items.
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
