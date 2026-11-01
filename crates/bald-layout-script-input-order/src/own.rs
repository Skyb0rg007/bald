use bald_layout_script_types::ScriptItem;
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

/// LLD appends COPY storage after ordinary BSS inputs, without matching dynbss.
pub fn append_copy_storage(present: bool, outputs: &[bald_layout_merge_types::OutputSection], plans: &mut [bald_layout_script_types::ScriptSecPlan]) {
    if !present || plans.iter().any(|p| p.items.iter().any(|i| matches!(i, ScriptItem::Synthetic { name: b".dynbss" }))) { return; }
    if let Some(plan) = plans.iter_mut().find(|p| outputs[p.out_sec].name.as_ref() == b".bss") {
        plan.items.push(ScriptItem::Synthetic { name: b".dynbss" });
        plan.address_sensitive = true;
    }
}
