//! Input types GNU sees while placing rebuilt unwind sections. The header
//! is linker-created and still SHT_NULL at that phase; .eh_frame retains
//! its first input's type even though our writer emits PROGBITS.
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::{LinkerMade, ScriptItem, ScriptSecPlan};
pub fn input_types(
    plans: &[ScriptSecPlan],
    made: &[LinkerMade],
    frame_type: u32,
) -> Vec<(OutputSectionId, u32)> {
    let kind = |name: &[u8]| match name {
        b".eh_frame" => Some(frame_type),
        b".eh_frame_hdr" => Some(0),
        _ => None,
    };
    let mut types: Vec<_> = made
        .iter()
        .filter(|input| input.size != 0)
        .filter_map(|input| Some((input.id?, kind(input.name)?)))
        .collect();
    for plan in plans {
        // A script host takes its first content's type. Do not replace the
        // identity of an ordinary input or data directive preceding unwind.
        let first = plan.items.iter().find_map(|item| match item {
            ScriptItem::DynamicRelocs { .. }
            | ScriptItem::Input { .. }
            | ScriptItem::Merged { .. }
            | ScriptItem::Data { .. }
            | ScriptItem::Commons { size: 1.., .. } => Some(None),
            ScriptItem::Synthetic { name } => made
                .iter()
                .find(|input| input.name == *name && input.size != 0)
                .map(|_| kind(name)),
            ScriptItem::Align(_)
            | ScriptItem::SetDot { .. }
            | ScriptItem::Advance(_)
            | ScriptItem::Symbol { .. }
            | ScriptItem::Fill { .. }
            | ScriptItem::Commons { .. } => None,
        });
        types.retain(|(section, _)| *section != plan.out_sec);
        if let Some(Some(kind)) = first {
            types.push((plan.out_sec, kind));
        }
    }
    types
}
