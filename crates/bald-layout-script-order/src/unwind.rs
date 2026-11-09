//! GNU unwind input types: the rebuilt header is initially SHT_NULL.
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::{LinkerMade, ScriptItem, ScriptSecPlan};

pub fn input_types(
    plans: &[ScriptSecPlan],
    made: &[LinkerMade],
    frame_type: u32,
    files: &[bald_input_types::FileRef<'_>],
    placements: &[&mut [bald_layout_placement::Placement]],
    count: usize,
) -> Vec<(OutputSectionId, u32)> {
    let kind = |name: &[u8]| match name {
        b".eh_frame" => Some(frame_type),
        b".eh_frame_hdr" => Some(0),
        _ => None,
    };
    // Rebuilt unwind is created after ordinary outputs, but GNU inserts
    // orphans in the order of the sections that first introduced them.
    let mut seen = vec![false; count];
    let mut types = Vec::new();
    for (file, placements) in files.iter().zip(placements) {
        for (index, header) in file.sections.iter().enumerate().filter(|(_, h)| h.sh_size != 0) {
            let id = placements[index].out_sec.output_section().or_else(|| {
                (file.section_name(header) == b".eh_frame")
                    .then(|| made.iter().find(|m| m.name == b".eh_frame").and_then(|m| m.id))
                    .flatten()
            });
            if let Some(id) = id
                && !seen[id.index()]
            {
                seen[id.index()] = true;
                types.push((id, if file.section_name(header) == b".eh_frame" { frame_type } else { header.sh_type }));
            }
        }
    }
    for input in made.iter().filter(|input| input.size != 0) {
        if let (Some(id), Some(kind)) = (input.id, kind(input.name))
            && !seen[id.index()]
        {
            seen[id.index()] = true;
            types.push((id, kind));
        }
    }
    let mut by_output = vec![None; count];
    for &(id, kind) in &types {
        by_output[id.index()] = Some(kind);
    }
    for plan in plans {
        // A script host takes its first content's type. Do not replace the
        // identity of an ordinary input or data directive preceding unwind.
        let first = plan.items.iter().find_map(|item| match item {
            ScriptItem::Input { .. }
            | ScriptItem::Merged { .. }
            | ScriptItem::Data { .. }
            | ScriptItem::Commons { size: 1.., .. }
            | ScriptItem::DynamicRelocations { .. } => Some(None),
            ScriptItem::Synthetic { name } => {
                made.iter().find(|input| input.name == *name && input.size != 0).map(|_| kind(name))
            }
            ScriptItem::Align(_)
            | ScriptItem::SetDot { .. }
            | ScriptItem::Advance(_)
            | ScriptItem::Symbol { .. }
            | ScriptItem::Fill { .. }
            | ScriptItem::Commons { .. }
            | ScriptItem::RelocationSlot { .. }
            | ScriptItem::ClassSlot { .. } => None,
        });
        by_output[plan.out_sec.index()] = first.flatten();
        if !seen[plan.out_sec.index()]
            && let Some(Some(kind)) = first
        {
            seen[plan.out_sec.index()] = true;
            types.push((plan.out_sec, kind));
        }
    }
    types.into_iter().filter_map(|(id, _)| Some((id, by_output[id.index()]?))).collect()
}
