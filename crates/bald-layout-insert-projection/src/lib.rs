//! Temporary geometry constraints for GNU INSERT's backward RELRO packing.
#![forbid(unsafe_code)]

use bald_elf_types::{Arch, SHF_ALLOC, SHF_TLS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_types::{ScriptItem, ScriptSecPlan};
use bald_script_sections::Sections;

pub struct Projection {
    alignments: Vec<(OutputSectionId, u64, u64)>,
    padding_bodies: Vec<(OutputSectionId, u64)>,
    saved_sizes: Vec<(OutputSectionId, u64)>,
}

impl Projection {
    #[expect(clippy::wildcard_enum_match_arm, reason = "only geometry-changing script items are projected")]
    pub fn new(
        script: &Sections,
        plans: &[ScriptSecPlan],
        outputs: &[OutputSection],
        (page, relro, now, arch): (u64, bool, bool, Arch),
    ) -> Self {
        let mut projection = Self { alignments: Vec::new(), padding_bodies: Vec::new(), saved_sizes: Vec::new() };
        if script.lld || !relro {
            return projection;
        }
        for plan in plans {
            let section = &outputs[plan.out_sec];
            if section.script_index().is_some_and(|ci| !bald_script_inserts::relative_address(script, ci)) {
                continue;
            }
            if plan.items.iter().all(ScriptItem::alignment_only) {
                // These bodies begin at size zero, before replay can establish
                // their allocation. Classify the statement, not that size.
                let position = bald_layout_insert_contract::output_position(script, section, outputs, arch);
                if !bald_layout_insert_contract::relro_position(arch, now, position)
                    || section.flags & SHF_TLS != 0 && section.is_nobits()
                {
                    continue;
                }
                let alignment = plan
                    .items
                    .iter()
                    .filter_map(|item| match item {
                        ScriptItem::Align(n) if n.is_power_of_two() && *n <= page => Some(*n),
                        _ => None,
                    })
                    .max()
                    .unwrap_or(1);
                if alignment > 1 {
                    projection.padding_bodies.push((plan.out_sec, alignment));
                }
                continue;
            }
            if !bald_layout_builtin_segments::has_insert_relro(script, outputs, &[plan.out_sec], (now, arch)) {
                continue;
            }
            // Body ALIGN with actual contents must fit inside the packed end.
            // Its ELF header alignment remains unchanged outside this projection.
            let mut alignment = section.align;
            for item in &plan.items {
                match item {
                    ScriptItem::Align(n) if n.is_power_of_two() && *n <= page => {
                        alignment = alignment.max(*n);
                    }
                    ScriptItem::Align(_) | ScriptItem::SetDot { .. } => break,
                    _ => {}
                }
            }
            if alignment > section.align {
                projection.alignments.push((plan.out_sec, section.align, alignment));
            }
        }
        projection
    }

    pub fn apply(&mut self, outputs: &mut [OutputSection], order: &[OutputSectionId]) {
        self.saved_sizes.clear();
        for &(id, alignment) in &self.padding_bodies {
            let section = &outputs[id];
            if section.flags & SHF_ALLOC == 0 {
                continue;
            }
            let Some(position) = order.iter().position(|section| *section == id) else {
                continue;
            };
            let Some(next) = order[position + 1..].iter().map(|id| &outputs[*id]).find(|section| {
                section.flags & SHF_ALLOC != 0
                    && section.size != 0
                    && !(section.flags & SHF_TLS != 0 && section.is_nobits())
            }) else {
                continue;
            };
            let Some(end) = section.addr.checked_add(section.size) else {
                continue;
            };
            let Some(gap) = next.addr.checked_sub(end).filter(|gap| *gap != 0 && *gap < alignment) else {
                continue;
            };
            // Replay can leave a gap before the already placed successor. If
            // packing discards it, the next start shifts by that gap and ALIGN
            // changes the body size again. Reserve it only for the packing step;
            // it is not part of this section's bytes, SIZEOF, flags or symbols.
            let Some(projected_size) = section.size.checked_add(gap) else {
                continue;
            };
            self.saved_sizes.push((id, section.size));
            outputs[id].size = projected_size;
        }
        for &(id, _, alignment) in &self.alignments {
            outputs[id].align = alignment;
        }
    }

    pub fn restore(&self, outputs: &mut [OutputSection]) {
        for &(id, size) in &self.saved_sizes {
            outputs[id].size = size;
        }
        for &(id, alignment, _) in &self.alignments {
            outputs[id].align = alignment;
        }
    }
}

#[cfg(test)]
mod tests;
