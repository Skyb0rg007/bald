//! Validate replay plans before walking any script expressions.
use anyhow::Result;
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::Placement;
use bald_layout_script_state::PassInputs;

pub fn validate(
    outsecs: &[OutputSection],
    placements: &[&mut [Placement]],
    inputs: &PassInputs<'_>,
) -> Result<()> {
    if !inputs.layout.page.is_power_of_two() {
        return Err(bald_error::internal(format!(
            "internal error: script layout page size {} is not a power of two",
            inputs.layout.page
        )));
    }
    if !inputs.anchors.is_empty() && inputs.anchors.len() != outsecs.len() {
        return Err(bald_error::internal(format!(
            "internal error: script layout has {} output sections but {} anchors",
            outsecs.len(),
            inputs.anchors.len()
        )));
    }
    let command_count = inputs.layout.sections.commands().len();
    for (section, &anchor) in inputs.anchors.iter().enumerate() {
        if anchor < -1 || usize::try_from(anchor).is_ok_and(|anchor| anchor >= command_count) {
            return Err(bald_error::internal(format!(
                "internal error: script anchor for output section {section} names command {anchor}, but only {command_count} exist"
            )));
        }
    }
    let mut ordered = vec![false; outsecs.len()];
    for output in inputs.layout.order {
        let section = output.index();
        let slot = ordered.get_mut(section).ok_or_else(|| {
            bald_error::internal(format!(
                "internal error: script order names missing output section {section}"
            ))
        })?;
        if std::mem::replace(slot, true) {
            return Err(bald_error::internal(format!(
                "internal error: output section {section} occurs twice in script order"
            )));
        }
    }
    let mut planned = rustc_hash::FxHashSet::default();
    for plan in inputs.plans {
        let output = plan.out_sec.index();
        if output >= outsecs.len() {
            return Err(bald_error::internal(format!(
                "internal error: script plan names missing output section {output}"
            )));
        }
        if !planned.insert(plan.out_sec) {
            return Err(bald_error::internal(format!(
                "internal error: output section {output} has multiple script replay plans"
            )));
        }
        for item in &plan.items {
            let bald_layout_script_types::ScriptItem::Input { section, .. } = item else {
                continue;
            };
            let file = section.file().index();
            let section_index = section.section().index();
            if placements
                .get(file)
                .is_none_or(|file| section_index >= file.len())
            {
                return Err(bald_error::internal(format!(
                    "internal error: script plan names missing input section {file}:{section_index}"
                )));
            }
        }
    }
    for dot in inputs.layout.script_dots {
        let section = dot.section.index();
        if section >= outsecs.len() {
            return Err(bald_error::internal(format!(
                "internal error: script symbol site names missing output section {section}"
            )));
        }
    }
    Ok(())
}
