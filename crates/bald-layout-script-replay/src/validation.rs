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
    // Order and replay ownership are independent facts of the same output ID.
    // One indexed byte records both without hashing each plan on every pass.
    let mut seen = vec![0u8; outsecs.len()];
    for output in inputs.layout.order {
        let section = output.index();
        let slot = seen.get_mut(section).ok_or_else(|| {
            bald_error::internal(format!(
                "internal error: script order names missing output section {section}"
            ))
        })?;
        if *slot & 1 != 0 {
            return Err(bald_error::internal(format!(
                "internal error: output section {section} occurs twice in script order"
            )));
        }
        *slot |= 1;
    }
    for plan in inputs.plans {
        let output = plan.out_sec.index();
        if output >= outsecs.len() {
            return Err(bald_error::internal(format!(
                "internal error: script plan names missing output section {output}"
            )));
        }
        if seen[output] & 2 != 0 {
            return Err(bald_error::internal(format!(
                "internal error: output section {output} has multiple script replay plans"
            )));
        }
        seen[output] |= 2;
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
