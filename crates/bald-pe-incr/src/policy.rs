//! Validate image-wide properties before emitting changed contributions.
use bald_coff::CoffObject;
use bald_pe_incr_model::permission_routing_changed;
use bald_pe_incr_place::place::{Layout, output_named};
use bald_pe_incr_refs::policy::{combined_flags, flags_preserved, section_flags};
use bald_pe_incr_state::state::State;
use std::collections::BTreeMap;

#[inline(always)]
pub fn check(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    headers: &bald_pe_incr_tables::headers::Headers,
    image: &mut bald_pe_incr_image::image::Image<'_>,
) -> Result<(), String> {
    let mut changed = BTreeMap::new();
    for ((index, object), layout) in objects.iter().zip(layouts) {
        let sections = layout
            .placed
            .iter()
            .map(|p| (p.out, object.sections[p.section].characteristics));
        let pdata = layout.pdata.iter().filter_map(|&si| {
            let out = output_named(state, b".pdata")?;
            Some((out, object.sections[si].characteristics))
        });
        let now = section_flags(sections.chain(pdata));
        let old = &state.objects[*index].section_flags;
        if permission_routing_changed(&state.outputs, old.as_slice(), now.as_slice()) {
            return Err("changed permissions alter physical output section routing".into());
        }
        if now != *old {
            changed.insert(*index, now);
        }
    }
    if changed.is_empty() {
        return Ok(());
    }
    let before = combined_flags(state.objects.iter().map(|o| o.section_flags.as_slice()));
    let after = combined_flags(
        state
            .objects
            .iter()
            .enumerate()
            .map(|(i, o)| changed.get(&i).unwrap_or(&o.section_flags).as_slice()),
    );
    let valid = !permission_routing_changed(&state.outputs, before.as_slice(), after.as_slice())
        && (before == after
            || flags_preserved(before.as_slice(), after.as_slice(), |out| {
                state.outputs.get(out as usize).map(|o| o.chars)
            }));
    if !valid
        && !bald_pe_incr_ordered::content::repair(
            state,
            before.as_slice(),
            after.as_slice(),
            headers,
            image,
        )?
    {
        return Err("changed contributions alter output section characteristics".into());
    }
    for (index, now) in changed {
        state.objects[index].section_flags = now;
    }
    Ok(())
}
