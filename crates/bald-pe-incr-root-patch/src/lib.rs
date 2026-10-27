//! Repair only the image fields owned by changed, explicitly proved roots.
pub mod aliases;
pub mod private;
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_roots::Action;
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::headers::Headers;
use std::collections::BTreeSet;

/// Keep ownership updates even when a public thunk preserves the numeric value.
#[inline(always)]
pub fn define(state: &mut State, key: u128, value: Resolved, changed: &mut Vec<u128>) {
    if state
        .roots
        .as_ref()
        .is_some_and(|roots| roots.value_cell(key))
        && state.resolve_key(key) != Some(value)
    {
        changed.push(key);
    }
    state.add(key, value);
}

#[expect(clippy::wildcard_enum_match_arm)]
pub fn apply(
    state: &State,
    headers: &Headers,
    image: &mut Image<'_>,
    changed: impl Iterator<Item = u128>,
) -> Result<(), String> {
    let Some(roots) = &state.roots else {
        return Ok(());
    };
    let changed: BTreeSet<_> = changed.collect();
    for key in changed {
        for root in roots.for_key(key) {
            let action = root.action;
            if matches!(
                action,
                Action::Selection
                    | Action::Conditional
                    | Action::Unknown
                    | Action::Alias(_)
                    | Action::PrivateSection { .. }
                    | Action::BoundarySource { .. }
                    | Action::SectionBoundary { .. }
                    | Action::Topology { .. }
                    | Action::TopologyOutput { .. }
            ) {
                continue;
            }
            let resolved = state
                .resolve_key(key)
                .ok_or("a required external root lost its provider")?;
            if action == Action::Required {
                continue;
            }
            let (absolute, value) = match resolved {
                Resolved::Defined { rva, .. } | Resolved::Address(rva) => (false, rva),
                Resolved::Absolute(value) => (true, value),
                Resolved::Gone => return Err("an external root has no value".into()),
            };
            let field = |rva, size| -> Result<usize, String> {
                let start = headers.file_offset(rva).ok_or("root field is unmapped")?;
                let last = headers
                    .file_offset(rva.checked_add(size - 1).ok_or("root field overflows")?)
                    .ok_or("root field is unbacked")?;
                if last != start + size - 1 {
                    return Err("root field crosses backing extents".into());
                }
                usize::try_from(start).map_err(|_| "root file offset exceeds usize".into())
            };
            match action {
                Action::Entry | Action::Export(_) => {
                    let at = match action {
                        Action::Entry => headers.optional + 16,
                        Action::Export(slot) => field(u64::from(slot), 4)?,
                        _ => unreachable!(),
                    };
                    let value = if absolute {
                        if action == Action::Entry {
                            return Err("entry point became absolute".into());
                        }
                        value.wrapping_sub(state.image_base) & u64::from(u32::MAX)
                    } else {
                        value
                    };
                    let value = u32::try_from(value).map_err(|_| "root RVA exceeds PE limits")?;
                    if image.read(at, 4).as_deref() != Some(value.to_le_bytes().as_slice()) {
                        image.write(at, &value.to_le_bytes())?;
                    }
                }
                Action::Pointer(slot) => {
                    let value = if absolute {
                        value
                    } else {
                        state
                            .image_base
                            .checked_add(value)
                            .ok_or("local import pointer overflows")?
                    };
                    if headers.pe32 {
                        let value = u32::try_from(value)
                            .map_err(|_| "local import pointer exceeds PE32 limits")?;
                        image.write(field(u64::from(slot), 4)?, &value.to_le_bytes())?;
                    } else {
                        image.write(field(u64::from(slot), 8)?, &value.to_le_bytes())?;
                    }
                }
                _ => unreachable!(),
            }
        }
    }
    Ok(())
}
