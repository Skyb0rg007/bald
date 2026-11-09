//! Shared-object input expansion and its input-policy checks.
#![forbid(clippy::pub_use)]
use anyhow::{Result, bail};
use bald_input_elf32 as elf32;
use bald_input_expansion_group::RawGroup;
use bald_input_load::InputContext;
use bald_input_types::RawInput;
use std::path::Path;
pub fn expand_shared_object<'link>(
    context: &InputContext<'link>,
    path: (&'link str, Option<&'link Path>),
    dso_name: Option<&'link [u8]>,
    (as_needed, copy_needed): (bool, bool),
    data: &'link [u8],
    static_mode: bool,
    (rank, grouped): (u32, bool),
) -> Result<RawGroup<'link>> {
    let (path, native) = path;
    let storage = context.storage();
    if static_mode {
        bail!("attempted static link of dynamic object `{path}`");
    }
    let data = if elf32::needs_transcoding(data) { elf32::transcode(storage, path, data)? } else { data };
    let mut dso = bald_dynamic::SharedObject::parse_with_policy(
        storage,
        path.to_string(),
        dso_name.unwrap_or(path.as_bytes()),
        data,
        as_needed,
        context.lld(),
    )?;
    if !context.lld() && !dso.has_section_headers() {
        bail!("{path}: file in wrong format (no section headers)");
    }
    if !context.lld() && dso.is_pie {
        bail!("cannot use executable file '{path}' as input to a link");
    }
    if context.wraps_shared_references() {
        for reference in &mut dso.refs {
            if !reference.versioned {
                reference.name = context.shared_reference(reference.name);
            }
        }
        for (name, version) in &mut dso.strong_undefs {
            if version.is_none() {
                *name = context.shared_reference(name);
            }
        }
    }
    dso.copy_needed = copy_needed;
    (dso.rank, dso.grouped) = (rank, grouped);
    if let Some(native) = native {
        context.native_sources().note(dso.source_identity(), &dso.name, native);
    }
    Ok(RawGroup::One(RawInput::Dso(Box::new(dso)), 0))
}
