//! COMMON has a logical output owner even when -r leaves it tentative.
use crate::OwnerInputs;
use bald_input_types::FileRef;
use bald_resolve_types::{CrossRefOwners, CrossRefTarget, Definition, Resolution, SCRIPT_ABSOLUTE};
use bald_script_sections::Place;

fn logical(
    input: &OwnerInputs<'_, '_>,
    tls: bool,
    file: Option<&FileRef<'_>>,
) -> Option<CrossRefTarget> {
    if !input.lld {
        return None;
    }
    let place = input
        .script
        .and_then(|script| script.common_place_for(file.map(|file| file.origin.source(file.name))));
    let name: &[u8] = match place {
        Some(Place::Into { name, .. }) => name,
        Some(Place::Discard) => return None,
        None => {
            if tls {
                b".tbss"
            } else {
                b".bss"
            }
        }
    };
    Some(
        input
            .sections
            .iter()
            .position(|section| section.script_name_primary && section.name.as_ref() == name)
            .map_or_else(
                || CrossRefTarget::Named(name.into()),
                |index| CrossRefTarget::Output(index as u32),
            ),
    )
}

pub(super) fn record(
    input: &OwnerInputs<'_, '_>,
    resolution: &Resolution<'_>,
    owners: &mut CrossRefOwners,
) {
    if !resolution.has_common && input.commons.is_empty() {
        return;
    }
    owners.common = input
        .common
        .map(|section| CrossRefTarget::Output(section.get()))
        .or_else(|| logical(input, false, None));
    owners.tls_common = input
        .tls_common
        .map(|section| CrossRefTarget::Output(section.get()))
        .or_else(|| logical(input, true, None));
    for &(id, _) in input.commons {
        let symbol = &resolution.globals[id.index()];
        if !matches!(symbol.def, Definition::Common { .. }) {
            continue;
        }
        let section = if symbol.tls & bald_resolve_types::TLS_COMMON != 0 {
            input.tls_common
        } else {
            input.common
        };
        if let Some(section) = section {
            owners.symbols.insert(id, section.get());
        }
    }
    // File-qualified COMMON selectors require the same winning input identity
    // as storage materialization. Build that index only for this rare policy.
    if input.lld
        && input.common.is_none()
        && input.tls_common.is_none()
        && input
            .script
            .is_some_and(bald_layout_common_storage::selected)
    {
        for (id, original) in bald_layout_common_storage::owners(input.files, resolution) {
            let symbol = &resolution.globals[id.index()];
            let tls = symbol.tls & bald_resolve_types::TLS_COMMON != 0;
            let target = logical(input, tls, input.files.get(original.file.index()));
            match target {
                Some(CrossRefTarget::Output(section)) => {
                    owners.symbols.insert(id, section);
                }
                Some(CrossRefTarget::Named(name)) => {
                    owners.named.insert(id, name);
                }
                None => {
                    owners.symbols.insert(id, SCRIPT_ABSOLUTE);
                }
            }
        }
    }
}

/// An import is owned by the storage that defines it in this image, through
/// the same query script reads use, never by its numeric address.
pub(super) fn imports(
    input: &OwnerInputs<'_, '_>,
    dynamic: &bald_layout_types::DynInfo,
    resolution: &Resolution<'_>,
    owners: &mut CrossRefOwners,
) {
    let section = |name: &[u8]| {
        (input.sections.iter())
            .position(|section| section.name.as_ref() == name)
            .map(bald_layout_merge_types::OutputSectionId::from_usize_unchecked)
    };
    let metadata = &dynamic.metadata;
    let globals =
        (metadata.copies.iter().map(|copy| copy.global)).chain(metadata.plt_syms.iter().copied());
    for global in globals {
        if let Definition::Dynamic { weak, .. } = resolution.globals[global.index()].def
            && let Some((output, _)) = dynamic.link_storage(global, weak, section)
        {
            owners.symbols.entry(global).or_insert(output.get());
        }
    }
}
