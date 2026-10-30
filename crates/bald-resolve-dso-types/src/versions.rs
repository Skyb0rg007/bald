//! GNU default-version aliases do not merge with an earlier script version.
use bald_dynamic::{DsoRefKind, SharedObject};
use bald_input_types::FileRef;
use bald_resolve_types::{Definition, Resolution};
use bald_version_script::{ExportVersion, VersionScript};

pub(super) fn filter(
    resolution: &mut Resolution<'_>,
    files: &[FileRef<'_>],
    (dsos, needed): (&[SharedObject<'_>], &[SharedObject<'_>]),
    (file_positions, dso_positions, arrivals): (&[usize], &[usize], Option<&[u32]>),
    script: &VersionScript,
) {
    let mut slot = 0;
    for (library, dso) in dsos.iter().chain(needed).enumerate() {
        for (&name, symbol) in &dso.defs {
            let current = slot;
            slot += 1;
            let Some(version) = symbol.version else {
                continue;
            };
            let Some(id) = resolution.dso_name_globals[current] else {
                continue;
            };
            let global = &resolution.globals[id.index()];
            let Definition::Section(reference) = global.def else {
                continue;
            };
            let file = reference.file.index();
            if name.contains(&b'@')
                || (files[file].versioned_globals
                    && files[file]
                        .sym_name(&files[file].symbols[reference.sym.index()])
                        .contains(&b'@'))
            {
                continue;
            }
            let before =
                super::position(file_positions.get(file).copied().unwrap_or(file), arrivals);
            let after = super::position(
                dso_positions.get(library).copied().unwrap_or(usize::MAX),
                arrivals,
            );
            if before >= after {
                continue;
            }
            let Some(assigned) =
                script.classify_global(&resolution.globals, id.index(), name, false)
            else {
                continue;
            };
            let matches = match assigned {
                ExportVersion::Base => false,
                ExportVersion::Node(node) => script.nodes[node]
                    .name()
                    .is_some_and(|name| &name[..] == version),
            };
            if !matches {
                resolution.dso_name_globals[current] = None;
            }
        }
        slot += dso
            .refs
            .iter()
            .filter(|reference| reference.kind != DsoRefKind::Needed)
            .count();
    }
}
