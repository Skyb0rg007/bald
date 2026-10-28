//! GNU's type compatibility check includes references originating in DSOs.
use anyhow::{Result, bail};
use bald_dynamic::{DsoRefKind, SharedObject};
use bald_elf_types::{SHF_TLS, STT_NOTYPE, STT_TLS};
use bald_input_types::FileRef;
use bald_layout_placement::{DROPPED, Placement};
use bald_resolve_types::{Definition, Resolution};

pub fn check(
    files: &[FileRef],
    libraries: &[&SharedObject],
    resolution: &Resolution,
    placements: &[&mut [Placement]],
) -> Result<()> {
    for library in libraries {
        for reference in &library.refs {
            if reference.kind == DsoRefKind::Needed {
                continue;
            }
            let Some(global) = resolution.lookup(reference.name) else {
                continue;
            };
            let (is_tls, origin) = match global.def {
                Definition::Section(id) => {
                    let file = &files[id.file.index()];
                    let symbol = &file.symbols[id.sym.index()];
                    let section = file.sym_real_section(id.sym.index());
                    if section.is_some_and(|section| {
                        placements[id.file.index()][section.index()].out_sec == DROPPED
                    }) {
                        continue;
                    }
                    let tls = symbol.sym_type() == STT_TLS
                        || (symbol.sym_type() == STT_NOTYPE
                            && section.is_some_and(|section| {
                                file.sections[section.index()].sh_flags & SHF_TLS != 0
                            }));
                    (tls, file.name)
                }
                Definition::Common { .. } => {
                    (global.tls & bald_resolve_types::TLS_COMMON != 0, "COMMON")
                }
                Definition::Absolute { sym_type, .. } => {
                    (sym_type == STT_TLS, "absolute definition")
                }
                Definition::LinkerDefined
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => continue,
            };
            if is_tls != (reference.sym_type == STT_TLS) {
                let name = String::from_utf8_lossy(reference.name);
                if is_tls {
                    bail!(
                        "{name}: TLS definition in {origin} mismatches non-TLS reference in {}",
                        library.name
                    );
                }
                bail!(
                    "{name}: TLS reference in {} mismatches non-TLS definition in {origin}",
                    library.name
                );
            }
        }
    }
    Ok(())
}
