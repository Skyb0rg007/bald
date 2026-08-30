use anyhow::{Result, bail};
use rustc_hash::FxHashMap;

use bald_elf::{Arch, STT_OBJECT};
use bald_input_types::{FileRef, GlobalId};
use bald_layout_dyn_select::{EffectiveDynamic, RefFlags};
use bald_layout_types::{CopyRelocation, GlobalSet, PltSlotId};
use bald_resolve_types::{Definition, Resolution};

use crate::base::dynamic_metadata;

struct ImportCandidate<'a> {
    global_index: GlobalId,
    name: &'a [u8],
    symbol_type: u8,
    size: u64,
    flags: RefFlags,
}

#[derive(Clone, Copy)]
pub(super) struct ImportPolicy {
    pub arch: Arch,
    pub shared: bool,
}

pub(super) struct ClassifiedImports {
    pub plt_syms: Vec<GlobalId>,
    pub plt_map: FxHashMap<GlobalId, PltSlotId>,
    pub canonical_plts: GlobalSet,
    pub glob_dat: Vec<GlobalId>,
    pub copies: Vec<CopyRelocation>,
    pub abs_imports: Vec<GlobalId>,
}

pub(super) fn classify(
    files: &[FileRef],
    resolution: &Resolution,
    policy: ImportPolicy,
    import_flags: &FxHashMap<GlobalId, RefFlags>,
    import_order: &[GlobalId],
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
) -> Result<ClassifiedImports> {
    let mut imports = ClassifiedImports {
        plt_syms: Vec::new(),
        plt_map: FxHashMap::default(),
        canonical_plts: GlobalSet::default(),
        glob_dat: Vec::new(),
        copies: Vec::new(),
        abs_imports: Vec::new(),
    };
    let mut canonical = Vec::new();
    for &global_index in import_order {
        let flags = import_flags[&global_index];
        let global = &resolution.globals[global_index.index()];
        if matches!(global.def, Definition::WeakUndef) {
            if flags.got {
                imports.glob_dat.push(global_index);
            }
            continue;
        }
        let (symbol_type, size, is_import) =
            match dynamic_metadata(global_index, resolution, effective) {
                Some(metadata) => (metadata.sym_type, metadata.size, true),
                None => match global.def {
                    Definition::Section(reference) => {
                        let symbol = &files[reference.file.index()].symbols[reference.sym.index()];
                        (symbol.sym_type(), symbol.st_size, false)
                    }
                    Definition::Common { size, .. } => (STT_OBJECT, size, false),
                    _ => continue,
                },
            };
        if flags.tls {
            continue;
        }
        if flags.got {
            imports.glob_dat.push(global_index);
        }
        if policy.shared {
            classify_shared(
                &mut imports,
                global_index,
                global.name,
                symbol_type,
                is_import,
                flags,
            )?;
        } else if flags.direct || flags.plt_call || flags.abs_ref {
            classify_executable(
                &mut imports,
                &mut canonical,
                ImportCandidate {
                    global_index,
                    name: global.name,
                    symbol_type,
                    size,
                    flags,
                },
                policy.arch,
            )?;
        }
    }
    imports.canonical_plts = GlobalSet::from_indices(canonical, resolution.globals.len());
    Ok(imports)
}

fn classify_shared(
    imports: &mut ClassifiedImports,
    global_index: GlobalId,
    name: &[u8],
    symbol_type: u8,
    is_import: bool,
    flags: RefFlags,
) -> Result<()> {
    if flags.plt_call || flags.direct {
        if symbol_type == STT_OBJECT && flags.direct {
            bail!(
                "direct reference to interposable data symbol `{}` cannot be used when making a \
                 shared object (recompile with -fPIC, or bind it locally with -Bsymbolic or a \
                 version script)",
                String::from_utf8_lossy(name)
            );
        }
        let Some(index) = PltSlotId::try_from_usize(imports.plt_syms.len()) else {
            return Err(bald_error::unsupported("too many PLT slots"));
        };
        imports.plt_map.insert(global_index, index);
        imports.plt_syms.push(global_index);
    } else if flags.abs_ref && is_import {
        imports.abs_imports.push(global_index);
    }
    Ok(())
}

fn classify_executable(
    imports: &mut ClassifiedImports,
    canonical: &mut Vec<GlobalId>,
    candidate: ImportCandidate<'_>,
    arch: Arch,
) -> Result<()> {
    if candidate.symbol_type == STT_OBJECT && (candidate.flags.direct || candidate.flags.abs_ref) {
        if candidate.size == 0 {
            bail!(
                "cannot copy-relocate zero-sized object {} from a shared library",
                String::from_utf8_lossy(candidate.name)
            );
        }
        imports.copies.push(CopyRelocation {
            global: candidate.global_index,
            address: 0,
        });
    } else {
        let Some(index) = PltSlotId::try_from_usize(imports.plt_syms.len()) else {
            return Err(bald_error::unsupported("too many PLT slots"));
        };
        imports.plt_map.insert(candidate.global_index, index);
        imports.plt_syms.push(candidate.global_index);
        // Address-taking references need a process-wide canonical stub. GNU's
        // RISC-V backend publishes one for every non-weak reference.
        if candidate.flags.abs_ref || arch == Arch::Riscv64 {
            canonical.push(candidate.global_index);
        }
    }
    Ok(())
}
