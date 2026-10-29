//! Type checks for definitions displaced by regular inputs. Shared outputs
//! need no export nominations: visit only TLS candidates on that path.
use anyhow::Result;
use bald_dynamic::SharedObject;
use bald_elf_types::{SHF_TLS, STT_NOTYPE, STT_TLS};
use bald_input_types::{DsoId, FileRef};
use bald_resolve_types::{Definition, Global, Resolution, TLS_REFERENCE};
use rustc_hash::FxHashSet;

pub(super) fn check(
    files: &[FileRef<'_>],
    global: &Global<'_>,
    dso: &SharedObject<'_>,
    shared_kind: u8,
    before: usize,
    at: usize,
) -> Result<()> {
    let Definition::Section(reference) = global.def else {
        return Ok(());
    };
    let file = files[reference.file.index()];
    let kind = file.symbols[reference.sym.index()].sym_type();
    let regular_tls = kind == STT_TLS
        || kind == STT_NOTYPE
            && file
                .sym_real_section(reference.sym.index())
                .is_some_and(|section| file.sections[section.index()].sh_flags & SHF_TLS != 0);
    if regular_tls != (shared_kind == STT_TLS) && (before >= at || kind == STT_NOTYPE) {
        anyhow::bail!(
            "{}: TLS definition in {} mismatches non-TLS definition in {}",
            String::from_utf8_lossy(global.name),
            if regular_tls { file.name } else { &dso.name },
            if regular_tls { &dso.name } else { file.name }
        );
    }
    Ok(())
}

pub(super) fn validate(
    files: &[FileRef<'_>],
    dsos: &[SharedObject<'_>],
    needed: &[SharedObject<'_>],
    resolution: &Resolution<'_>,
    (file_positions, dso_positions, arrivals): (&[usize], &[usize], Option<&[u32]>),
    kept: Option<&FxHashSet<DsoId>>,
) -> Result<()> {
    let active = |index: usize, dso: &SharedObject<'_>| {
        !dso.as_needed || kept.is_none_or(|kept| kept.contains(&DsoId::from_usize_unchecked(index)))
    };
    let check = |global: &Global<'_>, dso: &SharedObject<'_>, kind, index| {
        let Definition::Section(reference) = global.def else {
            return Ok(());
        };
        let file = reference.file.index();
        let before = super::position(file_positions.get(file).copied().unwrap_or(file), arrivals);
        let at = super::position(
            dso_positions.get(index).copied().unwrap_or(usize::MAX),
            arrivals,
        );
        self::check(files, global, dso, kind, before, at)
    };
    // The resolver already collected TLS provenance; avoid probing every DSO
    // name for an ordinary plain definition in a shared link.
    for global in resolution
        .globals
        .iter()
        .filter(|g| g.tls & TLS_REFERENCE != 0)
    {
        if !matches!(global.def, Definition::Section(_)) {
            continue;
        }
        for (index, dso) in dsos.iter().chain(needed).enumerate() {
            if active(index, dso)
                && let Some(symbol) = dso.defs.get(global.name)
            {
                check(global, dso, symbol.sym_type, index)?;
            }
        }
    }
    for (index, dso) in dsos.iter().chain(needed).enumerate() {
        if !dso.has_tls_definitions || !active(index, dso) {
            continue;
        }
        for (&name, symbol) in &dso.defs {
            if symbol.sym_type == STT_TLS
                && let Some(global) = resolution.lookup(name)
            {
                check(global, dso, STT_TLS, index)?;
            }
        }
    }
    Ok(())
}
