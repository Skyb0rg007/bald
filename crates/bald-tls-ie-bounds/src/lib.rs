//! Conservative bounds for removing executable IE slots before address layout.
use bald_elf_types::{Arch, SHF_TLS, STT_TLS};
use bald_got_types::GotTarget;
use bald_input_types::{FileId, FileRef, GlobalId, InputSymbolId, SymbolId};
use bald_resolve_types::{Definition, Resolution, TLS_COMMON};
use rustc_hash::FxHashSet;

/// Call only for a built-in, unconstrained TLS layout. All inputs, including
/// dead ones, contribute to the bound: GC and coalescing can only shrink it.
pub fn prepare(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    arch: Arch,
    local: impl Fn(GlobalId) -> bool,
) -> Option<(FxHashSet<GotTarget>, u64)> {
    let tls_commons =
        resolution.has_common && files.iter().any(|file| file.symbol_features.tls_symbols() != Some(false));
    if !tls_commons && files.iter().all(|file| file.symbol_features.tls_sections() == Some(false)) {
        return None;
    }
    let limit = if arch.is_aarch64() { u64::from(u32::MAX) } else { i32::MAX as u64 };
    let mut bound = 16u64;
    let mut targets = FxHashSet::default();
    for (fi, file) in files.iter().enumerate() {
        if file.symbol_features.tls_sections() == Some(false) {
            continue;
        }
        let mut has_tls = false;
        for (index, _) in file.sections.iter().enumerate().filter(|(_, s)| s.sh_flags & SHF_TLS != 0) {
            has_tls = true;
            let (size, align) = file.section_geometry(index);
            bound = bound.checked_add(size)?.checked_add(align)?;
            if bound > limit {
                return None;
            }
        }
        if !has_tls {
            continue;
        }
        for (si, symbol) in file.symbols.iter().enumerate() {
            if symbol.sym_type() != STT_TLS {
                continue;
            }
            let Some(section) = file.sym_real_section(si) else { continue };
            let header = &file.sections[section.index()];
            if header.sh_flags & SHF_TLS == 0 || symbol.st_value > file.section_geometry(section.index()).0 {
                continue;
            }
            let input = InputSymbolId::new(FileId::from_usize_unchecked(fi), SymbolId::from_usize_unchecked(si));
            let target = if si < file.first_global {
                GotTarget::Local(input.file, input.sym)
            } else {
                let global = resolution.file_globals[fi][si - file.first_global];
                if !local(global)
                    || !matches!(resolution.globals[global.index()].def, Definition::Section(r) if r == input)
                {
                    continue;
                }
                GotTarget::Global(global)
            };
            targets.insert(target);
        }
    }
    if tls_commons {
        for (index, global) in resolution.globals.iter().enumerate() {
            if global.tls & TLS_COMMON == 0 {
                continue;
            }
            if let Definition::Common { size, align, .. } = global.def {
                bound = bound.checked_add(size)?.checked_add(align.max(1))?;
                if bound > limit {
                    return None;
                }
                let id = GlobalId::from_usize_unchecked(index);
                if local(id) {
                    targets.insert(GotTarget::Global(id));
                }
            }
        }
    }
    (!targets.is_empty()).then_some((targets, bound))
}
