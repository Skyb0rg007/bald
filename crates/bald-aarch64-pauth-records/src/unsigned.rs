use anyhow::Result;
use bald_got_types::{GotTable, GotTarget};
use bald_input_types::{FileRef, InputSymbolId, SymbolId};
use bald_resolve_types::Resolution;

/// Statically unbound weak pointers are unsigned addends, not signed base
/// addresses. LLVM#194636 implements the clarification in Arm ABI PR391.
pub fn classify(
    got: &mut GotTable,
    files: &[FileRef],
    resolution: &Resolution,
    flags: &[u8],
) -> Result<()> {
    let Some(auth) = &mut got.auth else {
        return Ok(());
    };
    let known_zero = |target| {
        matches!(target, GotTarget::Global(global)
        if resolution.globals[global.index()].is_unbound_weak()
        && flags[global.index()] & (bald_reloc_scan::GF_DYNAMIC | bald_reloc_scan::GF_INTERPOSABLE) == 0)
    };
    for &(file, site) in &auth.absolute {
        let object = files[file.index()];
        let relocation = object
            .relas_for(site.section().index())?
            .at(site.relocation().index());
        let target = bald_reloc::got_target(
            object,
            resolution,
            InputSymbolId::new(file, SymbolId::from_u32(relocation.sym())),
        )?;
        if known_zero(target) {
            auth.unsigned.insert(
                bald_got_types::auth::AuthSite::Absolute(file, site),
                relocation.r_addend as u64,
            );
        }
    }
    for &target in &auth.addresses {
        if known_zero(target) {
            auth.unsigned
                .insert(bald_got_types::auth::AuthSite::Address(target), 0);
        }
    }
    Ok(())
}
