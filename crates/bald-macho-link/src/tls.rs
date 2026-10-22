use anyhow::{Result, bail};
use bald_macho_core::{Arch, Def, MachoPlacements, is_tlvp_reloc};
use bald_macho_dylib::MachoDylib;
use bald_macho_ids::{AtomId, DylibOrdinal, InputSymbolId};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable, ObjectNames};
use rustc_hash::FxHashMap;

pub struct Inputs<'a> {
    pub arch: Arch,
    pub objects: &'a [MachoObject<'a>],
    pub placements: &'a MachoPlacements,
    pub object_names: &'a ObjectNames,
    pub names: &'a NameTable<'a>,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub dylibs: &'a [MachoDylib],
    pub ordinals: &'a FxHashMap<NameId, DylibOrdinal>,
    pub tlvp: &'a [NameId],
}

pub fn check(input: Inputs<'_>) -> Result<()> {
    let tls_import = |name: NameId| -> Option<bool> {
        if input.globals.contains_key(&name) {
            return None;
        }
        let ordinal = input.ordinals.get(&name)?.raw();
        let library = input
            .dylibs
            .get(usize::try_from(ordinal.checked_sub(1)?).ok()?)?;
        Some(
            library
                .thread_local_exports
                .binary_search_by(|n| n.as_slice().cmp(&input.names[name]))
                .is_ok(),
        )
    };
    for &name in input.tlvp {
        if tls_import(name) == Some(false) {
            bail!(
                "TLV relocation requires that symbol {} be thread-local",
                String::from_utf8_lossy(&input.names[name])
            );
        }
    }
    // Ordinary libraries have no TLS metadata and pay for no second walk.
    if !input
        .dylibs
        .iter()
        .any(|d| !d.thread_local_exports.is_empty())
    {
        return Ok(());
    }
    for (oi, object) in input.objects.iter().enumerate() {
        for (si, section) in object.sections.iter().enumerate() {
            let atom = AtomId::from_indices_unchecked(oi, si);
            if input.placements.get(atom).is_none() {
                continue;
            }
            for relocation in &section.relocs {
                if !relocation.is_extern()
                    || is_tlvp_reloc(input.arch, relocation.r_type())
                    || input.arch == Arch::Arm64
                        && relocation.r_type() == bald_macho_types::ARM64_RELOC_ADDEND
                {
                    continue;
                }
                let symbol = bald_macho_ids::SymbolId::from_raw(relocation.symbolnum());
                let name = input
                    .object_names
                    .get(InputSymbolId::new(atom.object(), symbol));
                if tls_import(name) == Some(true) {
                    bail!(
                        "{}: non-TLV relocation requires that symbol {} not be thread-local",
                        object.name,
                        String::from_utf8_lossy(&input.names[name])
                    );
                }
            }
        }
    }
    Ok(())
}
