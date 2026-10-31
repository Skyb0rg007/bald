//! Lazily index references that cannot follow a retained entry thunk.
use crate::Object;
use bald_elf_types::{R_X86_64_PC32, R_X86_64_PLT32, SHF_EXECINSTR, STB_LOCAL, STT_SECTION};
use rustc_hash::FxHashSet;
use std::cell::OnceCell;
#[derive(Default)]
pub struct Proof(OnceCell<Result<FxHashSet<(usize, u64)>, String>>);
impl Proof {
    pub fn prove(&self, object: &Object<'_>, section: usize, value: u64) -> Result<(), String> {
        let entries = self.0.get_or_init(|| scan(object));
        match entries {
            Err(reason) => Err(reason.clone()),
            Ok(entries) if entries.contains(&(section, value)) => {
                Err("a moved entry has a local section reference".into())
            }
            Ok(_) => Ok(()),
        }
    }
}
fn scan(object: &Object<'_>) -> Result<FxHashSet<(usize, u64)>, String> {
    let mut entries = FxHashSet::default();
    for source in 0..object.elf.sections.len() {
        let relocations = object.applied_relocations_of(source);
        for r in &relocations {
            if let Some(s) = object.symbols.get(r.sym as usize)
                && s.in_section()
                && (s.binding() == STB_LOCAL || s.kind() == STT_SECTION)
            {
                let value = s.value.wrapping_add_signed(r.addend).wrapping_add(
                    if matches!(r.kind, R_X86_64_PC32 | R_X86_64_PLT32) {
                        4
                    } else {
                        0
                    },
                );
                entries.insert((s.shndx as usize, value));
            }
        }
        if object.elf.sections[source].flags & SHF_EXECINSTR != 0 {
            let bytes = object.elf.bytes(source).ok_or("unreadable code")?;
            if bald_code_addresses::x86(
                bytes,
                true,
                bald_code_addresses::relocation_sites(
                    relocations.iter().map(|r| r.offset as usize),
                ),
            ) {
                return Err("a moved entry has an implicit code address".into());
            }
        }
    }
    Ok(entries)
}

pub fn visibility(
    object: &Object<'_>,
    globals: &rustc_hash::FxHashMap<Vec<u8>, bald_elf_replace_elf::Symbol>,
) -> Result<(), String> {
    for (i, symbol) in object.symbols.iter().enumerate() {
        if symbol.binding() != STB_LOCAL
            && symbol.in_section()
            && globals
                .get(object.symbol_name(i))
                .is_some_and(|s| s.visibility() != symbol.visibility())
        {
            return Err("a global visibility transition needs a full link".into());
        }
    }
    Ok(())
}
