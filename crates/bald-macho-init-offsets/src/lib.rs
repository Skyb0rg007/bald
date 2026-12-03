use anyhow::Result;
use bald_error::implementation::{message, missing};
use bald_macho_core::{Arch, Imports};
use bald_macho_ids::{AtomId, InputSymbolId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_live_state::LiveSections;
use bald_macho_reloc_target::{RelocTargetContext, reloc_target};
use bald_macho_types::{
    ARM64_RELOC_BRANCH26, RelocationInfo, S_INIT_FUNC_OFFSETS, S_MOD_INIT_FUNC_POINTERS, SECTION_TYPE,
    X86_64_RELOC_BRANCH,
};

#[derive(Default)]
pub struct Plan {
    sections: Vec<Section>,
}
impl Plan {
    pub fn is_empty(&self) -> bool {
        self.sections.is_empty()
    }
}

struct Section {
    atom: AtomId,
    relocations: Vec<RelocationInfo>,
}

/// Run after atom liveness, before section merging and symbol placement.
/// Discovery sees temporary call relocations so imported/weak initializers
/// receive exactly the stubs and GOT slots a call to that function needs.
pub fn convert(objects: &mut [MachoObject<'_>], live: Option<&LiveSections>, arch: Arch) -> Result<Plan> {
    use rayon::prelude::*;
    // Per object, its initializer tables. A converted table no longer
    // defines pointer-array symbols, as in LLD; referring to one would
    // otherwise silently use offsets as pointers. A relocation names a
    // symbol of its own object, so each object is checked on its own, and
    // every reference is checked before any table is converted.
    let tables: Vec<Vec<usize>> = (objects.par_iter().enumerate())
        .map(|(oi, object)| -> Result<Vec<usize>> {
            let tables: Vec<usize> = (object.sections.iter().enumerate())
                .filter(|(_, section)| section.sect_type() == S_MOD_INIT_FUNC_POINTERS)
                .map(|(si, _)| si)
                .collect();
            if tables.is_empty() {
                return Ok(tables);
            }
            let mut is_table = vec![false; object.sections.len()];
            for &si in &tables {
                is_table[si] = true;
            }
            let in_table: Vec<bool> = (object.symbols.iter().zip(&object.sym_sect))
                .map(|(symbol, &section)| symbol.is_defined_sect() && is_table.get(section.index()) == Some(&true))
                .collect();
            if !in_table.contains(&true) {
                return Ok(tables);
            }
            for (si, section) in object.sections.iter().enumerate() {
                if live.is_some_and(|live| live.get(AtomId::from_indices_unchecked(oi, si)) != Some(true)) {
                    continue;
                }
                for relocation in &section.relocs {
                    let index = relocation.symbolnum() as usize;
                    if relocation.is_extern() && in_table[index] {
                        return Err(message(format!(
                            "{}: cannot reference {} defined in __mod_init_func when -init_offsets is used",
                            object.name,
                            String::from_utf8_lossy(object.sym_name(&object.symbols[index]))
                        )));
                    }
                }
            }
            Ok(tables)
        })
        .collect::<Vec<_>>()
        // In input order, so the first offending object is always the one named.
        .into_iter()
        .collect::<Result<_>>()?;
    let converted: Vec<Vec<Section>> = (objects.par_iter_mut().zip(tables).enumerate())
        .map(|(oi, (object, tables))| -> Result<Vec<Section>> {
            let mut sections = Vec::new();
            for si in tables {
                let atom = AtomId::from_indices_unchecked(oi, si);
                if live.is_some_and(|live| live.get(atom) != Some(true)) {
                    continue;
                }
                let si = atom.section().index();
                let section = &object.sections[si];
                let bytes = object.section_bytes(section);
                if !bytes.len().is_multiple_of(8) {
                    return Err(message(format!("{}: initializer table size is not a multiple of 8", object.name)));
                }
                let mut relocations = section.relocs.clone();
                relocations.sort_by_key(|relocation| relocation.r_address);
                for (i, relocation) in relocations.iter().enumerate() {
                    if relocation.r_type() != 0 || relocation.field_width() != 8 || relocation.pcrel() {
                        return Err(message(format!(
                            "{}: unsupported initializer relocation type {}",
                            object.name,
                            relocation.r_type()
                        )));
                    }
                    if !relocation.is_extern() {
                        return Err(message(format!(
                            "{}: unexpected section relocation in __mod_init_func",
                            object.name
                        )));
                    }
                    if relocation.r_address as usize != i * 8 {
                        return Err(message(format!(
                            "{}: initializer relocations do not form a dense pointer table",
                            object.name
                        )));
                    }
                    let at = relocation.r_address as usize;
                    if bytes[at..at + 8] != [0; 8] {
                        return Err(message(format!(
                            "{}: relocation addend is not representable in __init_offsets",
                            object.name
                        )));
                    }
                }
                for (symbol, &section) in object.symbols.iter_mut().zip(&object.sym_sect) {
                    if symbol.is_defined_sect() && section == atom.section() {
                        symbol.n_type = bald_macho_types::N_UNDF;
                        symbol.n_sect = 0;
                        symbol.n_value = 0;
                    }
                }
                let section = &mut object.sections[si];
                section.segname = bald_macho_section_name::SectionName::literal("__TEXT");
                section.sectname = bald_macho_section_name::SectionName::literal("__init_offsets");
                section.flags = (section.flags & !SECTION_TYPE) | S_INIT_FUNC_OFFSETS;
                section.size = u64::try_from(relocations.len())?
                    .checked_mul(4)
                    .ok_or_else(|| missing("initializer table size overflow"))?;
                section.align_pow2 = 2;
                section.alignment_offset = 0;
                section.rewritten = Some(vec![0; section.size as usize]);
                section.relocs = relocations
                    .iter()
                    .enumerate()
                    .map(|(i, relocation)| RelocationInfo {
                        r_address: (i * 4) as i32,
                        r_info: relocation.symbolnum()
                            | (1 << 27)
                            | (2 << 25)
                            | (1 << 24)
                            | (u32::from(match arch {
                                Arch::Arm64 => ARM64_RELOC_BRANCH26,
                                Arch::X86_64 => X86_64_RELOC_BRANCH,
                            }) << 28),
                    })
                    .collect();
                sections.push(Section { atom, relocations });
            }
            Ok(sections)
        })
        .collect::<Vec<_>>()
        .into_iter()
        .collect::<Result<_>>()?;
    Ok(Plan { sections: converted.into_iter().flatten().collect() })
}

impl Plan {
    pub fn finish_discovery(&self, objects: &mut [MachoObject<'_>]) {
        for section in &self.sections {
            objects[section.atom.object().index()].sections[section.atom.section().index()].relocs.clear();
        }
    }
    pub fn write(
        &self,
        output: &mut [u8],
        context: &RelocTargetContext<'_>,
        imports: &Imports,
        base: u64,
    ) -> Result<()> {
        for section in &self.sections {
            let Some(placement) = context.placements.get(section.atom) else {
                continue;
            };
            let destination = context.out_secs[placement.out_sec.index()].offset as usize + placement.offset as usize;
            for (i, &relocation) in section.relocations.iter().enumerate() {
                let symbol = SymbolId::from_raw(relocation.symbolnum());
                let name = context.object_names.get(InputSymbolId::new(section.atom.object(), symbol));
                let input_symbol = &context.objects[section.atom.object().index()].symbols[symbol.index()];
                let stub = input_symbol
                    .is_ext()
                    .then(|| imports.weak_stub.get(&name).or_else(|| imports.stub.get(&name)))
                    .flatten();
                let target = match stub {
                    Some(&stub) => stub,
                    None => reloc_target(context, section.atom.object(), relocation)?,
                };
                let offset = target
                    .checked_sub(base)
                    .and_then(|value| u32::try_from(value).ok())
                    .ok_or_else(|| missing("offset to initializer does not fit in 32 bits"))?;
                let at = destination + i * 4;
                output
                    .get_mut(at..at + 4)
                    .ok_or_else(|| missing("initializer record outside output"))?
                    .copy_from_slice(&offset.to_le_bytes());
            }
        }
        Ok(())
    }
}
