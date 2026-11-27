//! Use ordinary weak aliases to select IAT providers and retain their sections.
use anyhow::{Result, ensure};
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL};
use bald_pe_extract_types::{ExtractionCache, ParsedCoff};
use rustc_hash::FxHashSet;
use std::sync::Arc;

pub type Alias = (Vec<u8>, Vec<u8>);

#[derive(Default)]
pub struct Aliases {
    pub names: Vec<Vec<u8>>,
    seen: FxHashSet<Vec<u8>>,
}
impl Aliases {
    pub fn discover(
        &mut self,
        objects: &[ParsedCoff<'_>],
        imports: &[coff_archive::ShortImport],
        cache: &ExtractionCache<'_>,
        gnu: bool,
    ) -> Result<Option<Vec<Alias>>> {
        let defined: FxHashSet<_> = objects
            .iter()
            .flat_map(|o| {
                o.symbols.iter().filter_map(|s| {
                    (s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && (s.section_number != 0 || s.value != 0))
                        .then_some(o.symbol_name(s))
                })
            })
            .collect();
        let mappings = coff::alternate_names(objects.iter().map(Arc::as_ref))?;
        let aliases: FxHashSet<_> = mappings
            .iter()
            .map(|&(from, _)| from)
            .chain(objects.iter().flat_map(|o| {
                o.symbols
                    .iter()
                    .filter_map(|s| (s.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL).then_some(o.symbol_name(s)))
            }))
            .collect();
        // A CONST import's bare name is its slot, which needs no fixup.
        let data_imports: FxHashSet<_> = imports
            .iter()
            .filter(|i| i.import_type == coff_archive::IMPORT_TYPE_DATA)
            .map(|i| i.name.as_slice())
            .collect();
        let code_imports: FxHashSet<_> = imports
            .iter()
            .filter(|i| i.import_type == coff_archive::IMPORT_TYPE_CODE)
            .map(|i| i.name.as_slice())
            .collect();
        let mut generated = Vec::new();
        let candidates = objects
            .iter()
            .flat_map(|o| {
                o.symbols.iter().filter_map(|s| {
                    (s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && s.section_number == 0 && s.value == 0)
                        .then_some(o.symbol_name(s))
                })
            })
            .chain(mappings.iter().filter_map(|&(_, to)| {
                cache.names.lookup(to).filter(|id| cache.active_alias_targets.contains(id)).map(|_| to)
            }))
            .chain(
                objects.iter().flat_map(|o| o.directive_values(bald_coff_directive_option::DirectiveOption::Include)),
            );
        for name in candidates {
            if name.starts_with(b"__imp_")
                || defined.contains(name)
                || !gnu && aliases.contains(name)
                || code_imports.contains(name)
            {
                continue;
            }
            if self.seen.contains(name) {
                continue;
            }
            // A name an archive defines, such as a CONST import's bare
            // name (its slot), normally loads rather than auto-imports.
            // An IAT already selected earlier in GNU input order retains
            // its alias even when a later, still-lazy archive defines it.
            let archived = |name: &[u8]| {
                (cache.names.lookup(name)).is_some_and(|i| cache.definers.get(i).is_some_and(Option::is_some))
            };
            let indirect = [b"__imp_".as_slice(), name].concat();
            if archived(name) && !data_imports.contains(name) && !(gnu && defined.contains(indirect.as_slice())) {
                continue;
            }
            let available =
                data_imports.contains(name) || defined.contains(indirect.as_slice()) || archived(indirect.as_slice());
            if !available {
                continue;
            }
            self.seen.insert(name.to_owned());
            self.names.push(name.to_owned());
            generated.push((name.to_owned(), indirect));
        }
        Ok((!generated.is_empty()).then_some(generated))
    }
}

/// Encode generated aliases as weak externals, without directive name grammar.
pub fn object(machine: u16, aliases: &[Alias]) -> Result<Vec<u8>> {
    let mut out = vec![0; 20];
    out[..2].copy_from_slice(&machine.to_le_bytes());
    out[8..12].copy_from_slice(&20u32.to_le_bytes());
    let count =
        u32::try_from(aliases.len())?.checked_mul(3).ok_or_else(|| anyhow::anyhow!("too many auto-import aliases"))?;
    out[12..16].copy_from_slice(&count.to_le_bytes());
    let mut strings = vec![0; 4];
    for (index, (from, to)) in aliases.iter().enumerate() {
        for (name, weak) in [(to, false), (from, true)] {
            ensure!(!name.is_empty() && !name.contains(&0), "invalid auto-import symbol");
            let mut record = [0; 18];
            if name.len() <= 8 {
                record[..name.len()].copy_from_slice(name);
            } else {
                record[4..8].copy_from_slice(&u32::try_from(strings.len())?.to_le_bytes());
                strings.extend_from_slice(name);
                strings.push(0);
            }
            record[16] = if weak { IMAGE_SYM_CLASS_WEAK_EXTERNAL } else { IMAGE_SYM_CLASS_EXTERNAL };
            record[17] = u8::from(weak);
            out.extend_from_slice(&record);
        }
        let mut aux = [0; 18];
        aux[..4].copy_from_slice(&u32::try_from(index * 3)?.to_le_bytes());
        aux[4..8].copy_from_slice(&3u32.to_le_bytes()); // IMAGE_WEAK_EXTERN_SEARCH_ALIAS
        out.extend_from_slice(&aux);
    }
    let size = u32::try_from(strings.len())?;
    strings[..4].copy_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&strings);
    Ok(out)
}

/// Replace a MinGW reference pointer with its imported data's IAT slot.
pub fn refptr_aliases(objects: &mut [coff::CoffObject<'_>], names: &[Vec<u8>]) -> Vec<Alias> {
    let imported: FxHashSet<_> = names.iter().map(Vec::as_slice).collect();
    let mut aliases = Vec::new();
    for object in objects {
        let word = if object.header.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 { 4 } else { 8 };
        for section in 0..object.sections.len() {
            if object.sections[section].size_of_raw_data != word {
                continue;
            }
            let mut relocs = object.relocs(section);
            let Some(reloc) = relocs.next() else { continue };
            if relocs.next().is_some() || reloc.virtual_address != 0 {
                continue;
            }
            let Some(symbol) = object.symbols.get(reloc.symbol.index()) else {
                continue;
            };
            let target = object.symbol_name(symbol);
            if !imported.contains(target) {
                continue;
            }
            let alias = [b".refptr.".as_slice(), target].concat();
            let indirect = [b"__imp_".as_slice(), target].concat();
            let matching: Vec<_> = object
                .symbols
                .iter()
                .enumerate()
                .filter(|(_, symbol)| {
                    symbol.section_number == section as i32 + 1
                        && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && object.symbol_name(symbol) == alias
                })
                .map(|(index, _)| index)
                .collect();
            if matching.is_empty() {
                continue;
            }
            drop(relocs);
            object.discard_section(section);
            for index in matching {
                object.symbols[index].section_number = 0;
                object.symbols[index].value = 0;
            }
            aliases.push((alias, indirect));
        }
    }
    aliases
}
