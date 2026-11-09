//! The section, unwind records and effective targets one candidate observes.
use bald_elf_abi::Rela;
use bald_icf_candidates::{CandidateContext, relocation_target};
use bald_icf_types::{Target, fde_identity_end};
use bald_input_types::{InputSectionId, SectionId};
use bald_relink_reuse::Key;
use std::collections::BTreeSet;

pub fn key(context: &CandidateContext<'_>, section: InputSectionId, fingerprinted: bool) -> Option<[u8; 16]> {
    let mut key = Key::default();
    key.bytes(b"icf-candidate-inputs-v10");
    key.word(u64::from(fingerprinted));
    // Personality changes CFI/LSDA eligibility; retain it in the existing word.
    key.word(context.relocations.arch as u64 | (u64::from(context.relocations.binding.lld) << 32));
    key.word(section.file().get() as u64);
    key.word(section.section().get() as u64);
    let object = &context.relocations.files[section.file().index()];
    let header = &object.sections[section.section().index()];
    key.word(header.sh_flags);
    let name = object.section_name(header);
    key.bytes(name);
    let (lsdas, bare) = &context.lsda_indexes[section.file().index()];
    let lsda = name.strip_prefix(b".text.").and_then(|suffix| lsdas.get(suffix)).copied();
    key.optional(lsda.map(|id| id.get() as u64));
    key.word(u64::from(name == b".text" && *bare));
    key.word(u64::from(!lsdas.is_empty() || *bare));
    let mut tables = BTreeSet::new();
    stream(context, section, section.section(), &mut key, &mut tables)?;
    if let Some(lsda) = lsda {
        tables.insert(lsda);
    }
    let index = context.fde_indexes[section.file().index()].as_ref()?;
    let fdes = index.get(section.section());
    key.word(fdes.len() as u64);
    for fde in fdes {
        key.word(fde.eh_shndx.get() as u64);
        let bytes = object.section_bytes(fde.eh_shndx.index()).ok()?;
        let relas = index.relocations(object, fde.eh_shndx)?;
        for (cie, offset, len) in [(false, fde.off, fde.len), (true, fde.cie_off, fde.cie_len)] {
            let start = offset as usize;
            let end = start.checked_add(len as usize)?;
            // FDE lengths and self-relative CIE pointers encode placement,
            // which the candidate builder excludes from fold identity.
            let contents = if cie { start } else { start.checked_add(8)? };
            let records = fde.record_relocations(&relas, cie);
            let records = records.iter().filter(|rela| rela.r_offset >= offset as u64 && rela.r_offset < end as u64);
            let identity_end = if cie {
                end
            } else {
                let floor = records.clone().fold(contents, |floor, rela| {
                    floor.max(
                        rela.r_offset as usize + bald_icf_relocations::field(context.relocations.arch, rela.rtype()).0,
                    )
                });
                fde_identity_end(bytes, floor, end)
            };
            key.bytes(bytes.get(contents..identity_end)?);
            key.word(records.clone().count() as u64);
            for rela in records {
                key.word(rela.r_offset - offset as u64);
                if !cie && rela.r_offset == offset as u64 + 8 {
                    key.word(rela.rtype() as u64);
                    let symbol = object.symbols.get(rela.sym() as usize)?;
                    key.word(symbol.st_value.wrapping_add(rela.r_addend as u64));
                } else {
                    relocation(context, section, fde.eh_shndx, &rela, &mut key, &mut tables)?;
                }
            }
        }
    }
    // CFI can infer an unnamed LSDA from a local exception-table target.
    for table in tables {
        stream(context, section, table, &mut key, &mut BTreeSet::new())?;
    }
    Some(key.finish())
}
fn stream(
    context: &CandidateContext<'_>,
    section: InputSectionId,
    input: SectionId,
    key: &mut Key,
    tables: &mut BTreeSet<SectionId>,
) -> Option<()> {
    let object = context.relocations.files[section.file().index()];
    key.word(input.get() as u64);
    key.bytes(object.section_bytes(input.index()).ok()?);
    let relas = object.relas_for(input.index()).ok()?;
    key.word(relas.len() as u64);
    for rela in relas {
        key.word(rela.r_offset);
        relocation(context, section, input, &rela, key, tables)?;
    }
    Some(())
}
fn relocation(
    context: &CandidateContext<'_>,
    section: InputSectionId,
    input: SectionId,
    rela: &Rela,
    key: &mut Key,
    tables: &mut BTreeSet<SectionId>,
) -> Option<()> {
    let object = context.relocations.files[section.file().index()];
    key.word(rela.rtype() as u64);
    key.word(rela.r_addend as u64);
    // FDE pc_begin consumes the input symbol value rather than its binding.
    key.word(object.symbols.get(rela.sym() as usize)?.st_value);
    let target = relocation_target(&context.relocations, section.file(), object, input, rela)?;
    match target {
        Target::Cand(id, offset) => {
            key.word(0);
            key.word(id.index() as u64);
            key.word(offset);
        }
        Target::Absolute(value, addend) => {
            key.word(1);
            key.word(value);
            key.word(addend);
        }
        Target::Global(id, addend) => {
            key.word(2);
            key.word(id as u64);
            key.word(addend);
        }
        Target::Section(id, offset) => {
            key.word(3);
            key.word(id.file().get() as u64);
            key.word(id.section().get() as u64);
            key.word(offset);
            let owner = context.relocations.files[id.file().index()];
            let header = owner.sections.get(id.section().index())?;
            let name = owner.section_name(header);
            key.bytes(name);
            if id.file() == section.file() && name.starts_with(b".gcc_except_table") {
                tables.insert(id.section());
            }
        }
        Target::Merge(namespace, offset, extra) => {
            key.word(4);
            key.word(namespace);
            key.word(offset);
            key.word(extra);
        }
        Target::Indirect(symbol, addend) => {
            key.word(6);
            key.word(symbol.file.get() as u64);
            key.word(symbol.sym.get() as u64);
            key.word(addend);
        }
        Target::UnmappedMerge(section, offset, extra) => {
            key.word(7);
            key.word(section.file().get() as u64);
            key.word(section.section().get() as u64);
            key.word(offset);
            key.word(extra);
        }
        Target::Lsda(offset) => {
            key.word(5);
            key.word(offset);
        }
    }
    Some(())
}
