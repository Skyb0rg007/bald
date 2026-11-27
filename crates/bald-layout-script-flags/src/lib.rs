pub mod placement;

pub mod orphans;

use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_types::{ReplayOut, ScriptSecPlan, ScriptWrite};
use bald_script_sections::{Command, Place, SecCommand, Sections};

/// Data commands make a section allocated unless its declared type forbids
/// allocation (in LLD, unless inputs give its flags). NOLOAD removes file contents only from allocated sections.
pub fn apply(
    section: &mut OutputSection,
    description: &bald_script_sections::OutputSection,
    writes_bytes: bool,
    lld: bool,
) {
    section.inputs.set_binary_only(description.raw_contents);
    // LLD takes a section's flags from its inputs: data commands allocate
    // only an inputless description.
    if writes_bytes && !(lld && section.inputs.any()) || (description.raw_contents && section.sh_type != SHT_NOBITS) {
        section.flags |= SHF_ALLOC;
        if section.sh_type == SHT_NOBITS && (!lld || !section.inputs.any()) {
            section.sh_type = SHT_PROGBITS;
        }
    }
    // GNU keeps its typed inputs' type unless data commands give the section
    // contents while READONLY strips the inputs' SHF_WRITE.
    if let Some(sh_type) = description.sh_type
        && (lld || !section.inputs.any() || (writes_bytes && description.readonly && section.flags & SHF_WRITE != 0))
    {
        section.sh_type = sh_type;
    }
    if description.readonly {
        section.flags &= !SHF_WRITE;
    }
    if description.nonalloc {
        section.flags &= !SHF_ALLOC;
        if !lld
            || !matches!(
                section.sh_type,
                bald_elf_types::SHT_REL
                    | bald_elf_types::SHT_RELA
                    | bald_elf_types::SHT_RELR
                    | 0x6000_0001
                    | 0x6000_0002
                    | bald_elf_types::SHT_ANDROID_RELR
            )
        {
            section.sh_type = if !section.inputs.any() && section.name.starts_with(b".note") {
                bald_elf_types::SHT_NOTE
            } else {
                bald_layout_script_types::nonallocated_output_type(&section.name)
            };
        }
    }
    if description.noload && section.flags & SHF_ALLOC != 0 {
        section.sh_type = SHT_NOBITS;
    }
}

/// LLD permits conversion to NOBITS but rejects other conflicting input types.
pub fn validate_type(
    section: &OutputSection,
    description: &bald_script_sections::OutputSection,
    lld: bool,
) -> Result<(), String> {
    if lld
        && section.inputs.any()
        && let Some(wanted) = description.sh_type
        && wanted != SHT_NOBITS
        && wanted != section.sh_type
    {
        return Err(format!(
            "linker script: section {} type {wanted:#x} conflicts with input type {:#x}",
            String::from_utf8_lossy(&section.name),
            section.sh_type,
        ));
    }
    Ok(())
}

/// GNU ld clears NOLOAD inputs even when nonallocation keeps PROGBITS.
pub fn clear_contents(plan: &ScriptSecPlan, replayed: &mut ReplayOut) {
    if !plan.zero_contents {
        return;
    }
    replayed.data.clear();
    replayed.fills.clear();
    replayed.fills.push(ScriptWrite { out_sec: plan.out_sec, offset: 0, len: replayed.size, pattern: vec![0] });
}

/// Avoid per-input script queries when no NOLOAD description exists.
pub fn has_noload(script: &Sections) -> bool {
    script
        .commands()
        .iter()
        .enumerate()
        .any(|(index, command)| !script.dropped(index) && matches!(command, Command::Output(o) if o.noload))
}

/// Can [`input_relocations_discarded`] hold for any input? Only NOLOAD
/// descriptions and `/DISCARD/` suppress relocations.
pub fn may_discard_relocations(script: &Sections) -> bool {
    has_noload(script)
        || script
            .commands()
            .iter()
            .enumerate()
            .any(|(index, command)| !script.dropped(index) && matches!(command, Command::Discard(_)))
}

/// Does the script suppress the relocations in this input section?
pub fn input_relocations_discarded(
    script: &Sections,
    file: bald_input_origin::Source<'_>,
    name: &[u8],
    flags: u64,
) -> bool {
    match script.place(file, name, flags) {
        Some(Place::Into { rank, .. }) => script.commands().iter().enumerate().any(|(index, command)| {
            matches!(command, Command::Output(output) if !script.dropped(index) && output.noload && output.body.iter().any(|item| matches!(item, SecCommand::Input(spec) if spec.rank == rank)))
        }),
        Some(Place::Discard) => true,
        _ => false,
    }
}

/// A data command creates read-only storage. An earlier assignment or FILL
/// initializes the section as writable instead; unmatched input specs do not.
/// `name_flags` adds what the output's name implies (see [`bald_gnu_section_policy::name_flags`]).
pub fn script_only_flags(description: &bald_script_sections::OutputSection, name_flags: u64) -> u64 {
    let first = description.body.iter().find(|command| !matches!(command, SecCommand::Input(_)));
    SHF_ALLOC | name_flags | if matches!(first, Some(SecCommand::Data(_))) { 0 } else { SHF_WRITE }
}

#[cold]
pub fn addressed_outputs(script: &Sections) -> Vec<&[u8]> {
    let mut names = Vec::new();
    for command in script.commands().iter() {
        match command {
            Command::Assign(assignment) => assignment.expr.section_address_refs(&mut names),
            Command::Assert(expr, _) => expr.section_address_refs(&mut names),
            Command::Output(output) => {
                for expr in output.addr.iter().chain(&output.at).chain(&output.align).chain(&output.subalign) {
                    expr.section_address_refs(&mut names);
                }
                for command in &output.body {
                    match command {
                        SecCommand::Assign(assignment) => assignment.expr.section_address_refs(&mut names),
                        SecCommand::Data(data) => data.expr.section_address_refs(&mut names),
                        SecCommand::Input(_) | SecCommand::Fill(_) => {}
                    }
                }
            }
            Command::Discard(_) => {}
        }
    }
    names
}

/// LLD's generated name table participates in script discard matching.
pub fn invalid_name_table(script: Option<&Sections>, lld: bool) -> bool {
    lld && script
        .is_some_and(|script| matches!(script.place(script.linker_file(), b".shstrtab", 0), Some(Place::Discard)))
}

/// INSERT data-only descriptions take the anchor's allocation/write policy.
pub fn insert_flags(script: &Sections, sections: &[OutputSection]) -> u64 {
    script
        .insert()
        .filter(|_| script.lld)
        .and_then(|insert| sections.iter().find(|section| section.name.as_ref() == insert.section.as_bytes()))
        .map_or(SHF_ALLOC, |section| section.flags & (SHF_ALLOC | SHF_WRITE))
}

/// Referenced encapsulation markers retain a C-identifier description even
/// when it receives no native input. This scan runs only for LLD scripts.
pub fn empty_sets<'a, 'link: 'a>(
    script: &'a Sections,
    files: &'a [bald_input_types::FileRef<'link>],
    lld: bool,
) -> rustc_hash::FxHashSet<&'a [u8]> {
    if !lld {
        return Default::default();
    }
    files
        .iter()
        .flat_map(|file| file.symbols[file.first_global..].iter().map(|symbol| file.sym_name(symbol)))
        .chain(script.symbol_refs())
        .filter_map(|name| {
            let suffix = name.strip_prefix(b"__start_").or_else(|| name.strip_prefix(b"__stop_"))?;
            // Script definitions have values without synthesizing set boundaries.
            (!script.symbols().iter().any(|&(assigned, _, _)| assigned == name)).then_some(suffix)
        })
        .filter(|name| {
            name.first().is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
                && name.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        })
        .collect()
}

/// The output section GNU ld makes its special `.text`, which stays
/// read-only whatever its inputs are: the first `.text` statement (or the
/// one `.text` of a link with none). A second `.text` statement is an
/// ordinary section, writable if its inputs are, as GNU ld makes it.
pub fn special_text(outsecs: &[OutputSection]) -> Option<OutputSectionId> {
    let texts = outsecs.iter().enumerate().filter(|(_, section)| section.name.as_ref() == b".text");
    let first = texts.min_by_key(|&(index, section)| (section.script_index().unwrap_or(usize::MAX), index));
    first.map(|(index, _)| OutputSectionId::from_usize_unchecked(index))
}

/// Whether `output` is [`special_text`], asking only of a `.text`.
pub fn is_special_text(outsecs: &[OutputSection], output: OutputSectionId) -> bool {
    outsecs[output].name.as_ref() == b".text" && special_text(outsecs) == Some(output)
}

#[cfg(test)]
mod tests {
    use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE};
    use bald_gnu_section_policy::name_flags;

    #[test]
    fn data_only_bodies_take_bfd_special_section_flags() {
        let gnu = |name: &[u8]| name_flags(name, false, true);
        let wa = SHF_ALLOC | SHF_WRITE;
        for name in [
            &b".data"[..],
            b".data.rel.ro",
            b".data1",
            b".bss",
            b".bss.x",
            b".got",
            b".init_array",
            b".fini_array.5",
            b".preinit_array",
            b".noinit",
            b".persistent",
            b".persistent.bss",
        ] {
            assert_eq!(gnu(name), wa, "{}", String::from_utf8_lossy(name));
        }
        assert_eq!(gnu(b".tdata.x"), wa | SHF_TLS);
        assert_eq!(gnu(b".tbss"), wa | SHF_TLS);
        for name in [&b".text"[..], b".text.x", b".init", b".fini", b".plt"] {
            assert_eq!(gnu(name), SHF_ALLOC | SHF_EXECINSTR);
        }
        assert_eq!(gnu(b".ldata"), wa | 0x1000_0000);
        assert_eq!(gnu(b".lrodata"), SHF_ALLOC | 0x1000_0000);
        assert_eq!(name_flags(b".ldata", false, false), 0);
        // Exact entries and `.`-suffixed ones do not match longer names.
        for name in [&b".data2"[..], b".gotx", b".got.plt", b".textual", b".rodata", b".foo"] {
            assert_eq!(gnu(name), 0, "{}", String::from_utf8_lossy(name));
        }
        assert_eq!(name_flags(b".data", true, true), 0);
    }
}
