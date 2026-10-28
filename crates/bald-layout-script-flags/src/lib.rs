//! ELF allocation and contents implied by output-section descriptions.

pub mod orphans;

use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::OutputSection;
use bald_layout_script_types::{ReplayOut, ScriptSecPlan, ScriptWrite};
use bald_script_sections::{Command, Place, SecCommand, Sections};

/// Data commands make a section allocated unless its declared type forbids
/// allocation. NOLOAD removes file contents only from allocated sections.
pub fn apply(
    section: &mut OutputSection,
    description: &bald_script_sections::OutputSection,
    writes_bytes: bool,
    lld: bool,
) {
    if writes_bytes {
        section.flags |= SHF_ALLOC;
        if section.sh_type == SHT_NOBITS {
            section.sh_type = SHT_PROGBITS;
        }
    }
    // GNU keeps its typed inputs' type unless data commands give the section
    // contents while READONLY strips the inputs' SHF_WRITE.
    if let Some(sh_type) = description.sh_type
        && (lld
            || !section.inputs.any()
            || (writes_bytes && description.readonly && section.flags & SHF_WRITE != 0))
    {
        section.sh_type = sh_type;
    }
    if description.readonly {
        section.flags &= !SHF_WRITE;
    }
    if description.nonalloc {
        section.flags &= !SHF_ALLOC;
        section.sh_type = bald_layout_script_types::nonallocated_output_type(&section.name);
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
    replayed.fills.push(ScriptWrite {
        out_sec: plan.out_sec,
        offset: 0,
        len: replayed.size,
        pattern: vec![0],
    });
}

/// Avoid per-input script queries when no NOLOAD description exists.
pub fn has_noload(script: &Sections) -> bool {
    script
        .commands()
        .iter()
        .enumerate()
        .any(|(index, command)| {
            !script.dropped(index) && matches!(command, Command::Output(o) if o.noload)
        })
}

/// Can [`input_relocations_discarded`] hold for any input? Only NOLOAD
/// descriptions and `/DISCARD/` suppress relocations.
pub fn may_discard_relocations(script: &Sections) -> bool {
    has_noload(script)
        || script
            .commands()
            .iter()
            .enumerate()
            .any(|(index, command)| {
                !script.dropped(index) && matches!(command, Command::Discard(_))
            })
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
/// `name_flags` adds what the output's name implies (see [`name_flags`]).
pub fn script_only_flags(
    description: &bald_script_sections::OutputSection,
    name_flags: u64,
) -> u64 {
    let first = description
        .body
        .iter()
        .find(|command| !matches!(command, SecCommand::Input(_)));
    SHF_ALLOC
        | name_flags
        | if matches!(first, Some(SecCommand::Data(_))) {
            0
        } else {
            SHF_WRITE
        }
}

/// The flags BFD's special-section table (`_bfd_elf_special_sections`, and
/// x86-64's own entries) gives an output section of this name that no input
/// section initialized: `.data : { QUAD(0) }` is writable, `.text.x` executable.
/// Entries are exact (`=`), a prefix (`*`), or the name and its `.`-suffixed
/// children (`.`), as BFD's suffix lengths 0, -1 and -2 match. ld.lld
/// derives nothing from the name.
pub fn name_flags(name: &[u8], lld: bool, x86_64: bool) -> u64 {
    if lld {
        return 0;
    }
    const WA: u64 = SHF_ALLOC | SHF_WRITE;
    const AX: u64 = SHF_ALLOC | SHF_EXECINSTR;
    const LARGE: u64 = 0x1000_0000;
    const GENERIC: &[(&[u8], u8, u64)] = &[
        (b".bss", b'.', WA),
        (b".data", b'.', WA),
        (b".data1", b'=', WA),
        (b".dynamic", b'=', SHF_ALLOC),
        (b".fini", b'=', AX),
        (b".fini_array", b'.', WA),
        (b".gnu.linkonce.b", b'.', WA),
        (b".got", b'=', WA),
        (b".init", b'=', AX),
        (b".init_array", b'.', WA),
        (b".noinit", b'.', WA),
        (b".persistent.bss", b'=', WA),
        (b".persistent", b'.', WA),
        (b".preinit_array", b'.', WA),
        (b".plt", b'=', AX),
        (b".tbss", b'.', WA | SHF_TLS),
        (b".tdata", b'.', WA | SHF_TLS),
        (b".text", b'.', AX),
    ];
    const X86_64: &[(&[u8], u8, u64)] = &[
        (b".gnu.linkonce.lb", b'.', WA | LARGE),
        (b".gnu.linkonce.lr", b'.', SHF_ALLOC | LARGE),
        (b".gnu.linkonce.lt", b'.', AX | LARGE),
        (b".lbss", b'.', WA | LARGE),
        (b".ldata", b'.', WA | LARGE),
        (b".lrodata", b'.', SHF_ALLOC | LARGE),
    ];
    let matches = |&&(prefix, kind, _): &&(&[u8], u8, u64)| {
        name.strip_prefix(prefix).is_some_and(|rest| match kind {
            b'=' => rest.is_empty(),
            b'.' => rest.is_empty() || rest[0] == b'.',
            _ => true,
        })
    };
    // BFD searches the backend's table before the generic one.
    let backend = if x86_64 { X86_64 } else { &[] };
    backend
        .iter()
        .find(matches)
        .or_else(|| GENERIC.iter().find(matches))
        .map_or(0, |&(_, _, flags)| flags)
}

#[cold]
pub fn addressed_outputs(script: &Sections) -> Vec<&[u8]> {
    let mut names = Vec::new();
    for command in script.commands().iter() {
        match command {
            Command::Assign(assignment) => assignment.expr.section_address_refs(&mut names),
            Command::Assert(expr, _) => expr.section_address_refs(&mut names),
            Command::Output(output) => {
                for expr in output
                    .addr
                    .iter()
                    .chain(&output.at)
                    .chain(&output.align)
                    .chain(&output.subalign)
                {
                    expr.section_address_refs(&mut names);
                }
                for command in &output.body {
                    match command {
                        SecCommand::Assign(assignment) => {
                            assignment.expr.section_address_refs(&mut names)
                        }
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

/// INSERT data-only descriptions take the anchor's allocation/write policy.
pub fn insert_flags(script: &Sections, sections: &[OutputSection]) -> u64 {
    script
        .insert()
        .filter(|_| script.lld)
        .and_then(|insert| {
            sections
                .iter()
                .find(|section| section.name.as_ref() == insert.section.as_bytes())
        })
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
        .flat_map(|file| {
            file.symbols[file.first_global..]
                .iter()
                .map(|symbol| file.sym_name(symbol))
        })
        .chain(script.symbol_refs())
        .filter_map(|name| {
            name.strip_prefix(b"__start_")
                .or_else(|| name.strip_prefix(b"__stop_"))
        })
        .filter(|name| {
            name.first()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
                && name
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::name_flags;
    use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE};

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
        for name in [
            &b".data2"[..],
            b".gotx",
            b".got.plt",
            b".textual",
            b".rodata",
            b".foo",
        ] {
            assert_eq!(gnu(name), 0, "{}", String::from_utf8_lossy(name));
        }
        assert_eq!(name_flags(b".data", true, true), 0);
    }
}
