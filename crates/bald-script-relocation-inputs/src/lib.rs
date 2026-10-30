//! GNU dynamic-relocation inputs selected separately from the default pool.
use bald_elf_types::{Arch, SHF_ALLOC, SHT_CREL, SHT_REL, SHT_RELA};
use bald_input_types::{FileRef, ObjectFile};
use bald_script_sections::{Command, InputSpec, InputSpecId, Place, Sections};
use rustc_hash::FxHashMap;

pub fn name(arch: Arch, object: &ObjectFile<'_>, section: usize) -> Vec<u8> {
    [
        if arch.uses_rela() {
            b".rela".as_slice()
        } else {
            b".rel"
        },
        object.section_name(&object.sections[section]),
    ]
    .concat()
}

/// BFD attaches generated dynamic inputs to the first object's internal file.
pub fn placement<'a>(
    script: &'a Sections,
    arch: Arch,
    object: &ObjectFile<'_>,
    section: usize,
    owner: &ObjectFile<'_>,
) -> Option<Place<'a>> {
    let selected = script.place(
        owner.origin.source(owner.name),
        &name(arch, object, section),
        SHF_ALLOC,
    )?;
    let pool = if arch.uses_rela() {
        b".rela.dyn".as_slice()
    } else {
        b".rel.dyn"
    };
    (Some(selected) != script.place(owner.origin.source(owner.name), pool, SHF_ALLOC))
        .then_some(selected)
}

fn possible(spec: &InputSpec) -> bool {
    spec.matches_flags(SHF_ALLOC)
        && spec.sections.iter().any(|pattern| {
            let expression = pattern.expression();
            let prefix = expression
                .as_bytes()
                .split(|b| matches!(b, b'*' | b'?' | b'[' | b'\\'))
                .next()
                .unwrap();
            prefix.starts_with(b".rel") || b".rela".starts_with(prefix)
        })
}

pub fn discarded_inputs(script: &Sections) -> bool {
    script
        .commands()
        .iter()
        .any(|command| matches!(command, Command::Discard(specs) if specs.iter().any(possible)))
}

/// Reserve zero-width slots before dynamic sizing knows which sites survive.
/// The ordinary no-script/LLD/partial-link routes never construct this map.
#[cold]
pub fn slots(script: &Sections, files: &[FileRef], disabled: bool) -> FxHashMap<InputSpecId, u32> {
    let mut slots = FxHashMap::default();
    if disabled {
        return slots;
    }
    let Some(owner) = files.first() else {
        return slots;
    };
    let Some(arch) = files.iter().find_map(|object| {
        Arch::from_header(
            object.e_machine,
            object.elf32,
            object.big_endian,
            object.e_flags,
        )
    }) else {
        return slots;
    };
    let pool = if arch.uses_rela() {
        b".rela.dyn".as_slice()
    } else {
        b".rel.dyn".as_slice()
    };
    let pool_rank = script
        .place(owner.origin.source(owner.name), pool, SHF_ALLOC)
        .and_then(|p| {
            if let Place::Into { rank, .. } = p {
                Some(rank)
            } else {
                None
            }
        });
    let selectors: Vec<_> = script
        .commands()
        .iter()
        .filter_map(|command| {
            if let Command::Output(output) = command {
                Some(output)
            } else {
                None
            }
        })
        .flat_map(|output| output.body.iter().filter_map(|c| c.input()))
        .filter(|spec| Some(spec.rank) != pool_rank && possible(spec))
        .collect();
    if selectors.is_empty() {
        return slots;
    }
    for object in files {
        let Some(arch) = Arch::from_header(
            object.e_machine,
            object.elf32,
            object.big_endian,
            object.e_flags,
        ) else {
            continue;
        };
        let prefix = if arch.uses_rela() {
            b".rela".as_slice()
        } else {
            b".rel".as_slice()
        };
        if !selectors.iter().any(|spec| {
            spec.sections.iter().any(|pattern| {
                pattern.exact_name().is_none_or(|name| {
                    name.strip_prefix(prefix).is_some_and(|target| {
                        memchr::memmem::find(object.shstrtab, target).is_some()
                    })
                })
            })
        }) {
            continue;
        }
        for relocation in object
            .sections
            .iter()
            .filter(|s| matches!(s.sh_type, SHT_REL | SHT_RELA | SHT_CREL))
        {
            let target = relocation.sh_info as usize;
            if object
                .sections
                .get(target)
                .is_none_or(|s| s.sh_flags & SHF_ALLOC == 0)
            {
                continue;
            }
            if let Some(Place::Into { rank, .. }) =
                placement(script, arch, object, target, files[0])
            {
                slots.insert(rank, if arch.uses_rela() { SHT_RELA } else { SHT_REL });
            }
        }
    }
    slots
}

/// Keep the pooled backend at its own matching pattern when this host also
/// contains separately selected dynamic inputs.
pub fn pool_at_spec(script: &Sections, files: &[FileRef], name: &[u8], spec: InputSpecId) -> bool {
    files.first().is_some_and(|owner|matches!(script.place(owner.origin.source(owner.name),name,SHF_ALLOC),Some(Place::Into {rank,..}) if rank==spec))
}
