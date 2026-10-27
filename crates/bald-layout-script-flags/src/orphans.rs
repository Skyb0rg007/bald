//! Allocation and load classes for unclaimed inputs sharing a script name.
use bald_elf_types::{SHF_ALLOC, SHT_NOBITS};
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::OutSecs;
use bald_script_sections::{Command, Place, SecCommand, Sections};
use rustc_hash::FxHashMap;
use std::sync::OnceLock;

struct Description {
    command: usize,
    class: OnceLock<Option<(bool, bool, u32)>>,
}

pub struct Classes<'a, 'link> {
    script: &'a Sections,
    files: &'a [FileRef<'link>],
    discarded: &'a [Option<Vec<bool>>],
    names: FxHashMap<&'a [u8], Vec<Description>>,
}
impl<'a, 'link> Classes<'a, 'link> {
    pub fn new(
        script: &'a Sections,
        files: &'a [FileRef<'link>],
        discarded: &'a [Option<Vec<bool>>],
    ) -> Self {
        let mut names: FxHashMap<_, Vec<_>> = script
            .commands()
            .iter()
            .enumerate()
            .filter_map(|(index, command)| match command {
                Command::Output(o)
                    if !script.lld && !script.dropped(index) && (o.noload || o.nonalloc) =>
                {
                    Some((o.name.as_bytes(), Vec::new()))
                }
                Command::Assign(_)
                | Command::Output(_)
                | Command::Discard(_)
                | Command::Assert(..) => None,
            })
            .collect();
        if !names.is_empty() {
            for (command, item) in script.commands().iter().enumerate() {
                if let Command::Output(o) = item
                    && !script.dropped(command)
                    && let Some(descriptions) = names.get_mut(o.name.as_bytes())
                {
                    descriptions.push(Description {
                        command,
                        class: OnceLock::new(),
                    });
                }
            }
        }
        Self {
            script,
            files,
            discarded,
            names,
        }
    }
    // BFD compares allocation, load and the ELF type before final emission.
    // A retyped initialized description can still have SHT_NULL at that point.
    // Resolve actual input classes only for a colliding orphan.
    fn class(&self, description: &Description) -> Option<(bool, bool, u32)> {
        *description.class.get_or_init(|| {
            let Command::Output(output) = &self.script.commands()[description.command] else {
                unreachable!()
            };
            if !output.noload && !output.nonalloc {
                return None;
            }
            let data = output
                .body
                .iter()
                .any(|item| matches!(item, SecCommand::Data(_)));
            let assigned = output
                .body
                .iter()
                .any(|item| matches!(item, SecCommand::Assign(_)));
            if output.noload && (data || assigned) {
                return Some((data, false, 0));
            }
            let specs: Vec<_> = output
                .body
                .iter()
                .filter_map(|item| match item {
                    SecCommand::Input(spec) => Some(spec.rank),
                    SecCommand::Assign(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
                })
                .collect();
            let mut first_type = None;
            let mut allocated = false;
            let mut loaded = false;
            if !specs.is_empty() {
                for (fi, file) in self.files.iter().enumerate() {
                    for (si, input) in file.sections.iter().enumerate().skip(1) {
                        if self.discarded[fi].as_ref().is_some_and(|mask| mask[si]) {
                            continue;
                        }
                        if let Some(Place::Into { rank, .. }) = self.script.place(
                            file.origin.source(file.name),
                            file.section_name(input),
                            input.sh_flags,
                        ) && specs.contains(&rank)
                        {
                            first_type.get_or_insert(input.sh_type);
                            allocated |= input.sh_flags & SHF_ALLOC != 0;
                            loaded |=
                                input.sh_flags & SHF_ALLOC != 0 && input.sh_type != SHT_NOBITS;
                        }
                    }
                }
            }
            if output.noload {
                return first_type.map(|_| (allocated, false, 0));
            }
            if let Some(kind) = first_type {
                Some((false, loaded, if allocated { 0 } else { kind }))
            } else {
                data.then_some((false, false, 0))
            }
        })
    }
    pub fn section(
        &self,
        outputs: &mut OutSecs,
        name: &[u8],
        flags: u64,
        kind: u32,
        lld: bool,
    ) -> OutputSectionId {
        let class = (
            flags & SHF_ALLOC != 0,
            flags & SHF_ALLOC != 0 && kind != SHT_NOBITS,
            kind,
        );
        let separate = !lld
            && self.names.get(name).is_some_and(|descriptions| {
                descriptions.iter().all(|description| {
                    self.class(description)
                        .is_some_and(|expected| expected != class)
                })
            });
        if !separate {
            return outputs.get_sec_for(name, flags, kind, lld);
        }
        if let Some(index) = outputs.secs.iter().position(|o| {
            o.name.as_ref() == name
                && !o.script_name_primary
                && o.script_command.is_none()
                && (o.flags & SHF_ALLOC) == (flags & SHF_ALLOC)
                && (o.sh_type == SHT_NOBITS) == (kind == SHT_NOBITS)
        }) {
            return OutputSectionId::from_usize_unchecked(index);
        }
        let index = outputs.add_unique(name, flags, kind);
        outputs.secs[index.index()].script_name_primary = false;
        index
    }
}

/// GNU's x86 backends create empty tables before orphan placement. They
/// participate in LMA propagation even when their headers are later stripped.
pub fn add_backend_tables(script: &Sections, outputs: &mut OutSecs, machine: u16, disabled: bool) {
    use bald_elf_types::{EM_386, EM_X86_64, SHF_WRITE, SHT_PROGBITS, SHT_REL, SHT_RELA};
    if disabled || script.insert().is_some() || !matches!(machine, EM_386 | EM_X86_64) {
        return;
    }
    let (rel, kind, align): (&[u8], _, _) = if machine == EM_X86_64 {
        (b".rela.dyn", SHT_RELA, 8)
    } else {
        (b".rel.dyn", SHT_REL, 4)
    };
    for (name, flags, kind) in [
        (&b".got"[..], SHF_ALLOC | SHF_WRITE, SHT_PROGBITS),
        (&b".got.plt"[..], SHF_ALLOC | SHF_WRITE, SHT_PROGBITS),
        (&b".igot.plt"[..], SHF_ALLOC | SHF_WRITE, SHT_PROGBITS),
        (rel, SHF_ALLOC, kind),
    ] {
        if outputs.secs.iter().any(|o| o.name.as_ref() == name)
            || script.claim_linker_made(name).is_some()
        {
            continue;
        }
        let index = outputs.get_sec(name, flags, kind);
        outputs.secs[index.index()].set_generated_alignment(align);
    }
}
