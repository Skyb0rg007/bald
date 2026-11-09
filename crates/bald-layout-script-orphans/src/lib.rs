//! Where GNU ld puts an allocated orphan (ldelf.c `ldelf_place_orphan`,
//! ldlang.c `lang_insert_orphan` and `lang_output_section_find_by_flags`):
//! after the script's section of the orphan's class by name, else after the
//! last section whose flags and type match, each later orphan of a class
//! after the previous one — and in the statement list just past the anchor's
//! symbol assignments but before an assignment to `.`, which belongs to the
//! next section.

mod overwrite;

use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOTE, SHT_REL, SHT_RELA};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_script_sections::{Command, SecCommand, Sections};

// The bfd section flags ld compares.
const CONTENTS: u32 = 1 << 0;
const ALLOC: u32 = 1 << 1;
const LOAD: u32 = 1 << 2;
const READONLY: u32 = 1 << 3;
const CODE: u32 = 1 << 4;
const TLS: u32 = 1 << 5;

fn flags_of(o: &OutputSection) -> u32 {
    let mut flags = 0;
    if o.flags & SHF_ALLOC != 0 {
        flags |= ALLOC;
        if !o.is_nobits() {
            flags |= CONTENTS | LOAD;
        }
    } else if !o.is_nobits() {
        flags |= CONTENTS;
    }
    if o.flags & SHF_WRITE == 0 {
        flags |= READONLY;
    }
    if o.flags & SHF_EXECINSTR != 0 {
        flags |= CODE;
    }
    if o.flags & SHF_TLS != 0 {
        flags |= TLS;
    }
    flags
}

/// ld's placement classes, each with the section name it anchors on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Text,
    Rodata,
    Tdata,
    Data,
    Bss,
    Rel,
    Interp,
}

const CLASSES: [Class; 7] =
    [Class::Text, Class::Rodata, Class::Tdata, Class::Data, Class::Bss, Class::Rel, Class::Interp];

impl Class {
    fn of(o: &OutputSection, flags: u32) -> Class {
        if flags & LOAD != 0 && o.sh_type == SHT_NOTE {
            Class::Interp
        } else if flags & (LOAD | CONTENTS | TLS) == 0 {
            Class::Bss
        } else if flags & TLS != 0 {
            Class::Tdata
        } else if flags & READONLY == 0 {
            Class::Data
        } else if flags & LOAD != 0 && matches!(o.sh_type, SHT_REL | SHT_RELA) {
            Class::Rel
        } else if flags & CODE == 0 {
            Class::Rodata
        } else {
            Class::Text
        }
    }

    /// The section ld anchors the class on, and the flags it gives that
    /// section's statement while nothing has been placed in it.
    fn anchor(self) -> Option<(&'static [u8], u32)> {
        let data = CONTENTS | ALLOC | LOAD;
        Some(match self {
            Class::Text => (b".text", data | READONLY | CODE),
            Class::Rodata => (b".rodata", data | READONLY),
            Class::Tdata => (b".tdata", data | TLS),
            Class::Data => (b".data", data),
            Class::Bss => (b".bss", ALLOC),
            Class::Interp => (b".interp", data | READONLY),
            Class::Rel => return None,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// A script command, by index.
    Command(usize),
    /// An orphan, by output section index.
    Orphan(usize),
}

/// Placement-time flags, first input type, and whether inputs supplied them.
#[derive(Clone, Copy)]
struct Statement {
    flags: u32,
    sh_type: Option<u32>,
    inputs: bool,
}

/// Where each allocated orphan goes, as (the script command it follows, -1
/// for none; its position among the orphans after that command).
#[expect(clippy::too_many_arguments, reason = "orphan placement combines script, output and original-input views")]
pub fn positions(
    sc: &Sections,
    outsecs: &[OutputSection],
    fed: &[bool],
    command_sections: &[Option<usize>],
    lld: bool,
    input_types: &[(OutputSectionId, u32)],
    input_writable: &[OutputSectionId],
    arch: bald_elf_types::Arch,
) -> Vec<Option<(i64, u32)>> {
    if lld || sc.commands().iter().any(|c| matches!(c, Command::Output(o) if o.overwrite_orphan)) {
        return overwrite::positions(sc, outsecs, fed, command_sections, lld, arch);
    }
    let commands = &sc.commands();
    let script_names = |name: &[u8]| {
        commands
            .iter()
            .enumerate()
            .any(|(ci, c)| matches!(c, Command::Output(os) if os.name.as_bytes() == name) && !sc.dropped(ci))
    };
    let mut orphans: Vec<_> = outsecs
        .iter()
        .enumerate()
        .filter(|(_, output)| {
            output.flags & SHF_ALLOC != 0
                && output.combined_host().is_none()
                && !output.script_index().is_some_and(|index| !sc.dropped(index))
                && !script_names(&output.name)
                && sc.claim_linker_made(&output.name).is_none()
        })
        .collect();
    if orphans.is_empty() {
        return vec![None; outsecs.len()];
    }
    let mut ranks = vec![usize::MAX; outsecs.len()];
    for (rank, &(section, _)) in input_types.iter().enumerate() {
        ranks[section.index()] = rank;
    }
    // GNU creates its read-only dynamic tables before visiting input orphans,
    // independently of when an output kind lets us determine their sizes.
    orphans.sort_by_key(|&(index, output)| {
        let made = output
            .backend_metadata
            .produced()
            .then(|| match output.name.as_ref() {
                b".interp" => 0,
                b".dynsym" => 1,
                b".dynstr" => 2,
                b".hash" => 3,
                b".gnu.hash" => 4,
                b".gnu.version" => 5,
                b".gnu.version_d" => 6,
                b".gnu.version_r" => 7,
                _ => usize::MAX,
            })
            .filter(|rank| *rank != usize::MAX);
        (usize::from(made.is_none()), made.unwrap_or(ranks[index]))
    });
    // BFD creates .dynamic before GOT tables, including placeholders.
    if let (Some(dynamic), Some(got)) = (
        orphans.iter().position(|(_, o)| o.name.as_ref() == b".dynamic"),
        orphans.iter().position(|(_, o)| matches!(o.name.as_ref(), b".got" | b".got.plt")),
    ) && dynamic > got
    {
        orphans[got..=dynamic].rotate_right(1);
    }
    // Property-note hosts retain NOTE type even after leading script data.
    // Build-id hosts acquire their input type only after orphan placement.
    let metadata_types: Vec<_> = outsecs
        .iter()
        .filter(|input| input.backend_metadata.produced() && input.size != 0 && input.name.as_ref() == b".note.gnu.property")
        .filter_map(|input| {
            if let Some(command) = input.script_index() {
                return Some((command, input.backend_type()));
            }
            let bald_script_sections::Place::Into { rank, .. } =
                sc.claim_linker_made(&input.name)?
            else { return None; };
            commands.iter().enumerate().find_map(|(index, command)| {
                matches!(command, Command::Output(output) if output.body.iter().any(|item| matches!(item, SecCommand::Input(spec) if spec.rank == rank)))
                    .then_some((index, input.backend_type()))
            })
        })
        .collect();
    let input_type = |oi: usize| input_types.iter().find(|(section, _)| section.index() == oi).map(|(_, kind)| *kind);
    let input_flags = |index: usize| {
        let flags = flags_of(&outsecs[index]);
        if input_writable.binary_search(&OutputSectionId::from_usize_unchecked(index)).is_ok() {
            flags & !READONLY
        } else {
            flags
        }
    };
    let statement_of = |entry: Entry| -> Option<Statement> {
        let (command, name, body) = match entry {
            Entry::Orphan(oi) => {
                let o = &outsecs[oi];
                return Some(Statement {
                    flags: flags_of(o),
                    sh_type: Some(input_type(oi).unwrap_or(o.sh_type)),
                    inputs: true,
                });
            }
            Entry::Command(ci) => match &commands[ci] {
                Command::Output(os) if !sc.dropped(ci) => (ci, os.name.as_bytes(), &os.body),
                Command::Assign(_) | Command::Output(_) | Command::Discard(_) | Command::Assert(..) => return None,
            },
        };
        let empty = command_sections
            .get(command)
            .copied()
            .flatten()
            .is_none_or(|oi| !fed.get(oi).copied().unwrap_or(false) && outsecs[oi].size == 0);
        if empty && matches!(name, b".rela.dyn" | b".rel.dyn") {
            return Some(Statement { flags: 0, sh_type: None, inputs: false });
        }
        if empty
            && (name == b".interp"
                || matches!(arch, bald_elf_types::Arch::X86 | bald_elf_types::Arch::X86_64)
                    && matches!(name, b".got" | b".iplt" | b".got.plt" | b".igot.plt"))
        {
            return Some(Statement {
                flags: ALLOC
                    | LOAD
                    | if name == b".interp" {
                        CONTENTS | READONLY
                    } else if name == b".iplt" {
                        READONLY | CODE
                    } else {
                        0
                    },
                sh_type: None,
                inputs: name != b".interp",
            });
        }
        let named = if name == b".sdata" {
            CONTENTS | ALLOC | LOAD
        } else {
            CLASSES
                .iter()
                .filter_map(|class| class.anchor())
                .find(|(anchor, _)| *anchor == name)
                .map_or(0, |(_, flags)| flags)
        };
        let unplaced = Statement { flags: named, sh_type: None, inputs: false };
        let Some(oi) = command_sections.get(command).copied().flatten() else {
            if let Some(made) = outsecs.iter().find(|o| o.name.as_ref() == name && o.backend_metadata.produced()) {
                return Some(Statement { flags: flags_of(made), sh_type: Some(made.sh_type), inputs: true });
            }
            return Some(unplaced);
        };
        let o = &outsecs[oi];
        if let Some(sh_type) = metadata_types
            .iter()
            .find(|(index, _)| *index == command)
            .map(|(_, sh_type)| *sh_type)
            .or_else(|| input_type(oi))
            .or_else(|| o.script_input_type())
        {
            return Some(Statement { flags: input_flags(oi), sh_type: Some(sh_type), inputs: true });
        }
        if named != 0
            && !fed.get(oi).copied().unwrap_or(false)
            && !body.iter().any(|c| matches!(c, SecCommand::Data(_)))
            && !o.backend_metadata.produced()
        {
            return Some(unplaced);
        }
        // A body that only moves `.` (`.stack : { . += 0x40; }`) has no
        // flags yet when ld places orphans: no orphan follows it.
        if o.backend_metadata.produced()
            || fed.get(oi).copied().unwrap_or(false)
            || (o.size != 0
                && !body.iter().any(|c| matches!(c, SecCommand::Data(_)))
                && body.iter().any(|c| matches!(c, SecCommand::Input(_))))
        {
            return Some(Statement { flags: input_flags(oi), sh_type: Some(o.sh_type), inputs: true });
        }
        // Script data supplies storage, but no input ELF type yet.
        if body.iter().any(|c| matches!(c, SecCommand::Data(_))) {
            return Some(Statement { flags: input_flags(oi), sh_type: Some(0), inputs: false });
        }
        Some(unplaced)
    };
    let mut list: Vec<Entry> = (0..commands.len()).map(Entry::Command).collect();
    let mut class_anchor: [Option<Entry>; 7] = [None; 7];
    let mut class_last: [Option<Entry>; 7] = [None; 7];
    for (index, class) in CLASSES.iter().enumerate() {
        if let Some((name, _)) = class.anchor() {
            class_anchor[index] = (commands.iter().enumerate())
                .position(|(ci, c)| matches!(c, Command::Output(os) if os.name.as_bytes() == name) && !sc.dropped(ci))
                .map(Entry::Command);
        }
    }
    let mut note_group = false;
    let has_orphan_rodata = orphans.iter().any(|(_, output)| output.name.as_ref() == b".rodata");
    for (oi, o) in orphans {
        let flags = flags_of(o);
        let sh_type = input_type(oi).unwrap_or(o.sh_type);
        let class = if o.sh_type == SHT_NOTE && flags & LOAD != 0 && !script_names(b".interp") {
            if script_names(b".rodata") || has_orphan_rodata { Class::Rodata } else { Class::Text }
        } else {
            Class::of(o, flags)
        };
        let ci = CLASSES.iter().position(|c| *c == class).unwrap_or(0);
        let entry = Entry::Orphan(oi);
        let mut after = class_last[ci].or(class_anchor[ci]).or_else(|| {
            let empty_hold = (class == Class::Bss).then(|| {
                list.iter().copied().rev().find(|entry| {
                    let Entry::Command(index) = *entry else { return false; };
                    matches!(&commands[index], Command::Output(os) if matches!(os.name.as_bytes(), b".rodata" | b".sdata" | b".text" | b".interp"))
                        && statement_of(*entry).is_some_and(|s| !s.inputs && s.sh_type.is_none())
                })
            }).flatten();
            let found = empty_hold.or_else(|| find_by_flags(&list, &statement_of, flags, sh_type, class != Class::Bss))
                .or_else(|| find_by_flags(&list, &statement_of, flags, sh_type, false))?;
            Some(found)
        });
        // A flags-based fallback does not borrow another class's cursor:
        // a PROGBITS orphan following .text precedes NOTE orphans there.
        if o.sh_type == SHT_NOTE && flags & LOAD != 0 {
            if o.name.as_ref() == b".note.gnu.build-id" && class_last[ci].is_none() {
                after = class_anchor[ci].or_else(|| find_by_flags(&list, &statement_of, flags, sh_type, true));
            }
            if let Some(anchor) = note_anchor(&list, &statement_of, outsecs, command_sections, o.align) {
                note_group = true;
                after = anchor;
            }
        }
        let mut at = insert_after(&list, commands, after, &statement_of);
        // Loader relocation orphans extend the general relocation run. PLT
        // records belong to DT_JMPREL, so they cannot split that run.
        if class == Class::Rel
            && o.size != 0
            && !matches!(o.name.as_ref(), b".rela.plt" | b".rel.plt" | b".rela.iplt" | b".rel.iplt")
            && let Some(plt) = list.iter().position(|entry| {
                matches!(entry, Entry::Command(index) if matches!(&commands[*index],
                    Command::Output(output) if matches!(output.name.as_bytes(), b".rela.plt" | b".rel.plt")))
            })
        {
            let previous = list[..plt].iter().rev().copied().find(|entry| match entry {
                Entry::Orphan(_) => true,
                Entry::Command(index) => matches!(&commands[*index], Command::Output(_) | Command::Discard(_)),
            });
            at = at.min(insert_after(&list, commands, previous, &statement_of));
        }
        // The named rodata hold precedes notes already orphaned into its
        // class, independently of which input object supplied them first.
        if o.name.as_ref() == b".rodata"
            && !script_names(b".interp")
            && let Some(first_note) = list
                .iter()
                .position(|entry| matches!(entry, Entry::Orphan(index) if outsecs[*index].sh_type == SHT_NOTE))
        {
            at = at.min(first_note);
        }
        // After a grouped note, a non-note skips the remaining notes.
        let is_note = |entry| statement_of(entry).is_some_and(|s| s.sh_type == Some(SHT_NOTE) && s.flags & LOAD != 0);
        if note_group
            && o.name.as_ref() != b".rodata"
            && o.sh_type != SHT_NOTE
            && list.get(at).is_some_and(|&entry| is_note(entry))
            && let Some(&last) = list.iter().skip(at).rfind(|&&entry| is_note(entry))
        {
            at = insert_after(&list, commands, Some(last), &statement_of);
        }
        list.insert(at, entry);
        class_last[ci] = Some(entry);
    }
    let mut out = vec![None; outsecs.len()];
    let mut anchor: i64 = -1;
    let mut position = 0u32;
    for entry in list {
        match entry {
            Entry::Command(ci) => {
                anchor = ci as i64;
                position = 0;
            }
            Entry::Orphan(oi) => {
                out[oi] = Some((anchor, position));
                position += 1;
            }
        }
    }
    out
}
// Loaded notes group by descending alignment.
fn note_anchor(
    list: &[Entry],
    statement_of: &impl Fn(Entry) -> Option<Statement>,
    outsecs: &[OutputSection],
    command_sections: &[Option<usize>],
    alignment: u64,
) -> Option<Option<Entry>> {
    let mut first = None;
    let mut previous = None;
    let mut before_first = None;
    let mut after = None;
    for &entry in list {
        let Some(statement) = statement_of(entry).filter(|statement| statement.sh_type.is_some()) else {
            continue;
        };
        if statement.sh_type == Some(SHT_NOTE) && statement.flags & LOAD != 0 {
            if first.is_none() {
                first = Some(entry);
                before_first = previous;
            }
            let section = match entry {
                Entry::Command(command) => command_sections.get(command).copied().flatten(),
                Entry::Orphan(section) => Some(section),
            };
            if section.is_some_and(|section| outsecs[section].align >= alignment) {
                after = Some(entry);
            }
        } else if first.is_some() {
            break;
        }
        previous = Some(entry);
    }
    first.map(|_| after.or(before_first))
}

/// ld's `lang_output_section_find_by_flags`: the last statement of the
/// list that an orphan with these flags may follow. `typed` compares ELF
/// types too, as ld does before retrying without.
fn find_by_flags(
    list: &[Entry],
    statement_of: &dyn Fn(Entry) -> Option<Statement>,
    flags: u32,
    sh_type: u32,
    typed: bool,
) -> Option<Entry> {
    let candidates = || {
        list.iter().filter_map(move |&entry| {
            let statement = statement_of(entry)?;
            if typed
                && (statement.sh_type.map_or(matches!(sh_type, SHT_REL | SHT_RELA), |t| t != sh_type)
                    || flags & (CONTENTS | LOAD | TLS) == 0 && (statement.flags ^ flags) & READONLY != 0)
            {
                return None;
            }
            Some((entry, statement.flags))
        })
    };
    let last = |mask: u32| candidates().filter(|&(_, look)| (look ^ flags) & mask == 0).map(|(entry, _)| entry).last();
    if !typed && flags & READONLY != 0 && matches!(sh_type, SHT_REL | SHT_RELA) {
        // Relocation orphans follow all read-only contents, including code.
        // Preferring an earlier non-code match inserts empty relocations too
        // early and changes the inherited AT history of later code outputs.
        return last(CONTENTS | ALLOC | LOAD | READONLY | TLS);
    }
    if flags & (ALLOC | CONTENTS | LOAD | TLS) == ALLOC {
        return last(CONTENTS | ALLOC | LOAD | READONLY | CODE | TLS).or_else(|| last(ALLOC));
    }
    if let Some(found) = last(CONTENTS | ALLOC | LOAD | READONLY | CODE | TLS) {
        return Some(found);
    }
    if flags & CODE != 0 && flags & ALLOC != 0 {
        // A writable code section will do.
        last(CONTENTS | ALLOC | LOAD | CODE | TLS)
    } else if flags & READONLY != 0 && flags & ALLOC != 0 {
        // `.rodata` can go after `.text`.
        last(CONTENTS | ALLOC | LOAD | READONLY)
    } else if flags & TLS != 0 && flags & ALLOC != 0 {
        // `.tdata` after `.data`, `.tbss` after `.tdata`, and the two stay
        // together in that order.
        let mut found = None;
        let mut seen_tls = false;
        for (entry, look) in list.iter().filter_map(|&entry| Some((entry, statement_of(entry)?.flags))) {
            let differ = look ^ (flags | LOAD | CONTENTS);
            if differ & (TLS | ALLOC) == 0 {
                if look & LOAD == 0 && flags & LOAD != 0 {
                    break;
                }
                found = Some(entry);
                seen_tls = true;
            } else if seen_tls {
                break;
            } else if differ & (CONTENTS | ALLOC | LOAD) == 0 {
                found = Some(entry);
            }
        }
        found
    } else if flags & CONTENTS != 0 && flags & ALLOC != 0 {
        // `.data` after `.rodata`.
        last(CONTENTS | ALLOC | LOAD | TLS)
    } else if flags & ALLOC != 0 {
        // `.bss` after any allocated section.
        last(ALLOC)
    } else {
        None
    }
}

/// ld's `insert_os_after`: the list position just past `after` (the start
/// of the list for none) and the assignments behind it — but before an
/// assignment to `.`, which sets up the next section's address. With no
/// anchor, the first assignment to `.` (the image's start) stays in front.
fn insert_after(
    list: &[Entry],
    commands: &[Command],
    after: Option<Entry>,
    statement_of: &dyn Fn(Entry) -> Option<Statement>,
) -> usize {
    let start = match after.and_then(|after| list.iter().position(|e| *e == after)) {
        Some(p) => p + 1,
        None => 0,
    };
    let mut ignore_first = after.is_none();
    let mut dot_assignment = None;
    for (i, &entry) in list.iter().enumerate().skip(start) {
        match entry {
            Entry::Command(ci) => match &commands[ci] {
                Command::Assign(a) => {
                    if a.is_dot() && dot_assignment.is_none() {
                        if !ignore_first {
                            dot_assignment = Some(i);
                        }
                        ignore_first = false;
                    }
                }
                Command::Assert(..) => {}
                Command::Output(_) | Command::Discard(_) => {
                    return next_section(i, dot_assignment, statement_of(entry));
                }
            },
            Entry::Orphan(_) => return next_section(i, dot_assignment, statement_of(entry)),
        }
    }
    list.len()
}

/// In front of the next section — or of the assignment to `.` before it,
/// unless that section holds non-allocated input.
fn next_section(at: usize, dot_assignment: Option<usize>, next: Option<Statement>) -> usize {
    match dot_assignment {
        Some(assign) if next.is_none_or(|s| !s.inputs || s.flags & ALLOC != 0) => assign,
        _ => at,
    }
}

/// A point in the interleaved script and physical-section walk.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OrphanAnchor {
    Section(usize),
    Command(usize),
}

/// Empty overwrite descriptions, with the physical section after which their
/// assignments execute. Nonempty descriptions use the ordinary section events.
pub fn empty_overwrite_positions(
    arch: bald_elf_types::Arch,
    sc: &Sections,
    outsecs: &[OutputSection],
    fed: &[bool],
) -> Vec<(usize, Option<OrphanAnchor>)> {
    let mut by_command = vec![None; sc.commands().len()];
    for (oi, output) in outsecs.iter().enumerate() {
        if let Some(ci) = output.script_index() {
            by_command[ci] = Some(oi);
        }
    }
    if !sc.commands().iter().enumerate().any(|(ci, command)| matches!(command, Command::Output(output) if output.overwrite_orphan && by_command[ci].is_none())) { return Vec::new(); }
    overwrite::empty_positions(arch, sc, outsecs, fed, &by_command)
}

#[cfg(test)]
mod tests {
    use super::{ALLOC, CODE, CONTENTS, Entry, LOAD, READONLY, Statement, find_by_flags};
    #[test]
    fn relocation_orphan_follows_later_code_after_an_earlier_readonly_output() {
        let list = [Entry::Command(0), Entry::Command(1)];
        let flags = ALLOC | LOAD | CONTENTS | READONLY;
        let statement = |entry| {
            Some(Statement {
                flags: flags | if entry == Entry::Command(1) { CODE } else { 0 },
                sh_type: Some(bald_elf_types::SHT_PROGBITS),
                inputs: true,
            })
        };
        assert!(find_by_flags(&list, &statement, flags, bald_elf_types::SHT_RELA, false) == Some(Entry::Command(1)));
        assert!(
            find_by_flags(&list, &statement, flags, bald_elf_types::SHT_PROGBITS, false) == Some(Entry::Command(0))
        );
    }
}
