//! LLD orphan placement, including unmatched OVERWRITE_SECTIONS.
//! Keep the descriptions as commands so their bodies are replayed, while
//! finding their physical position by LLD's rank-proximity rule.
use crate::OrphanAnchor;
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOTE, SHT_PROGBITS};
use bald_layout_merge_types::OutputSection;
use bald_script_sections::{Command, SecCommand, Sections};
#[derive(Clone, Copy)]
enum Entry {
    Command(usize),
    Orphan(usize),
    Empty(usize, u32),
}
pub(super) fn positions(
    sc: &Sections,
    outsecs: &[OutputSection],
    fed: &[bool],
    by_command: &[Option<usize>],
    lld: bool,
    arch: bald_elf_types::Arch,
) -> Vec<Option<(i64, u32)>> {
    let mut positions = vec![None; outsecs.len()];
    let retention = lld.then(bald_script_empty_policy::Retention::default);
    let mut command = -1;
    let mut ordinal = 0;
    let (entries, generated) = plan(sc, outsecs, fed, by_command, lld, arch);
    for entry in entries {
        match entry {
            Entry::Command(ci) => {
                if lld
                    && generated[ci].is_none()
                    && matches!(&sc.commands()[ci], Command::Output(o)
                    if !retention.as_ref().unwrap().keeps(sc, ci) && o.body.iter().all(|c| matches!(c, SecCommand::Input(_)))
                    && by_command[ci].is_none_or(|oi| !fed[oi] && !outsecs[oi].backend_metadata.produced() && !outsecs[oi].inputs.any()))
                {
                    continue;
                }
                command = ci as i64;
                ordinal = 0;
            }
            Entry::Orphan(oi) => {
                positions[oi] = Some((command, ordinal));
                ordinal += 1;
            }
            Entry::Empty(_, _) => {}
        }
    }
    positions
}
pub(crate) fn empty_positions(
    arch: bald_elf_types::Arch,
    sc: &Sections,
    outsecs: &[OutputSection],
    fed: &[bool],
    by_command: &[Option<usize>],
) -> Vec<(usize, Option<OrphanAnchor>)> {
    let mut previous = None;
    let mut result = Vec::new();
    for entry in plan(sc, outsecs, fed, by_command, false, arch).0 {
        match entry {
            Entry::Orphan(oi) => previous = Some(OrphanAnchor::Section(oi)),
            Entry::Command(ci) => {
                previous = Some(match by_command[ci] {
                    Some(oi) => OrphanAnchor::Section(oi),
                    None => OrphanAnchor::Command(ci),
                });
            }
            Entry::Empty(ci, _) => result.push((ci, previous)),
        }
    }
    result
}

fn plan(
    sc: &Sections,
    outsecs: &[OutputSection],
    fed: &[bool],
    by_command: &[Option<usize>],
    lld: bool,
    arch: bald_elf_types::Arch,
) -> (Vec<Entry>, Vec<Option<u32>>) {
    let marked = |ci: usize| matches!(&sc.commands()[ci], Command::Output(o) if o.overwrite_orphan);
    let mut list: Vec<Entry> = (0..sc.commands().len()).filter(|&ci| !marked(ci)).map(Entry::Command).collect();
    let mut orphans: Vec<Entry> = outsecs
        .iter()
        .enumerate()
        .filter_map(|(oi, output)| match output.script_index() {
            Some(ci) if marked(ci) => Some(Entry::Orphan(oi)),
            Some(_) => None,
            None if sc.claim_linker_made(&output.name).is_none()
                && (!output.backend_metadata.produced()
                    || sc.default_precedes
                    || !outsecs.iter().any(|host| host.name == output.name && host.script_index().is_some())) =>
            {
                Some(Entry::Orphan(oi))
            }
            None => None,
        })
        .collect();
    // Empty descriptions retain their assignments and inherit the previous
    // description's flags even though they contribute no section header.
    // An unmatched description with no inputs of its own does the same.
    let mut inherited = (1 << 27) | (1 << 9) | (1 << 11);
    let mut inherits = Vec::new();
    for (ci, command) in sc.commands().iter().enumerate() {
        if let Command::Output(output) = command {
            if let Some(oi) = by_command[ci] {
                if output.overwrite_orphan
                    && !output.nonalloc
                    && !fed.get(oi).copied().unwrap_or(false)
                    && !outsecs[oi].backend_metadata.produced()
                    && !outsecs[oi].inputs.merged()
                {
                    inherits.push((oi, inherited));
                } else if fed.get(oi).copied().unwrap_or(false)
                    || outsecs[oi].backend_metadata.produced()
                    || outsecs[oi].inputs.merged()
                {
                    let flags = outsecs[oi].flags;
                    inherited = if flags & SHF_WRITE != 0 {
                        (1 << 27) | (1 << 14) | (1 << 8) | (1 << 7)
                    } else {
                        (1 << 27) | (1 << 9) | (1 << 11)
                    };
                    if flags & SHF_ALLOC == 0 {
                        inherited |= 1 << 26;
                    }
                }
            } else if output.overwrite_orphan {
                let value = if output.nonalloc { (1 << 27) | (1 << 26) } else { inherited };
                orphans.push(Entry::Empty(ci, value));
            }
        }
    }
    // Cache generated-input ranks by command, including mixed and renamed hosts.
    let mut generated = vec![None; sc.commands().len()];
    for input in outsecs.iter().filter(|s| s.backend_metadata.produced() && s.size != 0) {
        let spec = sc.claim_linker_made(&input.name).or_else(|| sc.place(sc.linker_file(), &input.name, input.flags));
        for (ci, command) in sc.commands().iter().enumerate() {
            let Command::Output(output) = command else {
                continue;
            };
            let claimed = match spec {
                Some(bald_script_sections::Place::Into { rank: spec, .. }) => {
                    output.body.iter().any(|c| matches!(c, SecCommand::Input(i) if i.rank == spec))
                }
                Some(bald_script_sections::Place::Discard) => false,
                None => output.name.as_bytes() == input.name.as_ref() && !sc.dropped(ci),
            };
            if claimed {
                let mut flags = input.flags | by_command[ci].map_or(0, |oi| outsecs[oi].flags);
                if output.nonalloc {
                    flags &= !SHF_ALLOC;
                }
                if output.readonly {
                    flags &= !SHF_WRITE;
                }
                let value = rank(input, arch, sc, false, flags);
                generated[ci] = Some(generated[ci].map_or(value, |old: u32| old.min(value)));
                break;
            }
        }
    }
    let section_rank = |section: &OutputSection| {
        rank(section, arch, sc, lld && sc.overrides().section(&section.name).is_some(), section.flags)
    };
    let rank_of = |entry: Entry| match entry {
        Entry::Orphan(oi) => inherits
            .iter()
            .find_map(|&(at, value)| (at == oi).then_some(value))
            .unwrap_or_else(|| section_rank(&outsecs[oi])),
        Entry::Empty(_, value) => value,
        Entry::Command(_) => unreachable!(),
    };
    let input_order = lld
        && !sc.commands().iter().any(|command| matches!(command, Command::Output(output) if !output.overwrite_orphan));
    orphans.sort_by_cached_key(|&entry| {
        let ci = match entry {
            Entry::Orphan(_) if input_order => usize::MAX,
            Entry::Orphan(oi) => outsecs[oi].script_index().unwrap_or(usize::MAX),
            Entry::Empty(ci, _) => ci,
            Entry::Command(_) => unreachable!(),
        };
        let synthetic = match entry {
            Entry::Orphan(oi) if outsecs[oi].backend_metadata.produced() => {
                // LLD's createSyntheticSections order breaks equal-rank
                // ties. Ordinary input orphans keep their input order.
                match outsecs[oi].name.as_ref() {
                    b".dynsym" => 1,
                    b".gnu.version" => 2,
                    b".gnu.version_d" => 3,
                    b".gnu.version_r" => 4,
                    b".gnu.hash" => 5,
                    b".hash" => 6,
                    b".dynamic" => 7,
                    b".dynstr" => 8,
                    b".rela.dyn" | b".rel.dyn" => 9,
                    b".relr.dyn" | b".relr.auth.dyn" => 10,
                    b".eh_frame_hdr" => 11,
                    b".eh_frame" => 12,
                    b".got" => 13,
                    b".got.plt" => 14,
                    _ => 15,
                }
            }
            Entry::Command(_) | Entry::Orphan(_) | Entry::Empty(..) => 0,
        };
        let address = match entry {
            Entry::Orphan(oi) if lld => sc.overrides().section(&outsecs[oi].name),
            Entry::Command(_) | Entry::Orphan(_) | Entry::Empty(..) => None,
        };
        (address.is_none(), address.unwrap_or(0), rank_of(entry), ci, synthetic)
    });
    let output_of = |entry: Entry| match entry {
        Entry::Orphan(oi) => Some(oi),
        Entry::Command(ci) if !sc.dropped(ci) && matches!(&sc.commands()[ci], Command::Output(_)) => {
            by_command.get(ci).copied().flatten()
        }
        Entry::Command(_) | Entry::Empty(_, _) => None,
    };
    let common = sc.common_place().and_then(|place| match place {
        bald_script_sections::Place::Into { name, .. } => Some(name),
        bald_script_sections::Place::Discard => None,
    });
    let anchor_rank = |entry: Entry| {
        let oi = output_of(entry)?;
        let output = &outsecs[oi];
        if let Some(value) = output.script_index().and_then(|ci| generated[ci]) {
            return Some(value);
        }
        (fed.get(oi).copied().unwrap_or(false)
            || output.backend_metadata.produced()
            || output.inputs.merged()
            || lld && output.inputs.boundary() && output.script_index().is_some_and(|index| matches!(&sc.commands()[index], Command::Output(description) if description.class_reference))
            || common == Some(output.name.as_ref()))
        .then(|| section_rank(output))
    };
    let retention = lld.then(bald_script_empty_policy::Retention::default);
    // Retained descriptions can remember absent synthetic inputs or selectors.
    // Ordinary symbol/byte-only descriptions never hosted an input.
    let live_description = |entry: Entry| {
        anchor_rank(entry).is_some()
            || lld
                && matches!(entry, Entry::Command(ci) if !sc.dropped(ci)
                && sc.commands()[ci].output().is_some_and(|output| {
                    let retention = retention.as_ref().unwrap();
                    (retention.has_statements(output) || retention.keeps(sc, ci)
                        || by_command[ci].is_some_and(|oi| outsecs[oi].inputs.any()))
                        && (output.body.iter().any(|item| matches!(item, SecCommand::Input(_)))
                            || bald_layout_insert_contract::lld_synthetic(arch, output.name.as_bytes()))
                }))
    };
    // LLD leaves the initial image-start assignment ahead of every orphan.
    let begin = list
        .iter()
        .position(|entry| match entry {
            Entry::Command(ci) => !matches!(&sc.commands()[*ci], Command::Assign(a) if !a.is_dot()),
            Entry::Orphan(_) | Entry::Empty(_, _) => true,
        })
        .map_or(0, |at| {
            at + usize::from(matches!(list[at], Entry::Command(ci) if matches!(&sc.commands()[ci], Command::Assign(_))))
        });
    let must_after = !sc.phdrs().is_empty() || !sc.regions().is_empty();
    let mut next = 0;
    while next < orphans.len() {
        let value = rank_of(orphans[next]);
        let end = next + orphans[next..].partition_point(|&entry| rank_of(entry) == value);
        let mut at = list.len();
        if value & (1 << 26) == 0 {
            let mut closest = None;
            let mut max_proximity = 0;
            for (index, &entry) in list.iter().enumerate().skip(begin) {
                let Some(other) = anchor_rank(entry) else {
                    continue;
                };
                let proximity = (value ^ other).leading_zeros();
                if proximity > max_proximity || proximity == max_proximity && other <= value {
                    closest = Some((index, other));
                    max_proximity = proximity;
                }
            }
            if let Some((index, other)) = closest {
                at = index;
                if other <= value || must_after {
                    at += 1;
                    for (index, &entry) in list.iter().enumerate().skip(at) {
                        let Some(other) = anchor_rank(entry) else {
                            continue;
                        };
                        if (value ^ other).leading_zeros() != max_proximity {
                            break;
                        }
                        at = index + 1;
                    }
                } else {
                    while at > begin && anchor_rank(list[at - 1]).is_none() {
                        at -= 1;
                    }
                }
                if !list[at..].iter().any(|&entry| {
                    matches!(entry, Entry::Orphan(_)) || matches!(entry, Entry::Command(_)) && live_description(entry)
                }) {
                    at = list
                        .iter()
                        .enumerate()
                        .skip(at)
                        .find_map(|(index, entry)| matches!(entry, Entry::Orphan(_)).then_some(index))
                        .unwrap_or(list.len());
                } else {
                    // ld.lld has removed the descriptions that came out
                    // empty with nothing to keep them, so the trailing
                    // assignments behind one are skipped too.
                    let removed = |ci: usize| {
                        lld && by_command[ci]
                            .is_none_or(|oi| anchor_rank(Entry::Command(ci)).is_none() && outsecs[oi].size == 0)
                            && matches!(&sc.commands()[ci], Command::Output(o) if !o.overwrite_orphan
                                && o.body.iter().all(|c| matches!(c, SecCommand::Input(spec) if !spec.keep)))
                    };
                    while at < list.len()
                        && matches!(list[at], Entry::Command(ci) if removed(ci) || matches!(&sc.commands()[ci], Command::Assign(a) if !a.is_dot()))
                    {
                        at += 1;
                    }
                }
            }
        }
        // LLD inserts equal-rank orphans together, including descriptions
        // containing only data commands and thus ineligible as anchors.
        list.splice(at..at, orphans[next..end].iter().copied());
        next = end;
    }
    (list, generated)
}

/// LLD's permission, TLS, RELRO and NOBITS rank bits. The large-section bit
/// has meaning on x86-64; other supported ELF targets do not use it here.
/// Under `-z norelro` no section ranks as RELRO; under `-z now` `.got.plt`
/// does.
fn rank(section: &OutputSection, arch: bald_elf_types::Arch, script: &Sections, addressed: bool, flags: u64) -> u32 {
    let z = script.z;
    let mut rank = if addressed { 0 } else { 1 << 27 };
    if flags & SHF_ALLOC == 0 {
        return rank | (1 << 26);
    }
    let write = flags & SHF_WRITE != 0;
    let executable = flags & SHF_EXECINSTR != 0;
    let large = flags & 0x1000_0000 != 0;
    if !write && !executable {
        if !large {
            rank |= 1 << 9;
        }
        rank |= if section.name.as_ref() == b".interp" {
            1
        } else if section.sh_type == SHT_NOTE {
            2
        } else if section.sh_type != SHT_PROGBITS {
            3
        } else {
            1 << 11
        };
    } else if executable {
        rank |= match (large, write) {
            (true, true) => 1 << 16,
            (true, false) => 1 << 10,
            (false, true) => 1 << 13,
            (false, false) => 1 << 12,
        };
    } else {
        rank |= 1 << 14;
        if flags & SHF_TLS == 0 {
            rank |= 1 << 7;
        }
        let name = section.name.as_ref();
        let relro = !z.norelro
            && (flags & SHF_TLS != 0
                || matches!(
                    section.sh_type,
                    bald_elf_types::SHT_INIT_ARRAY | bald_elf_types::SHT_FINI_ARRAY | bald_elf_types::SHT_PREINIT_ARRAY
                )
                || z.now && name == b".got.plt"
                || matches!(
                    name,
                    b".dynamic"
                        | b".got"
                        | b".got2"
                        | b".toc"
                        | b".ctors"
                        | b".dtors"
                        | b".jcr"
                        | b".eh_frame"
                        | b".fini_array"
                        | b".init_array"
                        | b".preinit_array"
                        | b".data.rel.ro"
                        | b".bss.rel.ro"
                ));
        if !relro {
            rank |= 1 << 8;
        }
        if arch.is_ppc64() && name == b".toc" {
            rank |= 1 << 4;
        } else if arch.is_ppc64() && name == b".got" {
            rank |= 1 << 3;
        } else if name == b".got.plt" {
            rank |= 1 << 5;
        }
        if large {
            rank |= 1 << 9;
        }
    }
    if section.is_nobits() {
        rank |= 1 << 6;
    }
    // Keep RISC-V small data at the data/BSS boundary, within reach of gp.
    if arch.is_riscv()
        && (section.name.as_ref() == b".sdata" || section.is_nobits() && section.name.as_ref() != b".sbss")
    {
        rank |= 1;
    }
    rank
}
