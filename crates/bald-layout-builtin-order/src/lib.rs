use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};

/// INSERT augments the GNU default statement order, including writable
/// unwind descriptions after DATA_SEGMENT_ALIGN. Ordinary links retain the
/// built-in rank path without looking up virtual statements.
/// `insert_relro_now` is absent for ordinary links; otherwise it carries eager RELRO mode.
pub fn sort(
    outsecs: &[OutputSection],
    order: &mut [OutputSectionId],
    lld: bool,
    insert_relro_now: Option<bool>,
    machine: u16,
) {
    if !lld && let Some(now) = insert_relro_now {
        let arch = bald_elf_types::Arch::from_machine(machine);
        order.sort_by_key(|&id| {
            let section = &outsecs[id];
            let key = key_for(section, lld, machine);
            let statement =
                arch.and_then(|arch| bald_layout_insert_contract::bounds::orphan_host(section, arch)).map_or_else(
                    || {
                        bald_layout_insert_contract::target_order(
                            arch.unwrap_or(bald_elf_types::Arch::X86_64),
                            Some(now),
                            &section.name,
                            section.flags,
                            section.sh_type,
                        )
                    },
                    |host| bald_layout_insert_contract::default_order(host, section.flags, section.sh_type),
                );
            (section.flags & SHF_ALLOC == 0, statement, key)
        });
    } else {
        order.sort_by_key(|&id| key_for(&outsecs[id], lld, machine));
    }
}

/// Rank of `.eh_frame` and its neighbours in the read-only data.
const UNWIND: u32 = 29;

/// A section's place without a script: its rank, then ties broken to keep
/// ABI groups together; ordinary orphans retain input order.
fn key(s: &OutputSection, lld: bool) -> (u32, bool, u8) {
    // NOBITS RELRO tails follow file-backed tables so they cannot split LOADs.
    let nobits = s.sh_type == SHT_NOBITS;
    if s.flags & (SHF_ALLOC | SHF_WRITE) == SHF_ALLOC
        && let Some((rank, tie)) = unwind_place(&s.name, lld)
    {
        return (rank, nobits, tie);
    }
    let gnu_nobits_orphan = !lld
        && nobits
        && s.flags & (SHF_ALLOC | SHF_TLS) == SHF_ALLOC
        && !bald_layout_default_names::named_by_default_script(&s.name);
    let rank = if gnu_nobits_orphan {
        40
    } else if lld && s.flags & (SHF_ALLOC | SHF_WRITE) == SHF_ALLOC | SHF_WRITE {
        match s.sh_type {
            bald_elf_types::SHT_PREINIT_ARRAY => 31,
            bald_elf_types::SHT_INIT_ARRAY => 32,
            bald_elf_types::SHT_FINI_ARRAY => 33,
            _ => u32::from(s.rank),
        }
    } else {
        u32::from(s.rank)
    };
    let tie = if gnu_nobits_orphan {
        // GNU anchors all non-TLS NOBITS orphans after default .bss, then
        // preserves encounter order across read-only and writable orphans.
        1
    } else if !lld && s.flags & SHF_ALLOC == 0 {
        bald_gnu_default_order::nonalloc_tie(&s.name)
    } else if !lld && rank == 27 {
        match s.name.as_ref() {
            b".rodata" => 0,
            b".rodata1" => 2,
            b".sdata2" => 3,
            b".sbss2" => 4,
            b".ARM.extab" => 5,
            b".ARM.exidx" => 6,
            _ => 1,
        }
    } else {
        abi_tie_rank(s, lld)
    };
    (rank, nobits, tie)
}

/// The read-only unwind tables' order. GNU ld 2.44's default script lists
/// `.eh_frame_hdr`, `.eh_frame`, `.sframe`, `.gcc_except_table`,
/// `.gnu_extab` and `.exception_ranges` after the read-only data, in that
/// order. lld keeps input sections such as `.gcc_except_table` in input
/// order among the read-only data and makes `.eh_frame_hdr`, then
/// `.eh_frame`, after them. bald's output sections are not made in input
/// order, so in lld mode `.gcc_except_table` keeps its rank after the other
/// read-only data: where lld's order follows an input it does not match,
/// but it does for the common `.rodata`, `.gcc_except_table` pair.
fn unwind_place(name: &[u8], lld: bool) -> Option<(u32, u8)> {
    let starts = |prefix: &[u8]| name.starts_with(prefix);
    Some(match name {
        b".eh_frame_hdr" => (UNWIND, 0),
        b".eh_frame" => (UNWIND, 1),
        _ if lld => return None,
        b".sframe" => (UNWIND, 2),
        _ if starts(b".gcc_except_table") => (UNWIND, 3),
        _ if starts(b".gnu_extab") => (UNWIND, 4),
        _ if starts(b".exception_ranges") => (UNWIND, 5),
        _ => return None,
    })
}

fn abi_tie_rank(section: &OutputSection, lld: bool) -> u8 {
    if section.flags & SHF_TLS != 0 {
        // Initialized TLS follows the rank-29 unwind tables and precedes
        // .tbss.
        return 8;
    }
    match section.name.as_ref() {
        // Keep the TOC directly after the GOT, within reach of GOT+0x8000.
        b".ctors" if !lld => 1,
        b".dtors" if !lld => 2,
        b".jcr" if !lld => 3,
        b".got" => 1,
        b".got2" => 2,
        b".toc" => 3,
        // lld makes its build ID, memtag, package and property notes after
        // every input section, in that order. Input package notes retain
        // their input order; the property note is last, so a
        // glibc program's ABI tag and build ID share one PT_NOTE.
        b".note.package" if lld && !section.inputs.any() => 1,
        b".note.gnu.property" if lld => 2,
        _ => 0,
    }
}

fn key_for(section: &OutputSection, lld: bool, machine: u16) -> (u32, bool, u8) {
    let (rank, nobits, mut tie) = key(section, lld);
    // Small-PIC loads address resolver slots from Page(.got) with an
    // unsigned displacement: even a multi-page .igot must follow .got.
    if machine == bald_elf_types::EM_AARCH64 && rank == 34 && matches!(section.name.as_ref(), b".igot" | b".igot.plt") {
        tie = 2;
    }
    (bald_layout_default_names::small_rank(&section.name, machine, lld, rank), nobits, tie)
}

/// LLD places explicitly addressed alloc sections before its ordinary ranks.
pub fn address_first(outsecs: &[OutputSection], order: &mut [OutputSectionId], starts: &[(String, u64)]) {
    if !order.iter().any(|&id| {
        outsecs[id].flags & SHF_ALLOC != 0
            && starts.iter().any(|(name, _)| name.as_bytes() == outsecs[id].name.as_ref())
    }) {
        return;
    }
    order.sort_by_key(|&id| {
        let section = &outsecs[id];
        let address = starts.iter().find_map(|(name, addr)| {
            (section.flags & SHF_ALLOC != 0 && name.as_bytes() == section.name.as_ref()).then_some(*addr)
        });
        (
            section.flags & SHF_ALLOC == 0,
            address.is_none(),
            address.unwrap_or(0),
            section.flags & SHF_WRITE != 0,
            section.flags & SHF_EXECINSTR != 0,
        )
    });
}

/// Keep ordinary links on the compact built-in key; only a RELRO NOBITS
/// tail requires grouping file-backed RELRO sections across their ABI ranks.
pub fn sort_lld(
    sections: &[OutputSection],
    order: &mut [OutputSectionId],
    machine: u16,
    headerless: bool,
    relro: impl Fn(&OutputSection) -> bool,
) {
    let wax = !headerless
        && order.iter().any(|&id| {
            sections[id].flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR) == SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR
        });
    let tail = order.iter().any(|&id| sections[id].is_nobits() && relro(&sections[id]));
    if !wax && !tail {
        sort(sections, order, true, None, machine);
        return;
    }
    let key = |id: OutputSectionId| {
        let section = &sections[id];
        let mut key = key_for(section, true, machine);
        if wax && section.flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR) == SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR {
            key.0 = 27 * 4;
        }
        key
    };
    if !tail {
        order.sort_by_key(|&id| key(id));
    } else {
        order.sort_by_key(|&id| {
            let section = &sections[id];
            let key = key(id);
            if section.flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR) == SHF_ALLOC | SHF_WRITE && relro(section) {
                (30 * 4, section.is_nobits(), key)
            } else {
                (key.0, false, key)
            }
        });
    }
}

/// Place read-only bytes with the headers before an execute-only LOAD.
pub fn sort_execute_only(sections: &[OutputSection], order: &mut [OutputSectionId]) {
    if !order.iter().any(|&id| sections[id].perm_for(true) == bald_elf_types::PF_X) {
        return;
    }
    sort_read_only_first(sections, order);
}

/// A headerless LLD image's order: allocated sections first, read-only,
/// then code, then writable code, then writable data.
pub fn sort_headerless(sections: &[OutputSection], order: &mut [OutputSectionId]) {
    order.sort_by_key(|&id| {
        let flags = sections[id].flags;
        (
            flags & SHF_ALLOC == 0,
            match (flags & SHF_WRITE != 0, flags & SHF_EXECINSTR != 0) {
                (false, false) => 0,
                (false, true) => 1,
                (true, true) => 2,
                (true, false) => 3,
            },
        )
    });
}

/// Keep read-only tables before code when LOADs share file pages. Consumers
/// must not discover the unwind tables through a later alias of the RX page.
pub fn sort_read_only_first(sections: &[OutputSection], order: &mut [OutputSectionId]) {
    order.sort_by_key(|&id| {
        let flags = sections[id].flags;
        if flags & SHF_ALLOC == 0 {
            3
        } else if flags & SHF_WRITE != 0 {
            2
        } else if flags & SHF_EXECINSTR != 0 {
            1
        } else {
            0
        }
    });
}

/// Keep x86-64 large sections outside the contiguous small-model window.
pub fn sort_large(sections: &[OutputSection], order: &mut [OutputSectionId], after_bss: bool) {
    order.sort_by_key(|&id| {
        let section = &sections[id];
        let flags = section.flags;
        if flags & SHF_ALLOC == 0 {
            5
        } else if section.rank < 15 {
            0
        } else if flags & (0x1000_0000 | SHF_EXECINSTR) == 0x1000_0000 | SHF_EXECINSTR {
            1
        } else if after_bss && flags & 0x1000_0000 != 0 && flags & SHF_WRITE == 0 {
            3
        } else if after_bss && flags & 0x1000_0000 != 0 && !section.is_nobits() {
            4
        } else {
            2
        }
    });
}

/// GNU --rosegment puts code and the ELF headers before one readonly data run.
#[cold]
pub fn sort_rosegment(sections: &[OutputSection], order: &mut [OutputSectionId]) {
    order.sort_by_key(|id| {
        let flags = sections[*id].flags;
        if flags & SHF_ALLOC == 0 {
            3
        } else if flags & SHF_EXECINSTR != 0 {
            0
        } else if flags & SHF_WRITE == 0 {
            1
        } else {
            2
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{sort, sort_read_only_first, unwind_place};
    use bald_layout_merge_types::OutputSectionId;

    #[test]
    fn input_package_notes_precede_generated_build_ids_but_synthetic_packages_follow() {
        let mut notes: Vec<_> =
            [b".note.ABI-tag".as_slice(), b".note.package", b".note.gnu.build-id", b".note.gnu.property"]
                .into_iter()
                .map(|name| {
                    bald_layout_section_init::empty_section(name, bald_elf_types::SHF_ALLOC, bald_elf_types::SHT_NOTE)
                })
                .collect();
        // Both ABI/package records came from the input files.
        notes[0].inputs.add_ordinary();
        notes[1].inputs.add_ordinary();
        let mut order: Vec<_> = (0..notes.len()).map(OutputSectionId::from_usize_unchecked).collect();
        sort(&notes, &mut order, true, None, bald_elf_types::EM_AARCH64);
        assert_eq!(order.iter().map(|id| id.index()).collect::<Vec<_>>(), [0, 1, 2, 3]);
        notes[1].inputs = notes[2].inputs;
        sort(&notes, &mut order, true, None, bald_elf_types::EM_AARCH64);
        assert_eq!(order.iter().map(|id| id.index()).collect::<Vec<_>>(), [0, 2, 1, 3]);
    }

    #[test]
    fn unwind_tables_follow_each_personality() {
        let gnu = [
            &b".eh_frame_hdr"[..],
            b".eh_frame",
            b".sframe",
            b".gcc_except_table",
            b".gnu_extab",
            b".exception_ranges",
        ];
        let places: Vec<_> = gnu.iter().map(|n| unwind_place(n, false)).collect();
        assert!(places.windows(2).all(|w| w[0] < w[1]), "{places:?}");
        assert_eq!(unwind_place(b".gcc_except_table", true), None);
        assert!(unwind_place(b".eh_frame_hdr", true) < unwind_place(b".eh_frame", true));
        assert_eq!(unwind_place(b".rodata", false), None);
    }

    #[test]
    fn shared_pages_keep_all_read_only_tables_before_code_in_their_existing_order() {
        let sections: Vec<_> = [
            (b".text".as_slice(), 6),
            (b".rodata", 2),
            (b".eh_frame_hdr", 2),
            (b".eh_frame", 2),
            (b".data", 3),
            (b".debug_info", 0),
        ]
        .into_iter()
        .map(|(name, flags)| bald_layout_section_init::empty_section(name, flags, 1))
        .collect();
        let mut order: Vec<_> = (0..sections.len()).map(OutputSectionId::from_usize_unchecked).collect();
        sort_read_only_first(&sections, &mut order);
        assert_eq!(order.iter().map(|id| id.index()).collect::<Vec<_>>(), [1, 2, 3, 0, 4, 5]);
    }
}
