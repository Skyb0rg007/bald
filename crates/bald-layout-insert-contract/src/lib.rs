//! Exact default output descriptions for an INSERT group's own anchor.
pub mod bounds;
use bald_elf_types::Arch;
use bald_script_sections::{Command, Sections};
use std::ops::Range;

// Missing and self-owned anchors are rare; keep their lookup off the hot loop.
#[cold]
#[inline(never)]
pub fn validate(
    sc: &Sections,
    arch: Arch,
    anchor: &[u8],
    commands: Range<usize>,
) -> anyhow::Result<()> {
    let describes =
        |cmd: &Command| matches!(cmd, Command::Output(os) if os.name.as_bytes() == anchor);
    if sc.commands()[commands.clone()].iter().any(describes)
        && (sc.lld || !default_anchor(arch, anchor))
        && !sc
            .commands()
            .iter()
            .enumerate()
            .any(|(index, cmd)| !commands.contains(&index) && describes(cmd))
    {
        anyhow::bail!(
            "cannot INSERT relative to the group's own section {}: no external anchor",
            String::from_utf8_lossy(anchor)
        );
    }
    Ok(())
}

/// Input-name wildcards do not create default output descriptions: `.text.x`
/// and `.note.custom` remain invalid self anchors even though their input
/// names can be recognized by the default layout. Called only for self INSERTs.
pub fn default_anchor(arch: Arch, name: &[u8]) -> bool {
    const COMMON: &[u8] = b".interp .hash .gnu.hash .dynsym .dynstr .gnu.version .gnu.version_d .gnu.version_r \
        .init .plt .text .fini .rodata .rodata1 .eh_frame_hdr .eh_frame .sframe .gcc_except_table \
        .gnu_extab .exception_ranges .tdata .tbss .preinit_array .init_array .fini_array .ctors .dtors \
        .jcr .data.rel.ro .dynamic .got .got.plt .data .data1 .bss .comment .gnu.build.attributes \
        .gnu.attributes .debug .line .stab .stabstr .stab.excl .stab.exclstr .stab.index .stab.indexstr \
        .note.gnu.build-id .note.build-id .note.GNU-stack .note.gnu-property .note.ABI-tag \
        .note.package .note.dlopen .note.netbsd.ident .note.openbsd.ident";
    if COMMON.split(|&c| c == b' ').any(|n| n == name) {
        return true;
    }
    if let Some(debug) = name.strip_prefix(b".debug_") {
        return matches!(
            debug,
            b"srcinfo"
                | b"sfnames"
                | b"aranges"
                | b"pubnames"
                | b"info"
                | b"abbrev"
                | b"line"
                | b"frame"
                | b"str"
                | b"loc"
                | b"macinfo"
                | b"weaknames"
                | b"funcnames"
                | b"typenames"
                | b"varnames"
                | b"pubtypes"
                | b"ranges"
                | b"addr"
                | b"line_str"
                | b"loclists"
                | b"macro"
                | b"names"
                | b"rnglists"
                | b"str_offsets"
                | b"sup"
        );
    }
    if matches!(name, b".relr.dyn" | b".relr.auth.dyn") {
        return true;
    }
    if let Some(rel) = name.strip_prefix(if arch.uses_rela() {
        b".rela.".as_slice()
    } else {
        b".rel.".as_slice()
    }) {
        return matches!(rel, b"dyn" | b"plt");
    }
    let ppc = matches!(
        arch,
        Arch::Ppc32 | Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1
    );
    let small = ppc || arch.is_riscv() || arch.is_loongarch() || arch.is_sh4();
    if matches!(name, b".sdata" | b".sbss" | b".sdata2" | b".sbss2") {
        return small;
    }
    match name {
        b".plt.got" | b".plt.sec" => matches!(arch, Arch::X86 | Arch::X86_64),
        b".lrodata" | b".ldata" | b".lbss" => arch == Arch::X86_64,
        b".ARM.extab" | b".ARM.exidx" | b".gnu.sgstubs" => arch.is_arm(),
        b".ARM.attributes" | b".note.gnu.arm.ident" => arch.is_arm() || arch.is_aarch64(),
        b".fixup" | b".got1" | b".got2" => arch == Arch::Ppc32,
        b".toc" | b".toc1" | b".tocbss" | b".opd" | b".branch_lt" => ppc && arch != Arch::Ppc32,
        b".iplt" => {
            ppc || arch.is_arm() || arch.is_sh4() || matches!(arch, Arch::Sparc64 | Arch::M68k)
        }
        b".stack" => arch.is_sh4(),
        _ => false,
    }
}

/// An INSERT group cannot establish its own anchor through a cycle of groups.
/// Default-script anchors are independent in the GNU personality. Keep this
/// work on INSERT-only links, outside ordinary output-section ordering.
pub fn group_order(
    sc: &Sections,
    arch: Arch,
) -> anyhow::Result<std::borrow::Cow<'static, [usize]>> {
    if sc.insert().is_none() {
        return Ok(std::borrow::Cow::Borrowed(&[]));
    }
    if sc.insert_groups().nth(1).is_none() {
        return Ok(std::borrow::Cow::Borrowed(&[0]));
    }
    let groups: Vec<_> = sc.insert_groups().collect();
    let mut edges = vec![None; groups.len()];
    for (i, (insert, own)) in groups.iter().enumerate() {
        let anchor = insert.section.as_bytes();
        if !sc.lld && default_anchor(arch, anchor) {
            continue;
        }
        let external = sc.commands().iter().enumerate().rfind(|(ci, command)| {
            !own.contains(ci)
                && matches!(command, Command::Output(os) if os.name.as_bytes() == anchor)
        });
        if let Some((command, _)) = external {
            edges[i] = groups
                .iter()
                .position(|(_, range)| range.contains(&command));
        }
    }
    let mut state = vec![0u8; groups.len()];
    let mut path = Vec::new();
    let mut order = Vec::with_capacity(groups.len());
    for start in 0..groups.len() {
        path.clear();
        let mut cursor = Some(start);
        while let Some(i) = cursor {
            if state[i] == 2 {
                break;
            }
            anyhow::ensure!(state[i] != 1, "cyclic INSERT section anchors");
            state[i] = 1;
            path.push(i);
            cursor = edges[i];
        }
        for &i in path.iter().rev() {
            state[i] = 2;
            order.push(i);
        }
    }
    // LLD applies valid INSERT commands in document order. GNU forward
    // dependencies can otherwise detach an explicitly described section.
    Ok(std::borrow::Cow::Owned(if sc.lld {
        (0..groups.len()).collect()
    } else {
        order
    }))
}
/// Empty descriptions still mark positions within an INSERT group. Resolve
/// them to a neighboring emitted description, or their group's own anchor.
pub fn effective_anchor<'a>(
    sc: &'a Sections,
    mut anchor: &'a [u8],
    mut after: bool,
    present: impl Fn(usize) -> bool,
) -> (&'a [u8], bool) {
    for _ in sc.insert_groups() {
        let Some(ci) = sc.commands().iter().enumerate().find_map(|(ci, command)| {
            (!sc.dropped(ci)
                && matches!(command, Command::Output(os) if os.name.as_bytes() == anchor))
            .then_some(ci)
        }) else {
            break;
        };
        if present(ci) {
            break;
        }
        let Some((insert, mut range)) = sc.insert_groups().find(|(_, range)| range.contains(&ci))
        else {
            break;
        };
        let preceding = range
            .clone()
            .take_while(|&i| i < ci)
            .filter(|&i| present(i))
            .last();
        let following = range.find(|&i| i > ci && present(i));
        if let Some(neighbor) = preceding.or(following) {
            let Command::Output(output) = &sc.commands()[neighbor] else {
                break;
            };
            return (output.name.as_bytes(), preceding.is_some());
        }
        anchor = insert.section.as_bytes();
        after = insert.after;
    }
    (anchor, after)
}

/// Synthetic sections LLD creates before resolving INSERT, even if later empty.
pub fn lld_synthetic(arch: Arch, anchor: &[u8]) -> bool {
    if matches!(anchor, b".rel.dyn" | b".rel.plt") {
        return !arch.uses_rela();
    }
    if matches!(anchor, b".rela.dyn" | b".rela.plt") {
        return arch.uses_rela();
    }
    if anchor == b".ARM.exidx" {
        return arch.e_machine() == bald_elf_types::EM_ARM;
    }
    if arch.e_machine() == bald_elf_types::EM_PPC && matches!(anchor, b".glink" | b".got2") {
        return true;
    }
    if matches!(anchor, b".branch_lt" | b".glink") {
        return arch.is_ppc64();
    }
    matches!(
        anchor,
        b".got"
            | b".got.plt"
            | b".plt"
            | b".iplt"
            | b".rela.dyn"
            | b".rela.plt"
            | b".rel.dyn"
            | b".rel.plt"
            | b".comment"
            | b".symtab"
            | b".strtab"
            | b".shstrtab"
            | b".eh_frame"
            | b".relro_padding"
            | b".bss"
            | b".bss.rel.ro"
            | b".gnu.version"
            | b".gnu.version_r"
    )
}

pub fn permits_absent(sc: &Sections, arch: Arch, anchor: &[u8]) -> bool {
    ((!sc.lld && default_anchor(arch, anchor)) || (sc.lld && lld_synthetic(arch, anchor)))
        || sc.commands().iter().enumerate().any(|(ci, command)| {
            !sc.dropped(ci)
                && matches!(command, Command::Output(os) if os.name.as_bytes() == anchor)
        })
}

const STATEMENTS: &[&[u8]] = &[
    b".interp",
    b".note",
    b".hash",
    b".gnu.hash",
    b".dynsym",
    b".dynstr",
    b".gnu.version",
    b".gnu.version_d",
    b".gnu.version_r",
    b".rela.dyn",
    b".rel.dyn",
    b".rela.plt",
    b".rel.plt",
    b".relr.dyn",
    b".relr.auth.dyn",
    b".init",
    b".plt",
    b".iplt",
    b".plt.got",
    b".plt.sec",
    b".text",
    b".fini",
    b".rodata",
    b".rodata1",
    b".eh_frame_hdr",
    b".eh_frame",
    b".sframe",
    b".gcc_except_table",
    b".gnu_extab",
    b".exception_ranges",
    b".eh_frame.rw",
    b".sframe.rw",
    b".gnu_extab.rw",
    b".gcc_except_table.rw",
    b".exception_ranges.rw",
    b".tdata",
    b".tbss",
    b".preinit_array",
    b".init_array",
    b".fini_array",
    b".ctors",
    b".dtors",
    b".jcr",
    b".data.rel.ro",
    b".dynamic",
    b".got",
    b".got2",
    b".toc",
    b".got.plt",
    b".data",
    b".data1",
    b".sdata",
    b".sbss",
    b".bss",
    b".lbss",
    b".lrodata",
    b".ldata",
    b".stab",
    b".stabstr",
    b".stab.excl",
    b".stab.exclstr",
    b".stab.index",
    b".stab.indexstr",
    b".comment",
    b".gnu.build.attributes",
    b".debug",
    b".line",
    b".debug_srcinfo",
    b".debug_sfnames",
    b".debug_aranges",
    b".debug_pubnames",
    b".debug_info",
    b".debug_abbrev",
    b".debug_line",
    b".debug_frame",
    b".debug_str",
    b".debug_loc",
    b".debug_macinfo",
    b".debug_weaknames",
    b".debug_funcnames",
    b".debug_typenames",
    b".debug_varnames",
    b".debug_pubtypes",
    b".debug_ranges",
    b".debug_addr",
    b".debug_line_str",
    b".debug_loclists",
    b".debug_macro",
    b".debug_names",
    b".debug_rnglists",
    b".debug_str_offsets",
    b".debug_sup",
    b".gnu.attributes",
];

// Derive the hot boundary constants from the same statement vocabulary.
const fn statement_order(name: &[u8]) -> u16 {
    let mut i = 0;
    while i < STATEMENTS.len() {
        let statement = STATEMENTS[i];
        if statement.len() == name.len() {
            let mut byte = 0;
            while byte < name.len() && statement[byte] == name[byte] {
                byte += 1;
            }
            if byte == name.len() {
                return i as u16;
            }
        }
        i += 1;
    }
    panic!("unknown default statement")
}
pub const DATA_START_ORDER: u16 = statement_order(b".eh_frame.rw");
pub const DATA_ORDER: u16 = statement_order(b".data");
pub const GOT_ORDER: u16 = statement_order(b".got");

/// GNU INSERT names statements even when they collected no input. Keep the
/// statement order separate from the built-in layout's coarser section ranks.
pub fn default_order(name: &[u8], flags: u64, sh_type: u32) -> u16 {
    use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS};
    // INSERT groups commonly share this anchor. Avoid rescanning the
    // complete vocabulary for each member and each RELRO/layout pass.
    if name == b".data" {
        return DATA_ORDER;
    }
    // GNU repeats these descriptions after DATA_SEGMENT_ALIGN under
    // ONLY_IF_RW. Their input flags select the statement that survives.
    let name = if flags & SHF_WRITE != 0 {
        match name {
            b".eh_frame" => b".eh_frame.rw".as_slice(),
            b".sframe" => b".sframe.rw",
            b".gnu_extab" => b".gnu_extab.rw",
            b".gcc_except_table" => b".gcc_except_table.rw",
            b".exception_ranges" => b".exception_ranges.rw",
            _ => name,
        }
    } else {
        name
    };
    if let Some(index) = STATEMENTS.iter().position(|&statement| statement == name) {
        return index as u16;
    }
    let class: &[u8] = if name.starts_with(b".note") {
        b".note"
    } else if flags & SHF_ALLOC == 0 {
        b".debug".as_slice()
    } else if flags & SHF_TLS != 0 {
        if sh_type == SHT_NOBITS {
            b".tbss"
        } else {
            b".tdata"
        }
    } else if flags & SHF_WRITE != 0 {
        if sh_type == SHT_NOBITS {
            b".bss"
        } else {
            b".data"
        }
    } else if flags & SHF_EXECINSTR != 0 {
        b".text"
    } else {
        b".rodata"
    };
    STATEMENTS
        .iter()
        .position(|&statement| statement == class)
        .unwrap() as u16
}

pub fn duplicate_unwind(name: &[u8]) -> bool {
    matches!(
        name,
        b".eh_frame" | b".sframe" | b".gnu_extab" | b".gcc_except_table" | b".exception_ranges"
    )
}
/// BEFORE inserts after the previous surviving output statement, ahead of
/// the data-alignment assignment before a writable unwind description.
pub fn anchor_order(name: &[u8], after: bool, flags: u64, sh_type: u32) -> u16 {
    let flags = if duplicate_unwind(name) && !after {
        flags & !bald_elf_types::SHF_WRITE
    } else {
        flags
    };
    default_order(name, flags, sh_type)
}

/// The default-script statement containing an inserted output. Follow other
/// INSERT groups' anchors without making empty descriptions disappear.
pub fn inserted_order(
    sc: &Sections,
    command: usize,
    existing: impl Fn(&[u8]) -> Option<u16>,
) -> Option<u16> {
    inserted_position(sc, command, existing).map(|(order, _)| order)
}

/// Default statement and side, following nested INSERT anchors.
pub fn inserted_position(
    sc: &Sections,
    command: usize,
    existing: impl Fn(&[u8]) -> Option<u16>,
) -> Option<(u16, bool)> {
    let mut command = command;
    for _ in sc.insert_groups() {
        let (insert, _) = sc
            .insert_groups()
            .find(|(_, range)| range.contains(&command))?;
        let name = insert.section.as_bytes();
        if let Some((other, _)) = sc.commands().iter().enumerate().find(|(index, entry)| {
            *index != command
                && matches!(entry, Command::Output(output) if output.name.as_bytes() == name)
        }) {
            command = other;
        } else {
            if !sc.lld && name == b".tdata" && !insert.after {
                let preceding = [
                    b".eh_frame".as_slice(),
                    b".sframe",
                    b".gnu_extab",
                    b".gcc_except_table",
                    b".exception_ranges",
                ]
                .into_iter()
                .filter_map(&existing)
                .filter(|&rank| rank >= DATA_START_ORDER)
                .max();
                return Some((preceding.unwrap_or(DATA_START_ORDER - 1), true));
            }
            let order = if duplicate_unwind(name) && !insert.after {
                default_order(name, 0, 0)
            } else {
                existing(name).unwrap_or_else(|| default_order(name, 0, 0))
            };
            return Some((order, insert.after));
        }
    }
    None
}

/// Header used to locate an absent LLD synthetic in the ordinary section order.
pub fn lld_synthetic_header(name: &[u8], now: bool) -> (&[u8], u64, u32) {
    use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
    let flags = match name {
        b".comment" | b".symtab" | b".strtab" | b".shstrtab" => 0,
        b".plt" | b".iplt" => SHF_ALLOC | SHF_EXECINSTR,
        b".got" | b".got.plt" | b".bss" | b".bss.rel.ro" | b".relro_padding" => SHF_ALLOC | SHF_WRITE,
        _ => SHF_ALLOC,
    };
    // LLD appends its PLT after input code and its lazy GOT after data.
    let order_name: &[u8] = match name {
        b".plt" => b".iplt",
        b".relro_padding" if now => b".got.plt",
        b".relro_padding" => b".got",
        b".got.plt" if !now => b".data.tail",
        _ => name,
    };
    (
        order_name,
        flags,
        if matches!(name, b".bss" | b".bss.rel.ro") {
            SHT_NOBITS
        } else {
            SHT_PROGBITS
        },
    )
}

/// LLD's empty unwind table ends the read-only run before executable code.
pub fn synthetic_precedes(anchor: &[u8], rank: u32, flags: u64, output_rank: u16) -> bool {
    if anchor == b".eh_frame" {
        flags & (bald_elf_types::SHF_EXECINSTR | bald_elf_types::SHF_WRITE) != 0
    } else {
        u32::from(output_rank) > rank
    }
}
