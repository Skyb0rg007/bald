//! Exact default output descriptions for an INSERT group's own anchor.
pub mod bounds;
use bald_elf_types::Arch;
use bald_script_sections::{Command, Sections};
use std::ops::Range;

/// GNU discards empty input/label descriptions and no-op dot advances.
#[inline]
pub fn empty_label(sc: Option<&Sections>, section: &bald_layout_merge_types::OutputSection) -> bool {
    section.size == 0
        && sc
            .filter(|sc| !sc.lld)
            .and_then(|sc| section.script_index().and_then(|command| sc.commands()[command].output()))
            .is_some_and(|output| {
                output.addr.is_none()
                    && (output.align.is_none() || output.body.iter().all(|item| item.input().is_some()))
                    && output.region.is_none()
                    && output.at.is_none()
                    && output.lma_region.is_none()
                    && output.body.iter().all(|item| match item {
                        bald_script_sections::SecCommand::Input(spec) => !spec.keep || !section.inputs.any(),
                        bald_script_sections::SecCommand::Assign(a) => !a.is_dot_marker(),
                        bald_script_sections::SecCommand::Data(_) | bald_script_sections::SecCommand::Fill(_) => false,
                    })
            })
}

/// A removed zero-sized INSERT remains at the preceding section's cursor.
/// KEEP preserves its input alignment, but does not create file contents.
#[inline]
pub fn empty_marker(sc: Option<&Sections>, section: &bald_layout_merge_types::OutputSection) -> bool {
    section.size == 0
        && sc
            .filter(|sc| !sc.lld)
            .and_then(|sc| section.script_index().and_then(|command| sc.commands()[command].output()))
            .is_some_and(|output| {
                output.addr.is_none()
                    && output.region.is_none()
                    && output.at.is_none()
                    && output.lma_region.is_none()
                    && output.body.iter().all(|item| {
                        matches!(
                            item,
                            bald_script_sections::SecCommand::Input(_) | bald_script_sections::SecCommand::Assign(_)
                        )
                    })
            })
}

#[inline]
pub fn packing_alignment(sc: Option<&Sections>, section: &bald_layout_merge_types::OutputSection) -> u64 {
    if empty_label(sc, section) { 1 } else { section.align }
}

/// An unfed, zero-size body owns no LOAD permissions while INSERT replay
/// evaluates its dot statements. A later nonzero size restores its permissions.
#[inline]
pub fn empty_load_permissions(sc: Option<&Sections>, section: &bald_layout_merge_types::OutputSection) -> bool {
    empty_label(sc, section) || !section.inputs.any() && empty_marker(sc, section)
}

/// GNU evaluates an aligned, symbol-bearing empty description's address
/// before removing its header. That alignment still advances the default dot.
#[inline]
pub fn aligned_empty_cursor(script: &Sections, section: &bald_layout_merge_types::OutputSection) -> bool {
    !script.lld
        && section.size == 0
        && section
            .script_index()
            .and_then(|index| script.commands()[index].output())
            .is_some_and(aligned_empty_description)
}

/// The same cursor survives when binning creates no output record at all.
pub fn aligned_empty_description(output: &bald_script_sections::OutputSection) -> bool {
    output.addr.is_some()
        && !output.has_fixed_addr()
        && !output.nonalloc
        && output
            .body
            .iter()
            .any(|item| matches!(item, bald_script_sections::SecCommand::Assign(a) if !a.is_dot() && !a.provide))
}

// Missing and self-owned anchors are rare; keep their lookup off the hot loop.
#[cold]
#[inline(never)]
pub fn validate(sc: &Sections, arch: Arch, anchor: &[u8], commands: Range<usize>) -> anyhow::Result<()> {
    let describes = |cmd: &Command| matches!(cmd, Command::Output(os) if os.name.as_bytes() == anchor);
    if sc.commands()[commands.clone()].iter().any(describes)
        && (sc.lld || !default_anchor(arch, anchor))
        && !sc.commands().iter().enumerate().any(|(index, cmd)| !commands.contains(&index) && describes(cmd))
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
    if arch.is_arm() && matches!(name, b".rela.dyn" | b".rela.plt") {
        return true;
    }
    if let Some(rel) = name.strip_prefix(if arch.uses_rela() { b".rela.".as_slice() } else { b".rel.".as_slice() }) {
        return matches!(rel, b"dyn" | b"plt");
    }
    let ppc = matches!(arch, Arch::Ppc32 | Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1);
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
        b".branch_lt" => ppc,
        b".toc" | b".toc1" | b".tocbss" | b".opd" => ppc && arch != Arch::Ppc32,
        b".iplt" => {
            ppc || arch.is_arm() || arch.is_sh4() || arch.is_loongarch() || matches!(arch, Arch::Sparc64 | Arch::M68k)
        }
        b".stack" => arch.is_sh4(),
        _ => false,
    }
}

/// GNU INSERT groups cannot establish their own anchors through a cycle.
/// LLD moves groups in document order, so reciprocal anchors are valid. Keep this
/// work on INSERT-only links, outside ordinary output-section ordering.
pub fn group_order(sc: &Sections, arch: Arch) -> anyhow::Result<std::borrow::Cow<'static, [usize]>> {
    if sc.insert().is_none() {
        return Ok(std::borrow::Cow::Borrowed(&[]));
    }
    if sc.insert_groups().nth(1).is_none() {
        return Ok(std::borrow::Cow::Borrowed(&[0]));
    }
    if sc.lld {
        return Ok(std::borrow::Cow::Owned((0..sc.insert_groups().count()).collect()));
    }
    let groups: Vec<_> = sc.insert_groups().collect();
    let mut edges = vec![None; groups.len()];
    for (i, (insert, own)) in groups.iter().enumerate() {
        let anchor = insert.section.as_bytes();
        if default_anchor(arch, anchor) {
            continue;
        }
        let external = sc.commands().iter().enumerate().rfind(|(ci, command)| {
            !own.contains(ci) && matches!(command, Command::Output(os) if os.name.as_bytes() == anchor)
        });
        if let Some((command, _)) = external {
            edges[i] = groups.iter().position(|(_, range)| range.contains(&command));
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
    // GNU forward dependencies can otherwise detach an explicitly described section.
    Ok(std::borrow::Cow::Owned(order))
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
            (!sc.dropped(ci) && matches!(command, Command::Output(os) if os.name.as_bytes() == anchor)).then_some(ci)
        }) else {
            break;
        };
        if present(ci) {
            break;
        }
        let Some((insert, mut range)) = sc.insert_groups().find(|(_, range)| range.contains(&ci)) else {
            break;
        };
        let preceding = range.clone().take_while(|&i| i < ci).filter(|&i| present(i)).last();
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

/// The command cursor of an inputless INSERT group still follows the
/// anchor's orphan inputs, just as its allocated output descriptions do.
pub fn empty_group_position(
    script: &Sections,
    arch: Arch,
    outputs: &[bald_layout_merge_types::OutputSection],
    order: &[bald_layout_merge_types::OutputSectionId],
    anchor: &[u8],
    after: bool,
) -> Option<usize> {
    let anchor_at = order.iter().rposition(|section| {
        let output = &outputs[*section];
        if anchor.is_empty() {
            output.flags & bald_elf_types::SHF_ALLOC != 0 && output.script_index().is_none()
        } else {
            output.name.as_ref() == anchor
        }
    });
    let mut at = if let Some(at) = anchor_at {
        at + usize::from(after)
    } else if !script.lld && default_anchor(arch, anchor) {
        let rank =
            anchor_order((arch, (!script.lld).then_some(script.z.now && !script.z.norelro)), anchor, after, 0, 0);
        return Some(
            order
                .iter()
                .position(|id| {
                    let output = &outputs[*id];
                    output.script_index().is_none()
                        && bounds::follows_statement(
                            output,
                            arch,
                            (!script.lld).then_some(script.z.now && !script.z.norelro),
                            anchor,
                            rank,
                            after,
                        )
                })
                .unwrap_or_else(|| {
                    order
                        .iter()
                        .rposition(|id| outputs[*id].flags & bald_elf_types::SHF_ALLOC != 0)
                        .map_or(0, |at| at + 1)
                }),
        );
    } else {
        return None;
    };
    if !script.lld && after && default_anchor(arch, anchor) {
        let rank =
            anchor_order((arch, (!script.lld).then_some(script.z.now && !script.z.norelro)), anchor, after, 0, 0);
        while order.get(at).is_some_and(|section| {
            let output = &outputs[*section];
            output.script_index().is_none()
                && bounds::belongs_to_statement(
                    output,
                    arch,
                    (!script.lld).then_some(script.z.now && !script.z.norelro),
                    anchor,
                    rank,
                )
        }) {
            at += 1;
        }
    }
    Some(at)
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
            !sc.dropped(ci) && matches!(command, Command::Output(os) if os.name.as_bytes() == anchor)
        })
}

pub const DATA_START_ORDER: u16 = bald_gnu_default_order::DATA_START_ORDER;
pub const DATA_ORDER: u16 = bald_gnu_default_order::DATA_ORDER + 1;
pub const GOT_ORDER: u16 = bald_gnu_default_order::GOT_ORDER + 1;
#[inline]
pub fn default_order(name: &[u8], flags: u64, sh_type: u32) -> u16 {
    let rank = bald_gnu_default_order::default_order(name, flags, sh_type);
    // Reserve one position after .dynamic for eager PPC64 slot storage.
    rank + u16::from(rank >= bald_gnu_default_order::GOT_ORDER)
}

/// Target-dependent default description, including an absent .plt anchor.
#[inline]
pub fn target_order(arch: Arch, gnu_plt: Option<bool>, name: &[u8], flags: u64, sh_type: u32) -> u16 {
    if arch.is_ppc64()
        && name == b".plt"
        && let Some(early) = gnu_plt
    {
        if early { bald_gnu_default_order::GOT_ORDER } else { default_order(b".got.plt", flags, sh_type) }
    } else {
        default_order(name, flags, sh_type)
    }
}

/// Whether eager binding moves this target's default RELRO cutoff.
#[inline]
pub fn relro_now(arch: Arch, now: bool) -> bool {
    now && !arch.is_ppc64() && !arch.is_sh4()
}

/// GNU's RELRO cutoff among default INSERT statements. SPARC ends before
/// .got when lazy and after .got when eager, ahead of its writable PLT/data.
#[inline]
pub fn relro_position(arch: Arch, now: bool, (rank, after): (u16, bool)) -> bool {
    let now = relro_now(arch, now);
    if arch == Arch::Sparc64 {
        return rank >= DATA_START_ORDER && (rank < GOT_ORDER || rank == GOT_ORDER && (now || !after));
    }
    let limit = if arch.is_sh4() {
        default_order(b".dynamic", 0, 0)
    } else if now {
        DATA_ORDER
    } else {
        GOT_ORDER
    };
    rank >= DATA_START_ORDER
        && (rank < limit
            || rank == limit && (!now && !matches!(arch, Arch::Arm | Arch::ArmBe | Arch::M68k) || !after)
            || !now && !arch.is_ppc64() && !arch.is_sh4() && !after && rank == default_order(b".got.plt", 0, 0))
}

pub fn duplicate_unwind(name: &[u8]) -> bool {
    matches!(name, b".eh_frame" | b".sframe" | b".gnu_extab" | b".gcc_except_table" | b".exception_ranges")
}
/// BEFORE inserts after the previous surviving output statement, ahead of
/// the data-alignment assignment before a writable unwind description.
pub fn anchor_order((arch, now): (Arch, Option<bool>), name: &[u8], after: bool, flags: u64, sh_type: u32) -> u16 {
    let flags = if duplicate_unwind(name) && !after { flags & !bald_elf_types::SHF_WRITE } else { flags };
    target_order(arch, now, name, flags, sh_type)
}

/// The default-script statement containing an inserted output. Follow other
/// INSERT groups' anchors without making empty descriptions disappear.
pub fn inserted_order(
    sc: &Sections,
    arch: Arch,
    command: usize,
    existing: impl Fn(&[u8]) -> Option<u16>,
) -> Option<u16> {
    inserted_position(sc, arch, command, existing).map(|(order, _)| order)
}

/// Default statement and side, following nested INSERT anchors.
pub fn inserted_position(
    sc: &Sections,
    arch: Arch,
    command: usize,
    existing: impl Fn(&[u8]) -> Option<u16>,
) -> Option<(u16, bool)> {
    let mut command = command;
    for _ in sc.insert_groups() {
        let (insert, _) = sc.insert_groups().find(|(_, range)| range.contains(&command))?;
        let name = insert.section.as_bytes();
        if let Some((other, _)) = sc.commands().iter().enumerate().find(|(index, entry)| {
            *index != command && matches!(entry, Command::Output(output) if output.name.as_bytes() == name)
        }) {
            command = other;
        } else {
            if !sc.lld && name == b".got.plt" && !insert.after {
                return Some((GOT_ORDER, true));
            }
            if !sc.lld && name == b".tdata" && !insert.after {
                let preceding =
                    [b".eh_frame".as_slice(), b".sframe", b".gnu_extab", b".gcc_except_table", b".exception_ranges"]
                        .into_iter()
                        .filter_map(&existing)
                        .filter(|&rank| rank >= DATA_START_ORDER)
                        .max();
                return Some((preceding.unwrap_or(DATA_START_ORDER - 1), true));
            }
            let order = if duplicate_unwind(name) && !insert.after {
                default_order(name, 0, 0)
            } else {
                existing(name)
                    .unwrap_or_else(|| target_order(arch, (!sc.lld).then_some(sc.z.now && !sc.z.norelro), name, 0, 0))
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
    (order_name, flags, if matches!(name, b".bss" | b".bss.rel.ro") { SHT_NOBITS } else { SHT_PROGBITS })
}

/// LLD's empty unwind table ends the read-only run before executable code.
pub fn synthetic_precedes(anchor: &[u8], rank: u32, flags: u64, output_rank: u16) -> bool {
    if anchor == b".eh_frame" {
        flags & (bald_elf_types::SHF_EXECINSTR | bald_elf_types::SHF_WRITE) != 0
    } else {
        u32::from(output_rank) > rank
    }
}

/// The default statement and side an emitted or inserted output occupies.
#[inline]
pub fn output_position(
    script: &bald_script_sections::Sections,
    section: &bald_layout_merge_types::OutputSection,
    outsecs: &[bald_layout_merge_types::OutputSection],
    arch: Arch,
) -> (u16, bool) {
    section
        .script_index()
        .and_then(|ci| {
            inserted_position(script, arch, ci, |name| {
                outsecs.iter().find(|output| output.script_index().is_none() && output.name.as_ref() == name).map(
                    |output| {
                        target_order(
                            arch,
                            (!script.lld).then_some(script.z.now && !script.z.norelro),
                            &output.name,
                            output.flags,
                            output.sh_type,
                        )
                    },
                )
            })
        })
        .unwrap_or_else(|| {
            (
                target_order(
                    arch,
                    (!script.lld).then_some(script.z.now && !script.z.norelro),
                    &section.name,
                    section.flags,
                    section.sh_type,
                ),
                true,
            )
        })
}
