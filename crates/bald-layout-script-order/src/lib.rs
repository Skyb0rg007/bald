//! Script output-section ordering and orphan placement.

use bald_layout_insert_contract as insert;
pub mod inputs;
pub mod unwind;
use bald_elf_abi::Phdr;
use bald_elf_types::{Arch, PF_W, PF_X, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId, segment_perm};
use bald_layout_placement::{Placement, Segment};
use bald_layout_script_state::Replayed;
use bald_layout_script_types::MemoryRegionUsage;
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::{Command, Sections};
use rustc_hash::FxHashMap;
pub struct Plan {
    pub segments: Vec<Segment>,
    pub phnum: u64,
    pub headers_size: u64,
    pub file_off: u64,
    pub image_end: u64,
    pub symbols: FxHashMap<Vec<u8>, u64>,
    pub symbol_sections: FxHashMap<Vec<u8>, SymbolSection>,
    pub phdrs: Option<Vec<Phdr>>,
    /// The RELRO region, when the script marked its end with
    /// `DATA_SEGMENT_RELRO_END`: (address, size).
    pub relro: Option<(u64, u64)>,
    /// Where the script's own bytes and marks ended up.
    pub replayed: Replayed,
    /// Each MEMORY region and how much of it the link spent, for
    /// `--print-memory-usage`.
    pub regions: Vec<MemoryRegionUsage>,
    /// The first ASSERT that failed. Only the settled image's counts: sizes
    /// from the image's own addresses can still grow (`settle`).
    pub assertion_failure: Option<Vec<u8>>,
}

impl Plan {
    /// Count requested and convergence padding slots beyond the real headers.
    pub fn spare_phdrs(&self, real_extras: u64) -> u64 {
        if self.phdrs.is_some() { 0 } else { self.phnum - self.segments.len() as u64 - real_extras }
    }
}

/// Sort key per output section: script order, with orphans inserted after the
/// last script section they outrank. Non-allocated sections always sort last
/// — address assignment relies on their being a strict suffix, whatever the
/// script says. Field order is the sort precedence.
///
/// `section` is the output section's index — the order its first input
/// appeared in — because that is the order GNU ld keeps orphans in after
/// their anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OrderKey {
    non_alloc: u8,
    anchor: i64,
    orphan: u8,
    rank: u32,
    section: u32,
}

impl OrderKey {
    fn new(non_alloc: u8, anchor: i64, orphan: u8, rank: u32, section: u32) -> Self {
        Self { non_alloc, anchor, orphan, rank, section }
    }
}

struct ScriptSection<'a> {
    command: i64,
    rank: u32,
    permissions: u32,
    name: &'a [u8],
    nobits: bool,
}

/// The anchor of each output section: the script command it follows.
pub fn anchors(keys: &[OrderKey]) -> Vec<i64> {
    keys.iter().map(|key| key.anchor).collect()
}

/// LLD -r walks script descriptions before appending input-order orphans.
/// Their zero-based storage must not change a script's counter or dot owner.
pub fn relocatable_order(sc: &Sections, outsecs: &[OutputSection], order: &mut [OutputSectionId]) -> Vec<i64> {
    order.sort_by_key(|section| {
        let command = outsecs[*section].script_index();
        (command.is_none(), command.unwrap_or(section.index()))
    });
    let last = sc.commands().len() as i64 - 1;
    outsecs.iter().map(|section| section.script_index().map_or(last, |index| index as i64)).collect()
}

/// Which output sections received input sections.
pub fn fed_sections(outsecs: &[OutputSection], placements: &[&mut [Placement]]) -> Vec<bool> {
    // A merged block's inputs name fragment maps, not the section.
    let mut fed: Vec<bool> = outsecs.iter().map(|o| o.inputs.merged()).collect();
    for file in placements {
        for p in file.iter() {
            if let Some(slot) = p.out_sec.output_section().and_then(|s| fed.get_mut(s.index())) {
                *slot = true;
            }
        }
    }
    fed
}

/// Resolve explicit input ownership before implicit same-name hosting.
pub(crate) fn absorbed_into(sc: &Sections, outsecs: &[OutputSection], fed: &[bool], section: usize) -> Option<usize> {
    let o = &outsecs[section];
    if let Some(host) = outsecs[section].combined_host() {
        return Some(host.index());
    }
    if (!sc.lld && o.script_index().is_some())
        || (sc.lld && !o.backend_metadata.produced())
        || fed.get(section).copied().unwrap_or(false)
    {
        return None;
    }
    if sc.lld && o.name.as_ref() == b".dynbss" && sc.place(sc.linker_file(), &o.name, o.flags).is_none() {
        return outsecs.iter().position(|x| x.name.as_ref() == b".bss" && x.script_index().is_some());
    }
    let claim = sc.claim_linker_made(&o.name).or_else(|| {
        sc.place(sc.linker_file(), &o.name, o.flags).filter(|p| {
            sc.lld && sc.insert().is_none()
                || matches!(p, bald_script_sections::Place::Into { name, .. } if *name == o.name.as_ref())
        })
    });
    if !sc.lld
        && claim.is_none()
        && !sc.default_precedes
        && sc.insert().is_none()
        && o.backend_metadata.produced()
        && o.script_index().is_none()
        && let Some(host) = outsecs.iter().position(|host| host.name == o.name && host.script_index().is_some())
    {
        return Some(host);
    }
    if sc.lld && claim.is_none() && !sc.default_precedes {
        return outsecs.iter().position(|x| x.name == o.name && x.script_index().is_some());
    }
    match claim? {
        bald_script_sections::Place::Into { rank, .. } => {
            let command = sc.commands().iter().position(|c| matches!(c, Command::Output(o) if o.body.iter().any(|c| matches!(c, bald_script_sections::SecCommand::Input(i) if i.rank == rank))))?;
            outsecs.iter().position(|x| x.script_index() == Some(command))
        }
        bald_script_sections::Place::Discard => None,
    }
}

/// Drop from `order` the linker-made sections that live inside a claimer.
pub fn drop_absorbed(sc: &Sections, outsecs: &[OutputSection], fed: &[bool], order: &mut Vec<OutputSectionId>) {
    order.retain(|s| {
        ((!sc.lld && outsecs[*s].script_index().is_some())
            || (sc.lld && !outsecs[*s].backend_metadata.produced())
            || !sc.lld
                && matches!(
                    outsecs[*s].sh_type,
                    bald_elf_types::SHT_REL | bald_elf_types::SHT_RELA | bald_elf_types::SHT_RELR
                )
            || sc.claim_linker_made(&outsecs[*s].name) != Some(bald_script_sections::Place::Discard))
            && absorbed_into(sc, outsecs, fed, s.index()).is_none_or(|host| host == s.index())
    });
}

/// Sort keys for the output sections under a replacing script. `fed` says
/// which received input sections.
pub fn order_keys(
    arch: Arch,
    sc: &Sections,
    outsecs: &[OutputSection],
    fed: &[bool],
    lld: bool,
    input_types: &[(OutputSectionId, u32)],
    input_writable: &[OutputSectionId],
) -> Vec<OrderKey> {
    let mut by_command = vec![None; sc.commands().len()];
    for (index, output) in outsecs.iter().enumerate() {
        if let Some(command) = output.script_index()
            && let Some(slot) = by_command.get_mut(command)
        {
            slot.get_or_insert(index);
        }
    }
    let placed = orphan::positions(sc, outsecs, fed, &by_command, lld, input_types, input_writable, arch);
    // Position, rank and permissions of every section the script names, by
    // the index of the COMMAND that names it — the same index the address
    // walk counts commands by, so an orphan anchored here lands after the
    // assignments that precede its description. Descriptions that collected
    // nothing are included: GNU ld places an orphan relative to the script's
    // text, not only to the sections that survived it, so an empty
    // `.rodata :` still says where read-only orphans belong.
    let script_secs: Vec<ScriptSection<'_>> = sc
        .commands()
        .iter()
        .enumerate()
        .filter_map(|(ci, cmd)| match cmd {
            Command::Output(os) if !sc.dropped(ci) && !os.overwrite_orphan => Some((ci as i64, os.name.as_bytes())),
            Command::Assign(_) | Command::Output(_) | Command::Discard(_) | Command::Assert(..) => None,
        })
        .map(|(ci, name)| match by_command[ci as usize].map(|index| &outsecs[index]) {
            Some(o) => ScriptSection {
                command: ci,
                rank: u32::from(o.rank),
                permissions: o.perm(),
                name,
                nobits: o.is_nobits(),
            },
            None => {
                let flags = flags_from_name(name);
                ScriptSection {
                    command: ci,
                    rank: section_rank(name, flags, SHT_PROGBITS),
                    permissions: segment_perm(flags),
                    name,
                    nobits: false,
                }
            }
        })
        .collect();
    by_command.fill(None);
    for (index, section) in script_secs.iter().enumerate() {
        by_command[section.command as usize] = Some(index);
    }
    outsecs
        .iter()
        .enumerate()
        .map(|(oi, o)| {
            let oi = oi as u32;
            // A counter can allocate storage only once its address is known.
            // Keep such descriptions in script order throughout convergence,
            // and so the empty ones lld keeps for their symbols (allocated
            // only once the walk gives them `lld_empty_header`'s flags).
            let nonalloc = o.flags & SHF_ALLOC == 0
                && !o.script_index().and_then(|index| sc.commands().get(index)).is_some_and(|command| {
                    matches!(command, Command::Output(output)
                    if !output.nonalloc && output.body.iter().any(|item|
                        matches!(item, bald_script_sections::SecCommand::Assign(a)
                            if a.is_dot() || lld && o.size == 0 && !a.provide)))
                });
            let nonalloc = nonalloc as u8;
            match o
                .script_index()
                .and_then(|command| by_command.get(command).copied().flatten())
                .map(|index| &script_secs[index])
            {
                Some(section) => OrderKey::new(nonalloc, section.command, 0, 0, oi),
                None if !lld && sc.insert().is_none() && sc.overrides().section(&o.name).is_some() => {
                    OrderKey::new(nonalloc, sc.commands().len() as i64 - 1, 1, u32::from(o.rank), oi)
                }
                None if let Some((anchor, position)) = placed[oi as usize] => {
                    OrderKey::new(nonalloc, anchor, 1, position, oi)
                }
                // An orphan follows the last section of its own class — same
                // permissions, no later rank — which is how GNU ld places
                // one, and what keeps the segment count down: a read-only
                // orphan dropped between .data and .bss would split the
                // writable segment in three.
                None => {
                    let perm = o.perm();
                    // GNU ld anchors an orphan on the CANONICAL section for
                    // its class — the one actually named `.text`, `.rodata`,
                    // `.data`, `.bss` — and only falls back to matching
                    // permissions when the script names no such section.
                    // The difference shows up whenever a script has several
                    // sections of one class: the kernel's real-mode script
                    // has `.text`, `.text32` and `.text64`, and its
                    // `pa_ro_end` is taken after the last of them, so an
                    // orphan placed there instead of after `.text` ends up
                    // outside the window the kernel maps executable.
                    let canonical: Option<&'static [u8]> = if o.flags & SHF_ALLOC == 0 {
                        None
                    } else if o.flags & SHF_TLS != 0 {
                        Some(if o.is_nobits() { b".tbss" } else { b".tdata" })
                    } else if perm & PF_X != 0 {
                        Some(b".text")
                    } else if perm & PF_W != 0 {
                        Some(if o.is_nobits() { b".bss" } else { b".data" })
                    } else {
                        Some(b".rodata")
                    };
                    if let Some(anchor) = canonical
                        && let Some(section) =
                            script_secs.iter().find(|section| section.name == anchor)
                        // A section with contents still never goes behind a
                        // NOBITS one: the file would have to materialise
                        // everything in between.
                        && !(!o.is_nobits() && section.nobits)
                    {
                        return OrderKey::new(nonalloc, section.command, 1, u32::from(o.rank), oi);
                    }
                    // A section with contents never goes after a NOBITS one
                    // of its own class: everything between them would have
                    // to be materialised in the file, which is how a
                    // `.dynamic` orphan behind the kernel decompressor's
                    // `.pgtable` added 240 KB of zeroes to the boot image.
                    let contentful = !o.is_nobits();
                    let mut same = script_secs
                        .iter()
                        .filter(|section| section.permissions == perm && !(contentful && section.nobits))
                        .peekable();
                    let first_of_class = same.peek().map(|section| section.command);
                    let after = match first_of_class {
                        Some(first) => same
                            .filter(|section| section.rank <= u32::from(o.rank))
                            .map(|section| section.command)
                            .max()
                            .unwrap_or(first - 1),
                        None => script_secs
                            .iter()
                            .filter(|section| !(contentful && section.nobits))
                            .filter(|section| section.rank <= u32::from(o.rank))
                            .map(|section| section.command)
                            .max()
                            .unwrap_or(-1),
                    };
                    // Never in front of the script's first section: the
                    // location counter has not reached the image yet there,
                    // so an orphan placed before it would land at whatever
                    // address the walk started from.
                    let after = if script_secs.is_empty() { after } else { after.max(script_secs[0].command) };
                    OrderKey::new(nonalloc, after, 1, u32::from(o.rank), oi)
                }
            }
        })
        .collect()
}

/// Move the script's output sections next to the section its `INSERT`
/// names, keeping them in script order. Everything else keeps the ordinary
/// ranking — an INSERT script adds to the layout, it does not own it. Each
/// INSERT moves its own commands, in turn, as GNU ld applies them.
pub fn insert_order(
    sc: &Sections,
    (arch, separate_code): (Arch, bool),
    outsecs: &[OutputSection],
    order: &mut Vec<OutputSectionId>,
) -> anyhow::Result<()> {
    let group_order = insert::group_order(sc, arch)?;
    let groups: Vec<_> = if group_order.len() > 1 { sc.insert_groups().collect() } else { Vec::new() };
    let names: Vec<&[u8]> = sc.names().collect();
    let trailing = sc.insert_trailing();
    let mut leading = Vec::new();
    order.retain(|&section| {
        if outsecs[section].script_index().is_some_and(|ci| trailing.contains(&ci)) {
            leading.push(section);
            false
        } else {
            true
        }
    });
    order.splice(0..0, leading);
    for &group in group_order.iter() {
        let (ins, commands) =
            if groups.is_empty() { sc.insert_groups().next().unwrap() } else { groups[group].clone() };
        if !sc.lld
            && ins.section.is_empty()
            && commands.clone().filter_map(|ci| sc.commands()[ci].output()).all(|output| output.ordering_fragment)
        {
            // An ordering fragment changes a builtin description's contents,
            // not its place in the default statement list.
            continue;
        }
        let (anchor, after) = insert::effective_anchor(sc, ins.section.as_bytes(), ins.after, |ci| {
            order.iter().any(|section| outsecs[*section].script_index() == Some(ci))
        });
        if !sc.lld
            && anchor == b".got.plt"
            && sc.z.now
            // Targets with a separate `.got.plt` keep it in GNU ld 2.44's
            // `-z now` scripts only when neither RELRO nor separate code
            // selects the `.got.plt`-less variant.
            && (!sc.z.norelro
                || separate_code
                || !(arch.is_aarch64()
                    || arch.is_riscv()
                    || arch.is_loongarch()
                    || matches!(arch, Arch::X86_64 | Arch::X86)))
            && !sc.commands().iter().enumerate().any(|(index, command)| {
                !commands.contains(&index)
                    && matches!(command, Command::Output(output) if output.name.as_bytes() == anchor)
            })
        {
            return Err(bald_error::implementation::literal(".got.plt not found for insert"));
        }
        let statement_rank = insert::anchor_order(
            (arch, (!sc.lld).then_some(sc.z.now && !sc.z.norelro)),
            anchor,
            after,
            order
                .iter()
                .find(|id| outsecs[**id].name.as_ref() == anchor)
                .map_or_else(|| flags_from_name(anchor), |id| outsecs[*id].flags),
            SHT_PROGBITS,
        );
        let (anchor, after) = if sc.lld
            && insert::lld_synthetic(arch, anchor)
            && !order.iter().any(|id| outsecs[*id].name.as_ref() == anchor)
        {
            let (name, flags, kind) = insert::lld_synthetic_header(anchor, sc.z.now);
            let rank = section_rank(name, flags, kind);
            order
                .iter()
                .find_map(|id| {
                    let output = &outsecs[*id];
                    (output.script_index().is_none()
                        && insert::synthetic_precedes(anchor, rank, output.flags, output.rank))
                    .then_some((output.name.as_ref(), false))
                })
                .unwrap_or((b"", true))
        } else {
            (anchor, after)
        };
        let (anchor, after) = if !sc.lld
            && insert::default_anchor(arch, anchor)
            && !order.iter().any(|id| {
                let output = &outsecs[*id];
                output.name.as_ref() == anchor
                    && (!insert::duplicate_unwind(anchor)
                        || insert::default_order(&output.name, output.flags, output.sh_type) == statement_rank)
            }) {
            let rank = statement_rank;
            order
                .iter()
                .find_map(|id| {
                    let output = &outsecs[*id];
                    (output.script_index().is_none()
                        && insert::bounds::follows_statement(
                            output,
                            arch,
                            (!sc.lld).then_some(sc.z.now && !sc.z.norelro),
                            anchor,
                            rank,
                            after,
                        ))
                    .then_some((output.name.as_ref(), false))
                })
                .unwrap_or((b"", true))
        } else {
            (anchor, after)
        };
        // No name: after the last allocated section the script does not own.
        let is_anchor = |section: &OutputSectionId| {
            let output = &outsecs[*section];
            if anchor.is_empty() {
                output.flags & SHF_ALLOC != 0 && !names.contains(&output.name.as_ref())
            } else {
                output.name.as_ref() == anchor
            }
        };
        let Some(at) = order.iter().rposition(is_anchor) else {
            insert::validate(sc, arch, anchor, commands.clone())?;
            if !anchor.is_empty() && !insert::permits_absent(sc, arch, anchor) {
                return Err(bald_error::implementation::message(format!(
                    "cannot INSERT: section {} not found",
                    String::from_utf8_lossy(anchor)
                )));
            }
            continue;
        };
        // A default-script anchor may also be owned by this group. Replace its
        // position with the whole group in script order, for BEFORE and AFTER.
        let own_anchor = outsecs[order[at].index()].script_index().filter(|index| commands.contains(index)).map(|_| {
            order[..at]
                .iter()
                .filter(|section| !outsecs[**section].script_index().is_some_and(|index| commands.contains(&index)))
                .count()
        });
        if own_anchor.is_some() {
            insert::validate(sc, arch, anchor, commands.clone())?;
        }
        let mut moved: Vec<OutputSectionId> = Vec::new();
        for command in commands
            .filter(|&index| matches!(&sc.commands()[index], Command::Output(output) if !output.ordering_fragment))
        {
            if let Some(p) = order.iter().position(|section| outsecs[*section].script_index() == Some(command)) {
                moved.push(order.remove(p));
            }
        }
        // The anchor may have shifted while the script's own sections came out.
        let mut at = own_anchor
            .unwrap_or_else(|| order.iter().rposition(is_anchor).map(|p| if after { p + 1 } else { p }).unwrap_or(at));
        // GNU attaches same-statement orphans before an AFTER fragment.
        // Keep the physical order consistent with the default cursor queries.
        if !sc.lld && after && own_anchor.is_none() && insert::default_anchor(arch, anchor) {
            while order.get(at).is_some_and(|section| {
                let output = &outsecs[*section];
                output.script_index().is_none()
                    && insert::bounds::belongs_to_statement(
                        output,
                        arch,
                        (!sc.lld).then_some(sc.z.now && !sc.z.norelro),
                        anchor,
                        statement_rank,
                    )
            }) {
                at += 1;
            }
        }
        order.splice(at..at, moved);
    }
    Ok(())
}

/// What a section of this name would hold, for the descriptions a script
/// writes that end up empty: their names are how the author said what
/// belongs there, and an orphan still has to be placed against them.
fn flags_from_name(name: &[u8]) -> u64 {
    let is = |p: &[u8]| name == p || (name.starts_with(p) && name.get(p.len()) == Some(&b'.'));
    if is(b".text") || is(b".init") || is(b".fini") || is(b".plt") || is(b".iplt") {
        SHF_ALLOC | SHF_EXECINSTR
    } else if is(b".data")
        || is(b".bss")
        || is(b".got")
        || is(b".sdata")
        || is(b".sbss")
        || is(b".dynamic")
        || is(b".init_array")
        || is(b".fini_array")
        || is(b".preinit_array")
        || is(b".ctors")
        || is(b".dtors")
        || is(b".tdata")
        || is(b".tbss")
    {
        SHF_ALLOC | SHF_WRITE
    } else {
        SHF_ALLOC
    }
}
pub mod events;
use bald_layout_script_orphans as orphan;
pub mod rank;
use rank::section_rank;

/// A positional cursor assignment must place the sections it adds, even when
/// their address is ALIGN(.) rather than a fixed address. Built-in sections
/// retain the snapshot addresses; only the appended descriptions use this dot.
pub fn owns_addresses(script: &Sections, outputs: &[OutputSection]) -> bool {
    if bald_script_inserts::default_overwrite(script) && bald_script_inserts::needs_reflow(script) {
        return false;
    }
    if script.owns_addresses() {
        return true;
    }
    if !script.default_precedes {
        return false;
    }
    let cursor =
        script.commands().iter().any(|command| matches!(command, Command::Assign(assignment) if assignment.is_dot()));
    let address = |command: usize| {
        script.command_owns_address(command)
            || matches!(&script.commands()[command], Command::Output(output)
                if !output.overwrite_orphan)
    };
    (cursor
        || script.has_output_addresses()
        || script.commands().iter().enumerate().any(|(command, _)| address(command)))
        && outputs.iter().any(|output| {
            output.flags & SHF_ALLOC != 0 && output.script_index().is_some_and(|command| cursor || address(command))
        })
}
