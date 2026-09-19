//! Linker-script section ordering and replay.

use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};
use std::num::{NonZeroU32, NonZeroUsize};

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::{
    OutSecs, ReplayOut, ScriptDataSite, ScriptDot, ScriptItem, ScriptSecPlan, ScriptWrite,
};
use bald_layout_placement::Placement;
use bald_script_expr::AssignId;
use bald_script_sections::InputSpecId;

/// One input section's contribution to a script-placed output section. The
/// walk records these in input order; `apply_script_order` groups them by
/// the spec that claimed them.
#[derive(Clone, Copy)]
pub struct Contrib<'link> {
    pub out_sec: OutputSectionId,
    /// Which input spec claimed it, or `ContribRank::ORPHAN` when none did.
    pub rank: ContribRank,
    /// Input section name — the sort key under SORT_BY_NAME.
    pub name: &'link [u8],
    pub section: InputSectionId,
    pub align: u64,
    /// Bytes the output cursor advances (the section's size, plus any
    /// --incremental growth slot).
    pub advance: u64,
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ContribRank(Option<NonZeroU32>);

const _: [(); 4] = [(); std::mem::size_of::<ContribRank>()];

impl ContribRank {
    /// A section no script input spec claimed.
    pub const ORPHAN: Self = Self(None);

    #[inline]
    pub fn named(spec: InputSpecId) -> Result<Self> {
        let encoded = spec
            .get()
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .ok_or_else(|| {
                bald_error::internal("internal error: script input-spec rank exceeds its encoding")
            })?;
        Ok(Self(Some(encoded)))
    }

    #[inline]
    pub const fn spec(self) -> Option<InputSpecId> {
        match self.0 {
            Some(encoded) => Some(InputSpecId::from_u32(encoded.get() - 1)),
            None => None,
        }
    }
}

#[repr(transparent)]
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct InitPriority(u32);

impl InitPriority {
    const DEFAULT: Self = Self(u32::MAX);
}

/// The constructor priority in a name like `.init_array.00101` — the sort
/// key `SORT_BY_INIT_PRIORITY` asks for. An unsuffixed name has the default
/// priority, which runs last.
fn init_priority_of(name: &[u8]) -> InitPriority {
    match name.iter().rposition(|&b| b == b'.') {
        Some(dot) => std::str::from_utf8(&name[dot + 1..])
            .ok()
            .and_then(|s| s.parse().ok())
            .map_or(InitPriority::DEFAULT, InitPriority),
        None => InitPriority::DEFAULT,
    }
}

/// Replay one script output section's body at the address it was given.
/// `. = ALIGN(n)` inside a body aligns an address, so the same body produces
/// different offsets at different addresses — which is why this is a
/// function of the address and not a fact binning could settle alone.
pub fn replay_script_section(
    plan: &ScriptSecPlan,
    sec_addr: u64,
    placements: &mut [&mut [Placement]],
    // `. = <expr>` needs the expression's value, and only layout knows what
    // the symbols in it are worth. Binning's provisional replay passes
    // nothing and leaves the counter where it was; the pass that has real
    // addresses answers, and the layout fixpoint settles the result.
    mut set_dot: Option<&mut dyn FnMut(AssignId, u64) -> Option<u64>>,
) -> Result<ReplayOut> {
    let mut out = ReplayOut::default();
    let mut rel = 0u64;
    let mut fill: Option<([u8; 8], u8)> = None;
    let pad = |from: u64, to: u64, fill: &Option<([u8; 8], u8)>, out: &mut ReplayOut| {
        if to <= from {
            return;
        }
        if let &Some((pattern, plen)) = fill {
            out.fills.push(ScriptWrite {
                out_sec: plan.out_sec,
                offset: from,
                len: to - from,
                pattern,
                plen,
            });
        }
    };
    for item in &plan.items {
        match *item {
            ScriptItem::Input {
                section,
                align,
                advance,
            } => {
                let a = plan.subalign.unwrap_or(align).max(1);
                let start = align_up(rel, a);
                pad(rel, start, &fill, &mut out);
                rel = start;
                let file = section.file().index();
                let section_index = section.section().index();
                let placement = placements
                    .get_mut(file)
                    .and_then(|file| file.get_mut(section_index))
                    .ok_or_else(|| {
                        bald_error::internal(format!(
                            "internal error: script replay names missing input section {file}:{section_index}"
                        ))
                    })?;
                placement.offset = rel;
                rel += advance;
            }
            // Against the ABSOLUTE address: the script asked for a boundary
            // in the image, not for one relative to wherever the section
            // happened to land.
            ScriptItem::Align(n) => {
                let n = n.max(1);
                let to = align_up(sec_addr + rel, n) - sec_addr;
                pad(rel, to, &fill, &mut out);
                rel = to;
            }
            ScriptItem::Advance(n) => {
                pad(rel, rel + n, &fill, &mut out);
                rel += n;
            }
            ScriptItem::SetDot { id } => {
                let Some(cb) = set_dot.as_deref_mut() else {
                    continue;
                };
                let Some(target) = cb(id, sec_addr + rel) else {
                    continue;
                };
                let to = target.saturating_sub(sec_addr);
                if to < rel {
                    out.moved_back = Some((id, sec_addr + rel, target));
                    continue;
                }
                pad(rel, to, &fill, &mut out);
                rel = to;
            }
            ScriptItem::Data { id, size } => {
                out.data
                    .push(ScriptDataSite::new(id, plan.out_sec, rel, size));
                rel += size as u64;
            }
            ScriptItem::Symbol { id } => {
                out.dots.push(ScriptDot::new(id, plan.out_sec, rel));
                // Tell layout where it lands as we pass it, so a later
                // `. = <expr>` in the same body can read the symbol — the
                // kernel's `.data` sizes the init stack that way.
                if let Some(cb) = set_dot.as_deref_mut() {
                    cb(id, sec_addr + rel);
                }
            }
            ScriptItem::Fill { pattern, plen } => fill = Some((pattern, plen)),
            ScriptItem::Commons { align, size } => {
                let start = align_up(rel, align.max(1));
                pad(rel, start, &fill, &mut out);
                out.commons_base = Some(start);
                rel = start + size;
            }
        }
    }
    out.size = rel;
    Ok(out)
}

/// Order the script-named output sections: every input section the first
/// `*(...)` spec matched, then the second's, and so on, with the body's
/// padding, data commands and symbol assignments between them. Ties inside
/// one spec keep input order — or sort by name, alignment or constructor
/// priority, as the spec asked.
/// One round of splitmix64: a mixing function good enough to shuffle with
/// and stateless, so each swap is a pure function of the seed and the index.
pub fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Complete bucket assignment for one immutable contribution set.
///
/// Construction visits every orphan contribution before lookup is exposed,
/// so callers cannot observe a partially populated orphan table.
struct ScriptBuckets {
    spec_count: usize,
    orphan: Vec<Option<NonZeroUsize>>,
    orphan_count: usize,
}

impl ScriptBuckets {
    fn new(spec_count: usize, output_count: usize, contribs: &[Contrib<'_>]) -> Result<Self> {
        let mut orphan = vec![None; output_count];
        let mut orphan_count = 0usize;
        for contribution in contribs {
            if let Some(spec) = contribution.rank.spec() {
                if spec.index() >= spec_count {
                    return Err(bald_error::internal(format!(
                        "internal error: contribution names script spec {}, but only {spec_count} exist",
                        spec.get()
                    )));
                }
                continue;
            }
            let output = contribution.out_sec.index();
            let slot = orphan.get_mut(output).ok_or_else(|| {
                bald_error::internal(format!(
                    "internal error: script contribution names missing output section {output}"
                ))
            })?;
            if slot.is_none() {
                orphan_count += 1;
                *slot = NonZeroUsize::new(orphan_count);
            }
        }
        Ok(Self {
            spec_count,
            orphan,
            orphan_count,
        })
    }

    #[inline]
    fn bucket(&self, contribution: &Contrib<'_>) -> Result<usize> {
        match contribution.rank.spec() {
            Some(spec) if spec.index() < self.spec_count => Ok(spec.index()),
            Some(spec) => Err(bald_error::internal(format!(
                "internal error: contribution names script spec {}, but only {} exist",
                spec.get(),
                self.spec_count
            ))),
            None => {
                let output = contribution.out_sec.index();
                let slot = self
                    .orphan
                    .get(output)
                    .copied()
                    .flatten()
                    .ok_or_else(|| {
                        bald_error::internal(format!(
                            "internal error: orphan contribution for output section {output} has no bucket"
                        ))
                    })?;
                Ok(self.spec_count + slot.get() - 1)
            }
        }
    }

    fn count(&self) -> usize {
        self.spec_count + self.orphan_count
    }

    fn orphan_slot(&self, output: OutputSectionId) -> Option<NonZeroUsize> {
        self.orphan.get(output.index()).copied().flatten()
    }
}

fn validate_script_specs(sc: &bald_script_sections::Sections) -> Result<()> {
    use bald_script_sections::{Command, SecCommand};

    let count = sc.spec_count();
    if count > u32::MAX as usize {
        return Err(bald_error::internal(format!(
            "internal error: linker script has {count} input specifications, exceeding its rank encoding"
        )));
    }
    let mut seen = vec![false; count];
    let mut validate = |rank: InputSpecId| -> Result<()> {
        let slot = seen.get_mut(rank.index()).ok_or_else(|| {
            bald_error::internal(format!(
                "internal error: script input-spec rank {} is outside 0..{count}",
                rank.get()
            ))
        })?;
        if std::mem::replace(slot, true) {
            return Err(bald_error::internal(format!(
                "internal error: script input-spec rank {} is duplicated",
                rank.get()
            )));
        }
        Ok(())
    };
    for command in &sc.commands {
        match command {
            Command::Discard(specs) => {
                for spec in specs {
                    validate(spec.rank)?;
                }
            }
            Command::Output(output) => {
                for command in &output.body {
                    if let SecCommand::Input(spec) = command {
                        validate(spec.rank)?;
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(missing) = seen.iter().position(|present| !present) {
        return Err(bald_error::internal(format!(
            "internal error: script input-spec rank {missing} has no command"
        )));
    }
    Ok(())
}

pub fn apply_script_order(
    sc: &bald_script_sections::Sections,
    outsecs: &mut OutSecs,
    contribs: &[Contrib<'_>],
    page_size: u64,
    files: &[FileRef],
    link_order_inputs: &[InputSectionId],
) -> Result<Vec<ScriptSecPlan>> {
    use bald_script_sections::SecCommand;
    let cenv = bald_script_expr::ConstEnv {
        max_page_size: page_size,
        common_page_size: PAGE_SIZE_DEFAULT,
    };
    validate_script_specs(sc)?;
    u32::try_from(contribs.len()).map_err(|_| {
        bald_error::internal(format!(
            "internal error: {} script contributions exceed the counting-sort encoding",
            contribs.len()
        ))
    })?;
    let insert_mode = sc.insert().is_some();
    // Group the contributions by the spec that claimed them. Every spec is
    // one bucket and every output section one more for the sections no spec
    // named, so this is a counting sort over a few hundred buckets rather
    // than a comparison sort over every input section in the link — which on
    // a 27k-section link with ld's own script was the whole cost of binning.
    let nspecs = sc.spec_count();
    let buckets = ScriptBuckets::new(nspecs, outsecs.secs.len(), contribs)?;
    let nbuckets = buckets.count();
    let mut at = vec![0u32; nbuckets + 1];
    for c in contribs {
        at[buckets.bucket(c)? + 1] += 1;
    }
    for i in 0..nbuckets {
        at[i + 1] += at[i];
    }
    let ends = at.clone();
    let Some(&first) = contribs.first() else {
        return Ok(Vec::new());
    };
    let mut sorted = vec![first; contribs.len()];
    // Input order within a bucket: the walk visited files in command-line
    // order and sections in index order, and the scatter preserves it.
    for c in contribs {
        let b = buckets.bucket(c)?;
        sorted[at[b] as usize] = *c;
        at[b] += 1;
    }
    // Only a spec that asked for an order pays for one.
    for rank in 0..nspecs {
        let kind = sc.sort_kind(InputSpecId::from_usize_unchecked(rank));
        if kind == bald_script_sections::SortKind::None {
            continue;
        }
        let range = ends[rank] as usize..ends[rank + 1] as usize;
        sorted[range].sort_by(|a, b| {
            match kind {
                bald_script_sections::SortKind::ByName => a.name.cmp(b.name),
                // Strictest alignment first, which is what packs the section.
                bald_script_sections::SortKind::ByAlignment => b.align.cmp(&a.align),
                // `.init_array.5` runs before `.init_array.10`: the suffix is
                // a number, and comparing it as text is only right while the
                // compiler zero-pads it.
                bald_script_sections::SortKind::ByInitPriority => {
                    init_priority_of(a.name).cmp(&init_priority_of(b.name))
                }
                bald_script_sections::SortKind::None => std::cmp::Ordering::Equal,
            }
            .then_with(|| a.section.cmp(&b.section))
        });
    }
    let contribs = sorted;
    // The range of `contribs` a spec owns, and the one an output section's
    // unnamed sections do.
    let spec_range = |rank: InputSpecId| {
        let rank = rank.index();
        ends[rank] as usize..ends[rank + 1] as usize
    };
    let orphan_range = |osec: OutputSectionId| match buckets.orphan_slot(osec) {
        Some(slot) => {
            let slot = slot.get() - 1;
            ends[nspecs + slot] as usize..ends[nspecs + slot + 1] as usize
        }
        _ => 0..0,
    };
    let mut plans: Vec<ScriptSecPlan> = Vec::new();
    for cmd in sc.commands.iter() {
        let bald_script_sections::Command::Output(os) = cmd else {
            continue;
        };
        let writes_bytes = os.body.iter().any(|c| matches!(c, SecCommand::Data(_)));
        // A body that only moves the location counter reserves space: the
        // kernel's `.orc_lookup` is `{ orc_lookup = .; . += <expr>;
        // orc_lookup_end = .; }` and nothing else, and ld gives it a NOBITS
        // section of that size. Without one the two symbols come out equal
        // and the kernel's unwinder divides by the zero that leaves.
        let reserves = os
            .body
            .iter()
            .any(|c| matches!(c, SecCommand::Assign(a) if a.is_dot()));
        let idx = match outsecs.by_name.get(os.name.as_bytes()).copied() {
            Some(i) => i,
            // A section whose body is nothing but data commands has no input
            // section to have created it, and still exists.
            None if writes_bytes => outsecs.get_sec(os.name.as_bytes(), SHF_ALLOC, SHT_PROGBITS),
            None if reserves => {
                outsecs.get_sec(os.name.as_bytes(), SHF_ALLOC | SHF_WRITE, SHT_NOBITS)
            }
            None => continue,
        };
        // `(NOLOAD)`: the section takes address space and no file space,
        // which in ELF is exactly SHT_NOBITS.
        if os.noload {
            outsecs.secs[idx.index()].sh_type = SHT_NOBITS;
        }
        let subalign = match &os.subalign {
            Some(e) => Some(
                bald_script_expr::eval(e, &cenv)
                    .map_err(|e| anyhow::anyhow!("{}: SUBALIGN: {e}", os.name))?,
            ),
            None => None,
        };
        let mut sec_align = outsecs.secs[idx.index()].align;
        // `: ALIGN(n)` raises the output section's own alignment.
        for e in os.alignments() {
            if let Ok(a) = bald_script_expr::eval(e, &cenv) {
                sec_align = sec_align.max(a.max(1));
            }
        }
        // Body commands plus everything its specs claimed: one allocation.
        let claimed: usize = os
            .body
            .iter()
            .map(|c| match c {
                SecCommand::Input(spec) => spec_range(spec.rank).len(),
                _ => 1,
            })
            .sum();
        let mut items: Vec<ScriptItem> = Vec::with_capacity(claimed + 1);
        let mut order_groups = Vec::new();
        if let Some(f) = &os.fill {
            items.push(fill_item(&f.bytes));
        }
        for c in &os.body {
            match c {
                SecCommand::Assign(a) if a.is_dot() => match a.dot_step(&cenv) {
                    Some(bald_script_expr::DotStep::Align(n)) => {
                        items.push(ScriptItem::Align(n.max(1)));
                        // An INSERT script's sections are placed by the
                        // ordinary layout, which only knows the section's
                        // alignment; raising it is what makes the padding
                        // inside land where the script asked. A replacing
                        // script needs no such help — the replay sees the
                        // real address — and raising it there would move a
                        // section the script placed by hand.
                        if insert_mode {
                            sec_align = sec_align.max(n.max(1));
                        }
                    }
                    Some(bald_script_expr::DotStep::Advance(n)) => {
                        items.push(ScriptItem::Advance(n))
                    }
                    // Anything else: the script computed an address, and
                    // only layout can evaluate it (`. = untrain_thunk | (1 <<
                    // 21)` in the kernel's `.text`).
                    None => items.push(ScriptItem::SetDot { id: a.id }),
                },
                SecCommand::Assign(a) => items.push(ScriptItem::Symbol { id: a.id }),
                SecCommand::Data(d) => items.push(ScriptItem::Data {
                    id: d.id,
                    size: d.size,
                }),
                SecCommand::Fill(f) => items.push(fill_item(&f.bytes)),
                SecCommand::Input(spec) => {
                    let begin = items.len();
                    for c in &contribs[spec_range(spec.rank)] {
                        sec_align = sec_align.max(subalign.unwrap_or(c.align).max(1));
                        items.push(ScriptItem::Input {
                            section: c.section,
                            align: c.align,
                            advance: c.advance,
                        });
                    }
                    if sc.sort_kind(spec.rank) == bald_script_sections::SortKind::None {
                        order_groups.push(begin..items.len());
                    }
                }
            }
        }
        outsecs.secs[idx.index()].align = sec_align;
        // Two descriptions of one name — `.eh_frame` under ONLY_IF_RO and
        // again under ONLY_IF_RW, as ld's own script writes it — fill one
        // output section, in the order they appear.
        match plans.iter_mut().find(|p| p.out_sec == idx) {
            Some(p) => {
                let base = p.items.len();
                p.order_groups.extend(
                    order_groups
                        .into_iter()
                        .map(|r| base + r.start..base + r.end),
                );
                p.items.append(&mut items);
            }
            None => plans.push(ScriptSecPlan {
                out_sec: idx,
                subalign,
                items,
                order_groups,
            }),
        }
    }
    // Sections the script never named that landed in one of its output
    // sections by their ordinary name go at the end of it — their own
    // bucket, so this is a range per plan rather than a scan of every
    // contribution against every plan.
    for plan in &mut plans {
        let osec_i = plan.out_sec;
        let subalign = plan.subalign;
        let begin = plan.items.len();
        for c in &contribs[orphan_range(osec_i)] {
            plan.items.push(ScriptItem::Input {
                section: c.section,
                align: c.align,
                advance: c.advance,
            });
            let osec = &mut outsecs.secs[osec_i.index()];
            osec.align = osec.align.max(subalign.unwrap_or(c.align).max(1));
        }
        plan.order_groups.push(begin..plan.items.len());
    }
    order_link_order_items(files, link_order_inputs, &mut plans)?;
    Ok(plans)
}

/// Put a script section's SHF_LINK_ORDER inputs in the order of the sections
/// they point at.
///
/// The script's wildcards collect in file order, which is usually already
/// the order of the text — but a `SORT_BY_NAME(.text.*)` in the same script
/// moves the functions and not the table that describes them, and then entry
/// i no longer belongs to function i. Only the link-order items move, and
/// only among the positions they already occupy, so anything the script
/// interleaved with them (a symbol assignment, a data command) stays where
/// the script put it.
fn order_link_order_items(
    files: &[FileRef],
    link_order_inputs: &[InputSectionId],
    plans: &mut [ScriptSecPlan],
) -> Result<()> {
    if link_order_inputs.is_empty() {
        return Ok(());
    }
    let marked: FxHashSet<InputSectionId> = link_order_inputs.iter().copied().collect();
    // Where every input section sits in the plans: the target's position is
    // its place in this order, which is what SHF_LINK_ORDER is about.
    let mut pos: FxHashMap<InputSectionId, (usize, usize)> = FxHashMap::default();
    for (pi, plan) in plans.iter().enumerate() {
        for (ii, item) in plan.items.iter().enumerate() {
            if let ScriptItem::Input { section, .. } = item {
                pos.insert(*section, (pi, ii));
            }
        }
    }
    for plan in plans {
        let slots: Vec<usize> = plan
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                matches!(item, ScriptItem::Input { section, .. } if marked.contains(section))
            })
            .map(|(ii, _)| ii)
            .collect();
        if slots.len() < 2 {
            continue;
        }
        let mut moved = Vec::with_capacity(slots.len());
        for &item_index in &slots {
            let item = plan.items.get(item_index).ok_or_else(|| {
                bald_error::internal(format!(
                    "internal error: script link-order slot {item_index} disappeared"
                ))
            })?;
            let ScriptItem::Input { section, .. } = item else {
                return Err(bald_error::internal(format!(
                    "internal error: script link-order slot {item_index} is not an input section"
                )));
            };
            let file = section.file().index();
            let section_index = section.section().index();
            let obj = files.get(file).ok_or_else(|| {
                bald_error::internal(format!(
                    "internal error: script link-order item names missing file {file}"
                ))
            })?;
            let link = obj
                .sections
                .get(section_index)
                .ok_or_else(|| {
                    bald_error::internal(format!(
                        "internal error: script link-order item names missing section {file}:{section_index}"
                    ))
                })?
                .sh_link;
            let target = InputSectionId::from_u32(section.file().get(), link);
            let target_position = pos.get(&target).copied();
            let key = (
                target_position.is_none(),
                target_position.unwrap_or_default(),
                *section,
            );
            moved.push((item.clone(), key));
        }
        moved.sort_by_key(|(_, key)| *key);
        for (&ii, (item, _)) in slots.iter().zip(moved) {
            plan.items[ii] = item;
        }
    }
    Ok(())
}

fn fill_item(bytes: &[u8]) -> ScriptItem {
    let mut pattern = [0u8; 8];
    let plen = bytes.len().min(8);
    pattern[..plen].copy_from_slice(&bytes[..plen]);
    ScriptItem::Fill {
        pattern,
        plen: plen as u8,
    }
}

/// The page size every target's COMMONPAGESIZE reports.
const PAGE_SIZE_DEFAULT: u64 = 0x1000;

/// Apply profile ranks only inside an unsorted input specification. Other
/// commands and explicit SORT rules are barriers, as are fixed input sections.
pub fn order_profile_inputs(
    files: &[FileRef],
    link_order_inputs: &[InputSectionId],
    plans: &mut [ScriptSecPlan],
    ranks: &FxHashMap<InputSectionId, usize>,
    movable: impl Fn(InputSectionId) -> bool,
) -> Result<()> {
    for plan in plans.iter_mut() {
        for range in &plan.order_groups {
            for run in plan.items[range.clone()].split_mut(
                |item| !matches!(item, ScriptItem::Input { section, .. } if movable(*section)),
            ) {
                run.sort_by_key(|item| match item {
                    ScriptItem::Input { section, .. } => {
                        ranks.get(section).copied().unwrap_or(usize::MAX)
                    }
                    _ => unreachable!("non-input items split ordering runs"),
                });
            }
        }
    }
    order_link_order_items(files, link_order_inputs, plans)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contribution_rank_reserves_orphan_without_panicking_at_capacity() {
        assert_eq!(ContribRank::ORPHAN.spec(), None);
        assert_eq!(
            ContribRank::named(InputSpecId::from_u32(17))
                .unwrap()
                .spec(),
            Some(InputSpecId::from_u32(17))
        );
        assert!(ContribRank::named(InputSpecId::from_u32(u32::MAX)).is_err());
    }
}
