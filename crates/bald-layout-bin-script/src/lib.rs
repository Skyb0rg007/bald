//! Linker-script section ordering and replay.

use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};
use std::num::{NonZeroU32, NonZeroUsize};

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_types::{
    LinkerMade, OutSecs, ReplayOut, ScriptDataSite, ScriptDot, ScriptItem, ScriptSecPlan,
    ScriptWrite,
};
use bald_script_expr::AssignId;
use bald_script_sections::{FileSort, InputSpecId, SortKind};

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
    const fn spec(self) -> Option<InputSpecId> {
        match self.0 {
            Some(encoded) => Some(InputSpecId::from_u32(encoded.get() - 1)),
            None => None,
        }
    }
}

/// The constructor priority in a name like `.init_array.00101` — the sort
/// key `SORT_BY_INIT_PRIORITY` asks for — read as GNU ld reads it: the
/// number after the last dot, counted down from 65535 for `.ctors.N` and
/// `.dtors.N`, whose lists ran backwards. A name with no number has none, and
/// sorts by name instead.
fn init_priority_of(name: &[u8]) -> Option<u32> {
    let dot = name.iter().rposition(|&b| b == b'.')?;
    let digits = &name[dot + 1..];
    if !digits.first()?.is_ascii_digit() {
        return None;
    }
    let value: u64 = std::str::from_utf8(digits).ok()?.parse().ok()?;
    let value = if dot == 6 && (name.starts_with(b".ctors") || name.starts_with(b".dtors")) {
        65535u64.wrapping_sub(value)
    } else {
        value
    };
    u32::try_from(value).ok().filter(|&v| v <= i32::MAX as u32)
}

/// GNU ld's order between two sections one spec matched (its
/// `compare_section`); equal ones keep input order.
fn compare_sections(kind: SortKind, a: &Contrib<'_>, b: &Contrib<'_>) -> std::cmp::Ordering {
    let by_name = |reverse: bool| {
        if reverse {
            b.name.cmp(a.name)
        } else {
            a.name.cmp(b.name)
        }
    };
    // Strictest alignment first, which is what packs the section.
    let by_alignment = || b.align.cmp(&a.align);
    let by_priority = |reverse: bool| match (init_priority_of(a.name), init_priority_of(b.name)) {
        (Some(pa), Some(pb)) => {
            if reverse { pb.cmp(&pa) } else { pa.cmp(&pb) }.then_with(|| by_name(reverse))
        }
        _ => by_name(reverse),
    };
    match kind {
        SortKind::None => std::cmp::Ordering::Equal,
        SortKind::ByName => by_name(false),
        SortKind::ByNameReverse => by_name(true),
        SortKind::ByAlignment => by_alignment(),
        SortKind::ByNameThenAlignment => by_name(false).then_with(by_alignment),
        SortKind::ByAlignmentThenName => by_alignment().then_with(|| by_name(false)),
        // `.init_array.5` runs before `.init_array.10`: the suffix is a
        // number, and comparing it as text is only right while the compiler
        // zero-pads it.
        SortKind::ByInitPriority => by_priority(false),
        SortKind::ByInitPriorityReverse => by_priority(true),
    }
}

/// Order `items` the way GNU ld does: insert each, in input order, into a
/// binary tree (left when it compares less than a node, right otherwise) and
/// read the tree back in order. For a total order that is a stable sort; ld's
/// constructor-priority comparison is not one once numbered and unnumbered
/// names meet — it falls back to names for those pairs only — and then the
/// tree is what decides.
fn tree_order<T: Copy>(items: &mut [T], order: impl Fn(&T, &T) -> std::cmp::Ordering) {
    const NONE: usize = usize::MAX;
    let mut children = vec![(NONE, NONE); items.len()];
    for i in 1..items.len() {
        let mut node = 0;
        loop {
            let less = order(&items[i], &items[node]).is_lt();
            let next = if less {
                &mut children[node].0
            } else {
                &mut children[node].1
            };
            if *next == NONE {
                *next = i;
                break;
            }
            node = *next;
        }
    }
    let mut out = Vec::with_capacity(items.len());
    let mut stack = Vec::new();
    let mut node = if items.is_empty() { NONE } else { 0 };
    while node != NONE || !stack.is_empty() {
        while node != NONE {
            stack.push(node);
            node = children[node].0;
        }
        let Some(top) = stack.pop() else { break };
        out.push(items[top]);
        node = children[top].1;
    }
    items.copy_from_slice(&out);
}

/// GNU ld's order between the files of two sections under `SORT(*)`: by
/// archive name (or file name), then by member name.
fn compare_files(
    files: &[FileRef],
    sort: FileSort,
    a: &Contrib<'_>,
    b: &Contrib<'_>,
) -> std::cmp::Ordering {
    if sort == FileSort::None {
        return std::cmp::Ordering::Equal;
    }
    let split = |c: &Contrib<'_>| -> (&str, Option<&str>) {
        let name = files.get(c.section.file().index()).map_or("", |f| f.name);
        match name.strip_suffix(')').and_then(|n| n.split_once('(')) {
            Some((archive, member)) => (archive, Some(member)),
            None => (name, None),
        }
    };
    let ((fa, ma), (fb, mb)) = (split(a), split(b));
    let order = fa.cmp(fb).then_with(|| {
        if ma.is_none() && mb.is_none() {
            std::cmp::Ordering::Equal
        } else {
            ma.unwrap_or(fa).cmp(mb.unwrap_or(fb))
        }
    });
    if sort == FileSort::ByNameReverse {
        order.reverse()
    } else {
        order
    }
}

/// Replay one script output section's body at the address it was given.
/// `. = ALIGN(n)` inside a body aligns an address, so the same body produces
/// different offsets at different addresses — which is why this is a
/// function of the address and not a fact binning could settle alone.
pub fn replay_script_section(
    plan: &ScriptSecPlan,
    sec_addr: u64,
    // Where a `Synthetic` item finds the linker-made section it stands for
    // (see `linker_made`).
    linker_made: &[LinkerMade],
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
    // A linker-made section described under its own name keeps its own
    // contents at its start (binning lists them there or nowhere), so when
    // another linker-made section comes first in the description — ld's
    // `-z now` scripts write `.got : { *(.got.plt) *(.igot.plt) *(.got) }`
    // — the rest starts after them rather than on top of them.
    let own = linker_made.iter().find(|made| made.id == plan.out_sec);
    if let Some(own) = own
        && !(plan.items.iter())
            .any(|item| matches!(*item, ScriptItem::Synthetic { name } if name == own.name))
    {
        rel = own.size;
    }
    for item in &plan.items {
        match *item {
            ScriptItem::Input {
                section,
                align,
                advance,
            } => {
                // Against the address, as ld aligns an input section: the
                // two differ only where a script put the section at an
                // address its contents' alignment does not divide.
                let a = plan.subalign.unwrap_or(align).max(1);
                let start = align_up(sec_addr + rel, a) - sec_addr;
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
            // Any multiple, as ld rounds: `. = ALIGN(12)` lands on one of 12.
            ScriptItem::Align(n) => {
                let to = bald_script_expr::eval::align_n(sec_addr + rel, n) - sec_addr;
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
                if target < sec_addr || to < rel {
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
            ScriptItem::Synthetic { name } => {
                let Some(made) = linker_made.iter().find(|m| m.name == name) else {
                    continue;
                };
                // ld excludes an empty one: no padding for it.
                let align = if made.size == 0 { 1 } else { made.align.max(1) };
                let start = align_up(sec_addr + rel, align) - sec_addr;
                pad(rel, start, &fill, &mut out);
                out.synthetic.push((made.id, start));
                rel = start + made.size;
            }
            ScriptItem::Merged { block, align, size } => {
                let a = plan.subalign.unwrap_or(align).max(1);
                let start = align_up(sec_addr + rel, a) - sec_addr;
                pad(rel, start, &fill, &mut out);
                out.merged.push((block, start));
                rel = start + size;
            }
            ScriptItem::Commons { align, size } => {
                let start =
                    align_up(sec_addr + rel, plan.subalign.unwrap_or(align).max(1)) - sec_addr;
                pad(rel, start, &fill, &mut out);
                out.commons_base = Some(start);
                rel = start + size;
            }
        }
    }
    out.size = rel;
    bald_layout_script_flags::clear_contents(plan, &mut out);
    Ok(out)
}

/// Replay every script section once, at offset zero: an INSERT script keeps
/// exactly these offsets (the ordinary layout aligns the section itself),
/// and a replacing script re-runs the same replay against the address it
/// hands out. Sizes the sections and, when `rebase_commons` is true, rebases
/// `common_offsets` onto the commons' block. Replacing scripts defer that
/// rebasing until layout settles. The symbol, data and fill sites, and merged
/// blocks, come back together.
pub fn replay_all(
    plans: &[ScriptSecPlan],
    outsecs: &mut [OutputSection],
    placements: &mut [&mut [Placement]],
    common_offsets: &mut [(bald_input_types::GlobalId, u64)],
    rebase_commons: bool,
) -> Result<ReplayOut> {
    let mut all = ReplayOut::default();
    let made = linker_made(outsecs);
    for plan in plans {
        let mut out = replay_script_section(plan, 0, &made, placements, None)?;
        let osec = &mut outsecs[plan.out_sec.index()];
        osec.size = out.size;
        if let Some(base) = out.commons_base
            && rebase_commons
        {
            for (_, off) in common_offsets.iter_mut() {
                *off += base;
            }
        }
        all.dots.append(&mut out.dots);
        all.data.append(&mut out.data);
        if !osec.is_nobits() {
            all.fills.append(&mut out.fills);
        }
        all.merged.append(&mut out.merged);
    }
    Ok(all)
}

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
/// Construction validates every contribution's spec and gives every orphan
/// output section a bucket, so `bucket` cannot fail for that set.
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

    /// `contribution` must be one of the set the buckets were built from.
    #[inline]
    fn bucket(&self, contribution: &Contrib<'_>) -> usize {
        match contribution.rank.spec() {
            Some(spec) => spec.index(),
            None => {
                let slot = self.orphan[contribution.out_sec.index()]
                    .expect("every orphan output section has a bucket");
                self.spec_count + slot.get() - 1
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

/// Order the script-named output sections: every input section the first
/// `*(...)` spec matched, then the second's, and so on, with the body's
/// padding, data commands and symbol assignments between them. Ties inside
/// one spec keep input order — or sort by name, alignment or constructor
/// priority, as the spec asked.
pub fn apply_script_order(
    sc: &bald_script_sections::Sections,
    outsecs: &mut OutSecs,
    contribs: &[Contrib<'_>],
    page_size: u64,
    files: &[FileRef],
    link_order_inputs: &[InputSectionId],
) -> Result<Vec<ScriptSecPlan>> {
    use bald_script_sections::{Command, SecCommand};
    let cenv = bald_script_expr::ConstEnv {
        max_page_size: page_size,
        common_page_size: sc.common_page_size(),
    };
    validate_script_specs(sc)?;
    u32::try_from(contribs.len()).map_err(|_| {
        bald_error::internal(format!(
            "internal error: {} script contributions exceed the counting-sort encoding",
            contribs.len()
        ))
    })?;
    let insert_mode = sc.insert().is_some();
    let common_rank = match sc.common_place() {
        Some(bald_script_sections::Place::Into { rank, .. }) => Some(rank),
        _ => None,
    };
    // Group the contributions by the spec that claimed them. Every spec is
    // one bucket and every output section one more for the sections no spec
    // named, so this is a counting sort over a few hundred buckets rather
    // than a comparison sort over every input section in the link.
    let nspecs = sc.spec_count();
    let buckets = ScriptBuckets::new(nspecs, outsecs.secs.len(), contribs)?;
    let nbuckets = buckets.count();
    let mut at = vec![0u32; nbuckets + 1];
    for c in contribs {
        at[buckets.bucket(c) + 1] += 1;
    }
    for i in 0..nbuckets {
        at[i + 1] += at[i];
    }
    let ends = at.clone();
    let mut sorted = contribs
        .first()
        .map_or_else(Vec::new, |&first| vec![first; contribs.len()]);
    // Input order within a bucket: the walk visited files in command-line
    // order and sections in index order, and the scatter preserves it.
    for c in contribs {
        let b = buckets.bucket(c);
        sorted[at[b] as usize] = *c;
        at[b] += 1;
    }
    // Only a spec that asked for an order pays for one.
    for rank in 0..nspecs {
        let spec = InputSpecId::from_usize_unchecked(rank);
        let (kind, file_sort) = (sc.sort_kind(spec), sc.file_sort(spec));
        if kind == SortKind::None && file_sort == FileSort::None {
            continue;
        }
        let range = ends[rank] as usize..ends[rank + 1] as usize;
        // Sorted files come first; the section order applies within each.
        let order = |a: &Contrib<'_>, b: &Contrib<'_>| {
            compare_files(files, file_sort, a, b).then_with(|| compare_sections(kind, a, b))
        };
        let bucket = &mut sorted[range];
        let priorities_mix = matches!(
            kind,
            SortKind::ByInitPriority | SortKind::ByInitPriorityReverse
        ) && {
            let numbered = bucket.iter().filter(|c| init_priority_of(c.name).is_some());
            let count = numbered.count();
            count != 0 && count != bucket.len()
        };
        if priorities_mix {
            tree_order(bucket, order);
        } else {
            bucket.sort_by(|a, b| order(a, b).then_with(|| a.section.cmp(&b.section)));
        }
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
    // Which pattern claims each section the linker makes, if one does.
    // A description of a linker-made section's own name holds its contents
    // where its pattern for them stands, too.
    let linker_made: Vec<(&'static [u8], InputSpecId)> = bald_script_sections::LINKER_MADE
        .iter()
        .filter_map(|&(name, flags)| match sc.claim_linker_made(name).or_else(|| {
            sc.place("", name, flags).filter(|p| {
                sc.insert().is_none()
                    && matches!(p, bald_script_sections::Place::Into { name: out, .. } if *out == name)
            })
        })? {
            bald_script_sections::Place::Into { rank, .. } => Some((name, rank)),
            bald_script_sections::Place::Discard => None,
        })
        .collect();
    for (ci, cmd) in sc.commands.iter().enumerate() {
        let Command::Output(os) = cmd else {
            continue;
        };
        if sc.dropped(ci) {
            continue;
        }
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
            None if writes_bytes => {
                outsecs.get_sec(os.name.as_bytes(), SHF_ALLOC | SHF_WRITE, SHT_PROGBITS)
            }
            None if reserves => {
                outsecs.get_sec(os.name.as_bytes(), SHF_ALLOC | SHF_WRITE, SHT_NOBITS)
            }
            None if os
                .body
                .iter()
                .any(|c| matches!(c, SecCommand::Input(s) if Some(s.rank) == common_rank)) =>
            {
                outsecs.get_sec(os.name.as_bytes(), SHF_ALLOC | SHF_WRITE, SHT_NOBITS)
            }
            // One whose patterns claim sections the linker makes holds
            // them, whether or not an input section came along.
            None => {
                let claims = os.body.iter().filter_map(|c| match c {
                    SecCommand::Input(spec) => Some(spec.rank),
                    _ => None,
                });
                let claimed: Vec<&(&[u8], u64)> = claims
                    .flat_map(|rank| linker_made.iter().filter(move |(_, r)| *r == rank))
                    .filter_map(|(name, _)| {
                        bald_script_sections::LINKER_MADE
                            .iter()
                            .find(|(n, _)| n == name)
                    })
                    .collect();
                // ld's output section takes the type of its first input.
                let Some(&&(first, _)) = claimed.first() else {
                    continue;
                };
                let flags = claimed.iter().fold(0, |acc, (_, f)| acc | f);
                outsecs.get_sec(os.name.as_bytes(), flags, linker_made_type(first))
            }
        };
        let memory_eligible = outsecs.secs[idx.index()].flags & SHF_ALLOC != 0;
        bald_layout_script_flags::apply(&mut outsecs.secs[idx.index()], os, writes_bytes);
        // SUBALIGN and `: ALIGN(n)` are alignments, which ld rounds up to a
        // power of two: SUBALIGN(12) aligns every input to 16.
        let subalign = match &os.subalign {
            Some(e) => Some(power_of_two(
                bald_script_expr::eval(e, &cenv)
                    .map_err(|e| anyhow::anyhow!("{}: SUBALIGN: {e}", os.name))?,
            )),
            None => None,
        };
        let mut sec_align = outsecs.secs[idx.index()].align;
        // `: ALIGN(n)` raises the output section's own alignment. The
        // `.name ALIGN(n) :` spelling only rounds the address, as in ld,
        // unless an INSERT script's ordinary layout has nothing else to go by.
        let declared = os
            .align
            .iter()
            .chain(os.alignments().filter(|_| insert_mode));
        for e in declared {
            if let Ok(a) = bald_script_expr::eval(e, &cenv) {
                sec_align = sec_align.max(power_of_two(a));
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
                            sec_align = sec_align.max(power_of_two(n));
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
                    let run = &contribs[spec_range(spec.rank)];
                    for c in run {
                        sec_align = sec_align.max(subalign.unwrap_or(c.align).max(1));
                        items.push(ScriptItem::Input {
                            section: c.section,
                            align: c.align,
                            advance: c.advance,
                        });
                    }
                    // The linker's own sections this pattern claims sit where
                    // ld's internal input — the first input file — sits: after
                    // that file's sections, or by name when the run is sorted.
                    let claimed = linker_made.iter().filter(|(_, r)| *r == spec.rank);
                    for (inserted, &name) in claimed.map(|(n, _)| n).enumerate() {
                        let at = match sc.sort_kind(spec.rank) {
                            SortKind::None => run
                                .iter()
                                .take_while(|c| c.section.file().index() == 0)
                                .count(),
                            _ => run.iter().take_while(|c| c.name <= name).count(),
                        };
                        items.insert(begin + at + inserted, ScriptItem::Synthetic { name });
                    }
                    if Some(spec.rank) == common_rank {
                        items.push(ScriptItem::Commons { align: 1, size: 0 });
                    }
                    if sc.sort_kind(spec.rank) == SortKind::None {
                        order_groups.push(begin..items.len());
                    }
                }
            }
        }
        if let Some(&(own, _)) = linker_made.iter().find(|(n, _)| *n == os.name.as_bytes()) {
            bald_layout_script_types::own_contents_first(&mut items, &mut order_groups, own);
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
                noload: os.noload,
                memory_eligible,
                zero_contents: os.noload && outsecs.secs[idx.index()].flags & SHF_ALLOC == 0,
                out_sec: idx,
                subalign,
                items,
                order_groups,
            }),
        }
    }
    // Unnamed contributions go at the end using their own bucket's range.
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

/// An alignment a script asked for, as ld takes it: rounded up to a power
/// of two, with 0 meaning none.
pub fn power_of_two(n: u64) -> u64 {
    n.max(1).checked_next_power_of_two().unwrap_or(1 << 63)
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
        let slots: Vec<(usize, InputSectionId)> = plan
            .items
            .iter()
            .enumerate()
            .filter_map(|(ii, item)| match item {
                ScriptItem::Input { section, .. } if marked.contains(section) => {
                    Some((ii, *section))
                }
                _ => None,
            })
            .collect();
        if slots.len() < 2 {
            continue;
        }
        let mut moved = Vec::with_capacity(slots.len());
        for &(item_index, section) in &slots {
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
                section,
            );
            moved.push((plan.items[item_index].clone(), key));
        }
        moved.sort_by_key(|(_, key)| *key);
        for (&(ii, _), (item, _)) in slots.iter().zip(moved) {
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

/// The ELF type of a section the linker makes, by its name.
pub fn linker_made_type(name: &[u8]) -> u32 {
    use bald_elf_types::{
        SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_HASH, SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM,
        SHT_HASH, SHT_NOTE, SHT_REL, SHT_RELA, SHT_RELR, SHT_STRTAB,
    };
    match name {
        b".dynsym" => SHT_DYNSYM,
        b".dynstr" => SHT_STRTAB,
        b".hash" => SHT_HASH,
        b".gnu.hash" => SHT_GNU_HASH,
        b".gnu.version" => SHT_GNU_VERSYM,
        b".gnu.version_d" => SHT_GNU_VERDEF,
        b".gnu.version_r" => SHT_GNU_VERNEED,
        b".dynamic" => SHT_DYNAMIC,
        b".rela.dyn" | b".rela.plt" | b".rela.iplt" => SHT_RELA,
        b".rel.dyn" | b".rel.plt" | b".rel.iplt" => SHT_REL,
        b".relr.dyn" => SHT_RELR,
        // ld's merged property note is not typed when it reaches the output
        // section, which then takes PROGBITS from its flags.
        b".note.gnu.property" => SHT_PROGBITS,
        n if n.starts_with(b".note") => SHT_NOTE,
        _ => SHT_PROGBITS,
    }
}

/// The linker-made sections that exist, with their sizes and alignments as
/// they stand now: what `Synthetic` items in a replay stand for.
pub fn linker_made(outsecs: &[OutputSection]) -> Vec<LinkerMade> {
    bald_script_sections::LINKER_MADE
        .iter()
        .filter_map(|&(name, _)| {
            let id = outsecs.iter().position(|o| o.name.as_ref() == name)?;
            Some(LinkerMade {
                name,
                id: OutputSectionId::from_usize_unchecked(id),
                size: outsecs[id].size,
                align: outsecs[id].align,
            })
        })
        .collect()
}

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
