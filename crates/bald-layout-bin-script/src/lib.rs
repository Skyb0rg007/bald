//! Linker-script section ordering and replay.
use anyhow::Result;
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_names::{empty_output_type, linker_made_type};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_flags::name_flags;
use bald_layout_script_input_order::{init_priority_of, tree_order};
use bald_layout_script_replay::replay_script_section;
use bald_layout_script_types::{
    LinkerMade, OutSecs, ReplayOut, ScriptInputKey, ScriptItem, ScriptOrderGroup, ScriptSecPlan,
    SortedInputs, header_align,
};
use bald_script_sections::{FileSort, InputSpecId, Sections, SortKind};
use rustc_hash::{FxHashMap, FxHashSet};
use std::num::{NonZeroU32, NonZeroUsize};
/// One script contribution, recorded in input order and grouped by its spec.
#[derive(Clone, Copy)]
pub struct Contrib<'link> {
    pub out_sec: OutputSectionId,
    pub rank: ContribRank,
    pub name: &'link [u8],
    pub section: InputSectionId,
    pub align: u64,
    /// Section size plus incremental growth slack.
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
/// Replay bodies at zero, retaining INSERT offsets and deferring replacing
/// scripts to their address walk. Optionally rebase COMMON onto its block.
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
    (relocatable, lld, notes): (bool, bool, bald_layout_bin_names::SyntheticNotes),
) -> Result<Vec<ScriptSecPlan>> {
    use bald_script_sections::{Command, SecCommand};
    let cenv = bald_script_expr::ConstEnv {
        lld,
        max_page_size: page_size,
        common_page_size: sc.common_page_size(),
    };
    validate_script_specs(sc)?;
    bald_layout_script_flags::orphans::add_backend_tables(
        sc,
        outsecs,
        files.first().map_or(0, |f| f.e_machine),
        relocatable || lld,
    );
    u32::try_from(contribs.len()).map_err(|_| {
        bald_error::internal(format!(
            "internal error: {} script contributions exceed the counting-sort encoding",
            contribs.len()
        ))
    })?;
    let addressed: FxHashSet<_> = if relocatable {
        bald_layout_script_flags::addressed_outputs(sc)
            .into_iter()
            .collect()
    } else {
        FxHashSet::default()
    };
    let property_input_policy =
        (u8::from(notes.contains(b".note.gnu.property")) << 3) | (u8::from(notes.any()) << 4);
    let insert_mode = sc.insert().is_some() && !sc.default_precedes;
    let x86_64 = files.first().map(|file| file.e_machine) == Some(bald_elf_types::EM_X86_64);
    let allocated_common = files
        .last()
        .is_some_and(|file| file.common_storage.is_some());
    let common_rank = if allocated_common {
        None
    } else {
        match sc.common_place() {
            Some(bald_script_sections::Place::Into { rank, .. }) => Some(rank),
            _ => None,
        }
    };
    let mut contributions = std::borrow::Cow::Borrowed(contribs);
    if allocated_common
        && files.iter().any(|file| {
            file.common_storage.is_some()
                && sc
                    .common_place_for(Some(file.origin.source(file.name)))
                    .is_none()
        })
    {
        for contribution in contributions.to_mut() {
            let file = files[contribution.section.file().index()];
            if file.common_storage.is_some()
                && sc
                    .common_place_for(Some(file.origin.source(file.name)))
                    .is_none()
            {
                contribution.rank = ContribRank::ORPHAN;
            }
        }
    }
    let contribs = contributions.as_ref();
    // Counting-sort contributions by their named spec or orphan output bucket.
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
    let commons = files
        .last()
        .is_some_and(|file| file.common_storage.is_some());
    let source_key = |c: &Contrib<'_>| {
        let file = c.section.file().index();
        match files[file].common_storage {
            Some(owner) => (owner.get() as usize - 1, usize::MAX - 1),
            None => (file, c.section.section().index()),
        }
    };
    // Materialized COMMON retains its position among its owner's inputs.
    // Other input-order buckets need no sorting.
    let specs = bald_script_pattern_order::specs(sc);
    for rank in 0..nspecs {
        let spec = InputSpecId::from_usize_unchecked(rank);
        let pattern_order = sc.lld && specs[rank].is_some_and(|spec| spec.sections.len() > 1);
        let mixed = pattern_order || specs[rank].is_some_and(bald_script_pattern_order::mixed);
        let (kind, file_sort) = (sc.sort_kind(spec), sc.file_sort(spec));
        if !mixed && kind == SortKind::None && file_sort == FileSort::None && !commons {
            continue;
        }
        let range = ends[rank] as usize..ends[rank + 1] as usize;
        if !mixed && file_sort == FileSort::None && !commons {
            match kind {
                SortKind::ByName => {
                    sorted[range]
                        .sort_by(|a, b| a.name.cmp(b.name).then_with(|| a.section.cmp(&b.section)));
                    continue;
                }
                SortKind::ByAlignment | SortKind::ByAlignmentWithReverse => {
                    sorted[range].sort_by(|a, b| {
                        b.align
                            .cmp(&a.align)
                            .then_with(|| a.section.cmp(&b.section))
                    });
                    continue;
                }
                _ => {}
            }
        }
        // Sorted files come first; the section order applies within each.
        let file = |c: &Contrib<'_>| files.get(c.section.file().index()).copied();
        let order = |a: &Contrib<'_>, b: &Contrib<'_>| {
            bald_layout_script_input_order::compare_contributions(
                mixed.then(|| specs[rank].unwrap()),
                file_sort,
                pattern_order,
                kind,
                (file(a), a.name, a.align, source_key(a)),
                (file(b), b.name, b.align, source_key(b)),
            )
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
        if priorities_mix || mixed {
            if commons {
                bucket.sort_by_key(source_key);
            }
            if pattern_order {
                bald_layout_script_input_order::sort_pattern_contributions(
                    bucket,
                    specs[rank].unwrap(),
                    file_sort,
                    |c| (files[c.section.file().index()], c.name, c.align),
                );
            } else {
                tree_order(bucket, order);
            }
        } else if commons {
            bucket.sort_by(|a, b| order(a, b).then_with(|| source_key(a).cmp(&source_key(b))));
        } else {
            bucket.sort_by(|a, b| order(a, b).then_with(|| a.section.cmp(&b.section)));
        }
    }
    let contribs = sorted;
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
    let linker_made: Vec<(&'static [u8], InputSpecId)> = bald_script_linker_made::LINKER_MADE
        .iter()
        .filter_map(|&(name, flags)| match sc.claim_linker_made(name).or_else(|| {
            sc.place(sc.linker_file(), name, flags).filter(|p| {
                sc.insert().is_none()
                    && matches!(p, bald_script_sections::Place::Into { name: out, .. } if *out == name)
            })
        })? {
            bald_script_sections::Place::Into { rank, .. } => Some((name, rank)),
            bald_script_sections::Place::Discard => None,
        })
        .collect();
    let mut own_orphans: Vec<&(&'static [u8], u64)> = if relocatable || sc.insert().is_some() {
        Vec::new()
    } else {
        (bald_script_linker_made::LINKER_MADE.iter())
            .filter(|&&(name, flags)| sc.place(sc.linker_file(), name, flags).is_none())
            .collect()
    };
    let mut fed = vec![false; outsecs.secs.len()];
    for input in &contribs {
        fed[input.out_sec.index()] = true;
    }
    let mut inherited_flags = SHF_ALLOC;
    for (ci, cmd) in sc.commands.iter().enumerate() {
        let Command::Output(os) = cmd else {
            continue;
        };
        if sc.dropped(ci) {
            continue;
        }
        // Keep an own-name orphan unless data commands would create an absent table.
        let own_orphan = (own_orphans.iter())
            .position(|(name, _)| *name == os.name.as_bytes())
            .map(|at| own_orphans.swap_remove(at))
            .filter(|_| !os.body.iter().any(|c| matches!(c, SecCommand::Data(_))));
        let writes_bytes = os.body.iter().any(|c| matches!(c, SecCommand::Data(_)));
        let reserves = os
            .body
            .iter()
            .any(|c| matches!(c, SecCommand::Assign(a) if a.is_dot()));
        let flags = if os.overwrite_orphan || lld {
            inherited_flags
        } else {
            bald_layout_script_flags::script_only_flags(
                os,
                name_flags(os.name.as_bytes(), lld, x86_64),
            )
        };
        let idx = match outsecs.by_command.get(&ci).copied().or_else(|| {
            outsecs
                .by_name
                .get(os.name.as_bytes())
                .copied()
                .filter(|index| !sc.default_precedes && outsecs.secs[index.index()].script_command.is_none())
        }) {
            Some(i) => i,
            // Data commands create output even without inputs.
            None if lld && os.overlay.is_some() => outsecs.get_script_sec(
                os.name.as_bytes(), flags, empty_output_type(os.name.as_bytes()), ci,
            ),
            None if writes_bytes => outsecs.get_script_sec(
                os.name.as_bytes(),
                flags,
                empty_output_type(os.name.as_bytes()),
                ci,
            ),
            None if reserves && own_orphan.is_none() => {
                let sh_type = if relocatable && os.name.starts_with(".note") {
                    bald_elf_types::SHT_NOTE
                } else {
                    SHT_NOBITS
                };
                outsecs.get_script_sec(os.name.as_bytes(), if os.overwrite_orphan { flags } else { SHF_ALLOC | SHF_WRITE }, sh_type, ci)
            }
            None if !relocatable && os
                .body
                .iter()
                .any(|c| matches!(c, SecCommand::Input(s) if Some(s.rank) == common_rank)) =>
            {
                outsecs.get_script_sec(os.name.as_bytes(), SHF_ALLOC | SHF_WRITE, SHT_NOBITS, ci)
            }
            // Partial links retain assignment/FILL descriptions and relative symbols.
            None if (relocatable || lld && own_orphan.is_none())
                && os
                    .body
                    .iter()
                    .any(|item| !matches!(item, SecCommand::Input(_))) =>
            {
                outsecs.get_script_sec(os.name.as_bytes(), SHF_WRITE, empty_output_type(os.name.as_bytes()), ci)
            }
            None if relocatable && addressed.contains(os.name.as_bytes()) => outsecs.get_script_sec(os.name.as_bytes(), SHF_WRITE, empty_output_type(os.name.as_bytes()), ci),
            None if relocatable && !os.body.iter().any(|command| matches!(command, SecCommand::Input(spec) if linker_made.iter().any(|(name, rank)| *rank == spec.rank && notes.contains(name)))) => continue,
            // Patterns may claim generated sections without ordinary inputs.
            None => {
                let claims = os.body.iter().filter_map(|c| match c {
                    SecCommand::Input(spec) => Some(spec.rank),
                    _ => None,
                });
                let claimed: Vec<&(&[u8], u64)> = claims
                    .flat_map(|rank| linker_made.iter().filter(move |(_, r)| *r == rank))
                    .filter_map(|(name, _)| {
                        bald_script_linker_made::LINKER_MADE
                            .iter()
                            .find(|(n, _)| n == name)
                    })
                    .collect();
                // ld's output section takes the type of its first input.
                let Some(&&(first, _)) = claimed.first().or(own_orphan.as_ref()) else {
                    continue;
                };
                let flags = claimed.iter().chain(&own_orphan).fold(0, |acc, (_, f)| acc | f);
                outsecs.get_script_sec(os.name.as_bytes(), flags, if relocatable && first == b".note.gnu.property" { bald_elf_types::SHT_NOTE } else { linker_made_type(first) }, ci)
            }
        };
        outsecs.secs[idx.index()].script_command = NonZeroU32::new(ci as u32 + 1);
        outsecs.by_command.insert(ci, idx);
        let memory_eligible = outsecs.secs[idx.index()].flags & SHF_ALLOC != 0;
        bald_layout_script_flags::validate_type(&outsecs.secs[idx.index()], os, lld)
            .map_err(anyhow::Error::msg)?;
        bald_layout_script_flags::apply(&mut outsecs.secs[idx.index()], os, writes_bytes, lld);
        let output = &outsecs.secs[idx.index()];
        if fed.get(idx.index()) == Some(&true)
            || output.backend_metadata != 0
            || output.inputs & 2 != 0
        {
            inherited_flags = output.flags & (SHF_ALLOC | SHF_WRITE);
        }
        // GNU rounds SUBALIGN up to a power of two.
        let subalign = match &os.subalign {
            Some(e) => Some(power_of_two(
                bald_script_expr::eval(e, &cenv)
                    .map_err(|e| anyhow::anyhow!("{}: SUBALIGN: {e}", os.name))?,
            )),
            None => None,
        };
        outsecs.secs[idx.index()].script_input_policy |= subalign
            .filter(|&align| align < 8)
            .map_or(0, |align| (align.trailing_zeros() as u8 + 1) << 6);
        let mut sec_align = subalign.map_or(outsecs.secs[idx.index()].align, |_| 1);
        // `: ALIGN(n)` raises section alignment; `.name ALIGN(n) :` sets
        // only its address, except under INSERT's ordinary layout.
        let declared = os
            .align
            .iter()
            .chain(os.alignments().filter(|_| insert_mode));
        for e in declared {
            if let Ok(a) = bald_script_expr::eval(e, &cenv)
                && (lld || subalign.is_none())
            {
                sec_align = sec_align.max(output_alignment(a, lld)?);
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
        let mut kept_inputs = false;
        // ld names dynamic relocations after their section (`.rela.data`): the
        // body's first pattern is where they match. Other contents follow it.
        let mut own = own_orphan.map(|&(name, _)| name);
        for c in &os.body {
            match c {
                SecCommand::Assign(a) if a.is_dot() => match bald_script_dot::dot_step(a, &cenv) {
                    Some(bald_script_dot::DotStep::Align(n)) => {
                        items.push(ScriptItem::Align(n.max(1)));
                        // An INSERT script's sections are placed by the
                        // ordinary layout, which only knows the section's
                        // alignment; raising it is what makes the padding
                        // inside land where the script asked. A replacing
                        // script needs no such help — the replay sees the
                        // real address — and raising it there would move a
                        // section the script placed by hand.
                        if insert_mode && outsecs.secs[idx.index()].flags & SHF_ALLOC != 0 {
                            sec_align = sec_align.max(power_of_two(n));
                        }
                    }
                    Some(bald_script_dot::DotStep::Advance(n)) => {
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
                SecCommand::Fill(f) if !lld || os.fill.is_none() => items.push(fill_item(&f.bytes)),
                SecCommand::Fill(_) => {}
                SecCommand::Input(spec) => {
                    if let Some(name) = own.take_if(|name| name.starts_with(b".rel")) {
                        items.push(ScriptItem::Synthetic { name });
                    }
                    let begin = items.len();
                    let run = &contribs[spec_range(spec.rank)];
                    kept_inputs |= spec.keep && !run.is_empty();
                    for c in run {
                        sec_align = sec_align.max(header_align(c.align, subalign));
                        items.push(ScriptItem::Input {
                            section: c.section,
                            align: c.align,
                            advance: c.advance,
                            zero: files[c.section.file().index()].sections
                                [c.section.section().index()]
                            .sh_type
                                == SHT_NOBITS,
                        });
                    }
                    // The linker's own sections this pattern claims sit where
                    // ld's internal input — the first input file — sits: after
                    // that file's sections, or by name when the run is sorted.
                    let claimed = linker_made.iter().filter(|(_, r)| *r == spec.rank);
                    for (inserted, &name) in claimed.map(|(n, _)| n).enumerate() {
                        let at = match sc.sort_kind(spec.rank) {
                            SortKind::None => {
                                run.iter().take_while(|c| source_key(c).0 == 0).count()
                            }
                            _ => run.iter().take_while(|c| c.name <= name).count(),
                        };
                        items.insert(begin + at + inserted, ScriptItem::Synthetic { name });
                    }
                    if Some(spec.rank) == common_rank {
                        items.push(ScriptItem::Commons { align: 1, size: 0 });
                    }
                    if !(sc.lld && spec.sections.len() > 1)
                        && sc.sort_kind(spec.rank) == SortKind::None
                        && sc.file_sort(spec.rank) == FileSort::None
                    {
                        order_groups.push(ScriptOrderGroup::Unsorted(begin..items.len()));
                    } else if linker_made.iter().any(|(_, rank)| *rank == spec.rank) {
                        let keys = items[begin..]
                            .iter()
                            .map(|item| match item {
                                ScriptItem::Input { section, .. } => {
                                    ScriptInputKey::Input(*section)
                                }
                                ScriptItem::Synthetic { name } => ScriptInputKey::Synthetic(name),
                                _ => ScriptInputKey::Other,
                            })
                            .collect();
                        order_groups.push(ScriptOrderGroup::Sorted(Box::new(SortedInputs {
                            range: begin..items.len(),
                            kind: sc.sort_kind(spec.rank),
                            pattern_order: sc.lld,
                            patterns: (bald_script_pattern_order::mixed(spec)
                                || sc.lld && spec.sections.len() > 1)
                                .then(|| Box::new(spec.clone())),
                            files: sc.file_sort(spec.rank),
                            keys,
                        })));
                    }
                }
            }
        }
        if let Some(name) = own {
            items.push(ScriptItem::Synthetic { name });
        }
        if let Some(own) = (linker_made
            .iter()
            .map(|&(n, _)| n)
            .chain(own_orphan.map(|o| o.0)))
        .find(|n| *n == os.name.as_bytes())
            && !bald_layout_script_types::metadata_name(own)
        {
            bald_layout_script_types::own_contents_first(&mut items, &mut order_groups, own);
        }
        outsecs.secs[idx.index()].align = sec_align;
        let address_sensitive = outsecs.secs[idx.index()].flags & SHF_ALLOC != 0
            || subalign.is_some_and(|align| align > 1)
            || items.iter().any(|item| match item {
                ScriptItem::Data { .. }
                | ScriptItem::Symbol { .. }
                | ScriptItem::Fill { .. }
                | ScriptItem::Advance(_) => false,
                ScriptItem::Input { align, .. } => *align > 1,
                _ => true,
            });
        let sorted_backend = order_groups
            .iter()
            .any(|group| matches!(group, ScriptOrderGroup::Sorted(_)));
        plans.push(ScriptSecPlan {
            address_sensitive,
            input_policy: (u8::from(lld) << 7)
                | (u8::from(sorted_backend) << 6)
                | u8::from(os.noload)
                | (u8::from(kept_inputs) << 1)
                | property_input_policy
                | (u8::from(os.name.starts_with(".note")) << 5),
            memory_eligible,
            zero_contents: os.noload && outsecs.secs[idx.index()].flags & SHF_ALLOC == 0,
            out_sec: idx,
            subalign,
            items,
            order_groups,
        });
    }
    // Unnamed contributions go at the end using their own bucket's range.
    for plan in &mut plans {
        let osec_i = plan.out_sec;
        let begin = plan.items.len();
        for c in &contribs[orphan_range(osec_i)] {
            plan.items.push(ScriptItem::Input {
                section: c.section,
                align: c.align,
                advance: c.advance,
                zero: files[c.section.file().index()].sections[c.section.section().index()].sh_type
                    == SHT_NOBITS,
            });
            let osec = &mut outsecs.secs[osec_i.index()];
            osec.align = osec.align.max(header_align(c.align, plan.subalign));
        }
        plan.order_groups
            .push(ScriptOrderGroup::Unsorted(begin..plan.items.len()));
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
    ScriptItem::Fill {
        pattern: bytes.to_vec(),
    }
}
pub fn linker_made(outsecs: &[OutputSection]) -> Vec<LinkerMade> {
    let mut candidates = Vec::with_capacity(bald_script_linker_made::LINKER_MADE.len());
    candidates.extend(
        outsecs
            .iter()
            .enumerate()
            .filter(|(_, section)| section.backend_metadata != 0),
    );
    bald_script_linker_made::LINKER_MADE
        .iter()
        .filter_map(|&(name, _)| {
            let &(id, section) = candidates.iter().find(|(_, o)| o.name.as_ref() == name)?;
            let empty = section.backend_metadata & 64 != 0;
            Some(LinkerMade {
                name,
                id: Some(OutputSectionId::from_usize_unchecked(id)),
                sh_type: if name == b".note.gnu.property" {
                    section.backend_type()
                } else {
                    linker_made_type(name)
                },
                size: if empty { 0 } else { section.size },
                align: section.backend_alignment(),
                flags: if name.starts_with(b".note.") {
                    SHF_ALLOC
                } else {
                    bald_layout_script_types::backend_flags(name, section.flags)
                },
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
        for group in &plan.order_groups {
            let ScriptOrderGroup::Unsorted(range) = group else {
                continue;
            };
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
#[cold]
pub fn apply_backend_inputs(
    plan: &ScriptSecPlan,
    linker_made: &[bald_layout_script_types::LinkerMade],
    outsecs: &mut [OutputSection],
    sc: &Sections,
    (relocatable, lld): (bool, bool),
) {
    if !plan.items.iter().any(|item| {
        matches!(
            item,
            ScriptItem::Input { .. } | ScriptItem::Commons { size: 1.., .. }
        )
    }) {
        let mut flags = None;
        for item in &plan.items {
            if let ScriptItem::Synthetic { name } = item
                && let Some(input) = linker_made.iter().find(|m| m.name == *name)
            {
                *flags.get_or_insert(0) |= input.flags;
            }
        }
        if let Some(flags) = flags {
            outsecs[plan.out_sec.index()].flags = flags;
        } else if let Some(description) =
            bald_layout_script_types::output_description(sc, &outsecs[plan.out_sec.index()])
        {
            let output = &mut outsecs[plan.out_sec.index()];
            let name_flags = name_flags(&output.name, lld, false);
            output.flags = bald_layout_script_flags::script_only_flags(description, name_flags);
            if relocatable
                && output.size == 0
                && !plan.items.iter().any(|item| {
                    matches!(
                        item,
                        ScriptItem::Data { .. }
                            | ScriptItem::Align(_)
                            | ScriptItem::Advance(_)
                            | ScriptItem::SetDot { .. }
                    )
                })
            {
                output.flags = SHF_WRITE;
                output.sh_type = empty_output_type(&output.name);
            }
        }
        // Data commands type the output only if they precede its first
        // backend input. Assignments and fills do not supply a type.
        if let Some(sh_type) = plan.items.iter().find_map(|item| match item {
            ScriptItem::Data { .. } => Some(bald_elf_types::SHT_PROGBITS),
            ScriptItem::Synthetic { name } => {
                linker_made.iter().find(|m| m.name == *name).map(|m| {
                    if m.name == b".note.gnu.property" {
                        m.sh_type
                    } else {
                        linker_made_type(m.name)
                    }
                })
            }
            _ => None,
        }) {
            outsecs[plan.out_sec.index()].sh_type = sh_type;
        }
        if flags.is_none()
            && outsecs[plan.out_sec.index()].name.starts_with(b".note")
            && (relocatable || !outsecs[plan.out_sec.index()].is_nobits())
        {
            outsecs[plan.out_sec.index()].sh_type = bald_elf_types::SHT_NOTE;
        }
    }
    for item in &plan.items {
        if let ScriptItem::Synthetic { name } = item
            && let Some(input) = linker_made.iter().find(|m| m.name == *name)
        {
            let host = &mut outsecs[plan.out_sec.index()];
            host.align = host.align.max(if input.size == 0 {
                input.align
            } else {
                header_align(input.align, plan.subalign)
            });
            host.flags |= input.flags;
            if input.size != 0
                && input.flags & bald_elf_types::SHF_MERGE == 0
                && host.flags & bald_elf_types::SHF_MERGE != 0
            {
                host.flags &= !(bald_elf_types::SHF_MERGE | bald_elf_types::SHF_STRINGS);
                host.entsize = 0;
            }
            if input.name == b".note.gnu.property" {
                host.sh_type = input.sh_type;
            }
        }
    }
    if let Some(command) = outsecs[plan.out_sec.index()].script_command
        && let bald_script_sections::Command::Output(description) =
            &sc.commands[command.get() as usize - 1]
    {
        bald_layout_script_flags::apply(
            &mut outsecs[plan.out_sec.index()],
            description,
            plan.items
                .iter()
                .any(|item| matches!(item, ScriptItem::Data { .. })),
            lld,
        );
    }
}
/// GNU rounds output alignment; LLD rejects non-power-of-two values.
pub fn output_alignment(value: u64, lld: bool) -> Result<u64> {
    if lld && value != 0 && !value.is_power_of_two() {
        anyhow::bail!("linker script: alignment must be power of 2");
    }
    Ok(power_of_two(value))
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
