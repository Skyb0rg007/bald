//! Linker-script section ordering and replay.
use anyhow::Result;
use bald_elf_types::{SHF_ALLOC, SHF_MERGE, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_gnu_section_policy::name_flags;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_names::{empty_output_type, linker_made_type};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_flags::{addressed_outputs, script_only_flags};
use bald_layout_script_input_order::sort_gnu_contributions;
use bald_layout_script_input_order::sort_pattern_contributions;
use bald_layout_script_input_order::{init_priority_of, tree_order};
use bald_layout_script_replay::replay_script_section;
use bald_layout_script_types::output_description;
use bald_layout_script_types::{
    LinkerMade, OutSecs, ReplayOut, ScriptInputKey, ScriptItem, ScriptOrderGroup, ScriptSecPlan, SortedInputs,
    header_align,
};
use bald_script_linker_made::LINKER_MADE;
use bald_script_relocation_inputs::pool_at_spec;
use bald_script_sections::{Command, InputSpecId, SecCommand, Sections};
use bald_script_sort_kind::{FileSort, SortKind};
use bald_script_sort_policy::tie;
use rustc_hash::{FxHashMap, FxHashSet};
use std::num::{NonZeroU32, NonZeroUsize};
#[derive(Clone, Copy)]
pub struct Contrib<'link> {
    pub out_sec: OutputSectionId,
    pub rank: ContribRank,
    pub name: &'link [u8],
    pub section: InputSectionId,
    pub align: u64,
    pub advance: u64,
}
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ContribRank(Option<NonZeroU32>);
const _: [(); 4] = [(); std::mem::size_of::<ContribRank>()];
impl ContribRank {
    pub const ORPHAN: Self = Self(None);
    #[inline]
    pub fn named(spec: InputSpecId) -> Result<Self> {
        let encoded = spec
            .get()
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .ok_or_else(|| bald_error::internal("internal error: script input-spec rank exceeds its encoding"))?;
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
        let osec = &mut outsecs[plan.out_sec];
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
        Ok(Self { spec_count, orphan, orphan_count })
    }
    #[inline]
    fn bucket(&self, contribution: &Contrib<'_>) -> usize {
        match contribution.rank.spec() {
            Some(spec) => spec.index(),
            None => {
                let slot = self.orphan[contribution.out_sec.index()].expect("every orphan output section has a bucket");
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
    let count = sc.spec_count();
    if count > u32::MAX as usize {
        return Err(bald_error::internal(format!(
            "internal error: linker script has {count} input specifications, exceeding its rank encoding"
        )));
    }
    let mut seen = vec![false; count];
    let mut validate = |rank: InputSpecId| -> Result<()> {
        let slot = seen.get_mut(rank.index()).ok_or_else(|| {
            bald_error::internal(format!("internal error: script input-spec rank {} is outside 0..{count}", rank.get()))
        })?;
        if std::mem::replace(slot, true)
            && !sc
                .classes
                .as_deref()
                .is_some_and(|classes| classes.values().any(|c| c.inputs.iter().any(|i| i.rank == rank)))
        {
            return Err(bald_error::internal(format!(
                "internal error: script input-spec rank {} is duplicated",
                rank.get()
            )));
        }
        Ok(())
    };
    for command in sc.commands().iter() {
        match command {
            Command::Discard(specs) => {
                for spec in specs.iter() {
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
            Command::Assign(_) | Command::Assert(..) => {}
        }
    }
    if let Some(missing) = seen.iter().position(|present| !present) {
        return Err(bald_error::internal(format!("internal error: script input-spec rank {missing} has no command")));
    }
    Ok(())
}
#[expect(clippy::wildcard_enum_match_arm)]
pub fn apply_script_order(
    sc: &bald_script_sections::Sections,
    outsecs: &mut OutSecs,
    contribs: &[Contrib<'_>],
    page_size: u64,
    files: &[FileRef],
    link_order_inputs: &[InputSectionId],
    (relocatable, lld, notes): (bool, bool, bald_layout_bin_names::SyntheticNotes),
) -> Result<Vec<ScriptSecPlan>> {
    let cenv = bald_script_expr::ConstEnv { lld, max_page_size: page_size, common_page_size: sc.common_page_size() };
    validate_script_specs(sc)?;
    let relocation_slots = bald_script_relocation_inputs::slots(sc, files, relocatable || lld);
    let empty_retention = bald_script_empty_policy::Retention::default();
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
    let addressed: FxHashSet<_> =
        if relocatable || lld { addressed_outputs(sc).into_iter().collect() } else { FxHashSet::default() };
    let property_input_policy = (u8::from(notes.contains(b".note.gnu.property")) << 3) | (u8::from(notes.any()) << 4);
    let x86_64 = files.first().map(|file| file.e_machine) == Some(bald_elf_types::EM_X86_64);
    let allocated_common =
        files.last().is_some_and(|file| file.common_storage.is_some() && !file.section_features.has_large_common());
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
                && !file.section_features.has_large_common()
                && sc.common_place_for(Some(file.origin.source(file.name))).is_none()
        })
    {
        for contribution in contributions.to_mut() {
            let file = files[contribution.section.file().index()];
            if file.common_storage.is_some()
                && !file.section_features.has_large_common()
                && sc.common_place_for(Some(file.origin.source(file.name))).is_none()
            {
                contribution.rank = ContribRank::ORPHAN;
            }
        }
    }
    let contribs = contributions.as_ref();
    bald_layout_section_init::classes::collect(
        sc,
        files,
        contribs.iter().filter_map(|c| Some((c.rank.spec()?, c.section, c.align))),
    );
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
    let mut sorted = contribs.first().map_or_else(Vec::new, |&first| vec![first; contribs.len()]);
    for c in contribs {
        let b = buckets.bucket(c);
        sorted[at[b] as usize] = *c;
        at[b] += 1;
    }
    let commons =
        files.last().is_some_and(|file| file.common_storage.is_some() && !file.section_features.has_large_common());
    let source_key = |c: &Contrib<'_>| {
        let file = c.section.file().index();
        match files[file].common_storage {
            Some(owner) => (owner.get() as usize - 1, usize::MAX - 1),
            None => (file, c.section.section().index()),
        }
    };
    let specs = bald_script_pattern_order::specs(sc);
    let implicit_priority = lld && !relocatable && !sc.owns_init_priority();
    let sort_priority = |bucket: &mut [Contrib<'_>]| {
        if implicit_priority && let Some(first) = bucket.first() {
            let name = &outsecs.secs[first.out_sec].name;
            // Legacy lists sort only their first input description, including CRT sentinels.
            let legacy = matches!(name.as_ref(), b".ctors" | b".dtors")
                && outsecs.secs[first.out_sec]
                    .script_index()
                    .and_then(|at| sc.commands()[at].input_specs().next())
                    .is_some_and(|spec| Some(spec.rank) == first.rank.spec());
            if legacy || matches!(name.as_ref(), b".init_array" | b".fini_array") {
                bucket.sort_by_key(|c| {
                    let crt = if legacy {
                        bald_layout_default_names::lld_crt_rank(files[c.section.file().index()].name)
                    } else {
                        1
                    };
                    (crt, bald_layout_bin_names::init_priority(c.name, name, true))
                });
            }
        }
    };
    for rank in 0..nspecs {
        let spec = InputSpecId::from_usize_unchecked(rank);
        let pattern_order = sc.lld && specs[rank].is_some_and(|spec| spec.sections.len() > 1);
        let mixed = pattern_order || specs[rank].is_some_and(bald_script_pattern_order::mixed);
        let (kind, file_sort) = (sc.sort_kind(spec), sc.file_sort(spec));
        let range = ends[rank] as usize..ends[rank + 1] as usize;
        if !mixed && kind == SortKind::None && file_sort == FileSort::None && !commons {
            sort_priority(&mut sorted[range]);
            continue;
        }
        if !mixed && file_sort == FileSort::None && !commons {
            match kind {
                SortKind::ByName => {
                    sorted[range.clone()].sort_by(|a, b| a.name.cmp(b.name).then_with(|| a.section.cmp(&b.section)));
                    sort_priority(&mut sorted[range]);
                    continue;
                }
                SortKind::ByAlignment | SortKind::ByAlignmentWithReverse => {
                    sorted[range.clone()].sort_by(|a, b| b.align.cmp(&a.align).then_with(|| a.section.cmp(&b.section)));
                    sort_priority(&mut sorted[range]);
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
        let priorities_mix = matches!(kind, SortKind::ByInitPriority | SortKind::ByInitPriorityReverse) && {
            let numbered = bucket.iter().filter(|c| init_priority_of(c.name).is_some());
            let count = numbered.count();
            count != 0 && count != bucket.len()
        };
        if priorities_mix || mixed {
            if commons {
                bucket.sort_by_key(source_key);
            }
            if pattern_order {
                sort_pattern_contributions(bucket, specs[rank].unwrap(), file_sort, |c| {
                    (files[c.section.file().index()], c.name, c.align)
                });
            } else if mixed {
                sort_gnu_contributions(bucket, specs[rank].unwrap(), file_sort, |c| {
                    (files[c.section.file().index()], c.name, c.align, source_key(c))
                });
            } else {
                tree_order(bucket, order);
            }
        } else if commons {
            bucket.sort_by(|a, b| order(a, b).then_with(|| tie(kind, source_key(a).cmp(&source_key(b)))));
        } else {
            bucket.sort_by(|a, b| order(a, b).then_with(|| tie(kind, a.section.cmp(&b.section))));
        }
        sort_priority(bucket);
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
    let mut emitted_classes = FxHashSet::default();
    // Which pattern claims each section the linker makes, if one does.
    // A description of a linker-made section's own name holds its contents
    // where its pattern for them stands, too.
    let mut linker_made: Vec<(&'static [u8], InputSpecId)> = LINKER_MADE
        .iter()
        .filter_map(|&(name, flags)| {
            match sc.claim_linker_made(name).or_else(|| {
                sc.place(sc.linker_file(), name, flags).filter(|p| {
                    (sc.insert().is_none() || !sc.lld)
                        && matches!(p, bald_script_sections::Place::Into { name: out, .. } if *out == name)
                })
            })? {
                bald_script_sections::Place::Into { rank, .. } => Some((name, rank)),
                bald_script_sections::Place::Discard => None,
            }
        })
        .collect();
    if lld
        && let Some(property) = linker_made.iter().position(|(name, _)| *name == b".note.gnu.property")
        && let Some(build_id) = linker_made.iter().position(|(name, _)| *name == b".note.gnu.build-id")
        && linker_made[property].1 == linker_made[build_id].1
    {
        // LLD creates the build ID before merging GNU properties. When one
        // pattern gathers both, this also pads the first note to the wider
        // property alignment rather than ending on a truncated final record.
        linker_made.swap(property, build_id);
    }
    let mut own_orphans: Vec<&(&'static [u8], u64)> = if relocatable || sc.insert().is_some() || sc.default_precedes {
        Vec::new()
    } else {
        (LINKER_MADE.iter())
            .filter(|&&(name, flags)| {
                let place = sc.place(sc.linker_file(), name, flags);
                place.is_none()
                    || !lld
                        && matches!(name, b".rela.dyn" | b".rel.dyn")
                        && place == Some(bald_script_sections::Place::Discard)
            })
            .collect()
    };
    let mut fed = vec![false; outsecs.secs.len()];
    for input in &contribs {
        fed[input.out_sec.index()] = true;
    }
    let empty_sets = bald_layout_script_flags::empty_sets(sc, files, lld);
    // LLD's empty copy-relocation BSS is an input even in static links.
    let lld_bss = (lld && !relocatable).then(|| sc.place(sc.linker_file(), b".bss", SHF_ALLOC | SHF_WRITE)).flatten();
    let mut inherited_flags = bald_layout_script_flags::insert_flags(sc, &outsecs.secs);
    for (ci, cmd) in sc.commands().iter().enumerate() {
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
        let class_header =
            os.class_reference.then(|| bald_layout_section_init::classes::header(sc, os.name.as_bytes())).flatten();
        let retained = lld
            && (addressed.contains(os.name.as_bytes())
                || os
                    .addr
                    .iter()
                    .chain(&os.at)
                    .chain(&os.align)
                    .any(|expression| expression.any(&|node| matches!(node, bald_script_expr::Expr::Sym(_)))));
        let writes_bytes = os.body.iter().any(|c| matches!(c, SecCommand::Data(_)));
        let reserves = os.body.iter().any(|c| matches!(c, SecCommand::Assign(a) if a.is_dot()));
        let flags = if os.overwrite_orphan || lld {
            inherited_flags
        } else {
            script_only_flags(os, name_flags(os.name.as_bytes(), lld, x86_64))
        };
        let claims = os.body.iter().filter_map(|c| Some(c.input()?.rank));
        let synthetic_bss = matches!(lld_bss, Some(bald_script_sections::Place::Into { rank, .. }) if os.body.iter().any(|c| c.input().is_some_and(|s| s.rank == rank)));
        let claimed: Vec<&(&[u8], u64)> = claims
            .flat_map(|rank| linker_made.iter().filter(move |(_, r)| *r == rank))
            .filter_map(|(name, _)| LINKER_MADE.iter().find(|(n, _)| n == name))
            .collect();
        let idx = match outsecs.by_command.get(&ci).copied().or_else(|| {
            outsecs
                .by_name
                .get(os.name.as_bytes())
                .copied()
                .filter(|index| !sc.default_precedes && (sc.insert().is_none() || !lld) && outsecs.secs[*index].script_index().is_none()
                    && (!relocatable || lld || outsecs.secs[*index].flags & bald_elf_types::SHF_GROUP == 0))
        }) {
            Some(i) => i,
            None if synthetic_bss => outsecs.get_script_sec(os.name.as_bytes(), SHF_ALLOC | SHF_WRITE, SHT_NOBITS, ci),
            None if empty_sets.contains(os.name.as_bytes()) => outsecs.get_script_sec(os.name.as_bytes(), SHF_ALLOC, bald_elf_types::SHT_PROGBITS, ci),
            // Data commands create output even without inputs.
            None if lld && (os.overlay_lead || class_header.is_some()) => outsecs.get_script_sec(
                os.name.as_bytes(), class_header.map_or(flags, |header| header.flags), class_header.map_or_else(|| empty_output_type(os.name.as_bytes()), |header| header.sh_type), ci,
            ),
            // Generated inputs determine type and permissions before body-only
            // fallbacks, even when the description also reserves or writes bytes.
            None if !claimed.is_empty() => {
                let (first, _) = claimed[0];
                let flags = claimed.iter().fold(0, |acc, (_, flags)| acc | flags);
                outsecs.get_script_sec(os.name.as_bytes(), flags, linker_made_type(first), ci)
            }
            None if os.body.iter().any(|c| c.input().is_some_and(|spec| relocation_slots.contains_key(&spec.rank))) => {
                let kind = os.body.iter().filter_map(|c| c.input().and_then(|s| relocation_slots.get(&s.rank))).next().copied().unwrap();
                outsecs.get_script_sec(os.name.as_bytes(), SHF_ALLOC, kind, ci)
            }
            None if writes_bytes => outsecs.get_script_sec(
                os.name.as_bytes(),
                flags,
                empty_output_type(os.name.as_bytes()),
                ci,
            ),
            None if (reserves || !lld && sc.insert().is_some() && (os.addr.is_some() || os.align.is_some()) && os.body.iter().any(|c| matches!(c, SecCommand::Assign(a) if !a.is_dot()))) && own_orphan.is_none() => {
                let sh_type = if relocatable && os.name.starts_with(".note") {
                    bald_elf_types::SHT_NOTE
                } else if lld {
                    empty_output_type(os.name.as_bytes())
                } else { SHT_NOBITS };
                outsecs.get_script_sec(os.name.as_bytes(), if os.overwrite_orphan || lld { flags } else { SHF_ALLOC | SHF_WRITE }, sh_type, ci)
            }
            None if !relocatable && os
                .body
                .iter()
                .any(|c| matches!(c, SecCommand::Input(s) if Some(s.rank) == common_rank)) =>
            {
                outsecs.get_script_sec(os.name.as_bytes(), SHF_ALLOC | SHF_WRITE, SHT_NOBITS, ci)
            }
            None if lld && empty_retention.keeps(sc, ci) => outsecs.get_script_sec(
                os.name.as_bytes(), inherited_flags, bald_elf_types::SHT_PROGBITS, ci,
            ),
            // Partial links retain assignment/FILL descriptions and relative symbols.
            None if (relocatable || lld && own_orphan.is_none() && claimed.is_empty())
                && os
                    .body
                    .iter()
                    .any(|item| !matches!(item, SecCommand::Input(_))) =>
            {
                outsecs.get_script_sec(os.name.as_bytes(), if lld && !relocatable { flags } else { SHF_WRITE }, empty_output_type(os.name.as_bytes()), ci)
            }
            None if (retained || relocatable && addressed.contains(os.name.as_bytes())) && (!sc.default_precedes || !outsecs.by_name.contains_key(os.name.as_bytes())) => outsecs.get_script_sec(os.name.as_bytes(), if lld && !relocatable { flags } else { SHF_WRITE }, empty_output_type(os.name.as_bytes()), ci),
            None if relocatable && !os.body.iter().any(|command| matches!(command, SecCommand::Input(spec) if linker_made.iter().any(|(name, rank)| *rank == spec.rank && notes.contains(name)))) => continue,
            // Patterns may claim generated sections without ordinary inputs.
            None => {
                // ld's output section takes the type of its first input.
                let Some(&&(first, _)) = claimed.first().or(own_orphan.as_ref()) else {
                    continue;
                };
                let flags = claimed.iter().chain(&own_orphan).fold(0, |acc, (_, f)| acc | f);
                outsecs.get_script_sec(os.name.as_bytes(), flags, if relocatable && first == b".note.gnu.property" { bald_elf_types::SHT_NOTE } else { linker_made_type(first) }, ci)
            }
        };
        if let Some(header) = class_header
            && !outsecs.secs[idx].backend_metadata.produced()
        {
            outsecs.secs[idx].backend_metadata =
                bald_output_section_bits::BackendMetadata::metadata(header.align, false);
        }
        outsecs.secs[idx].inputs.set_boundary(
            empty_sets.contains(os.name.as_bytes()) || retained || class_header.is_some() || synthetic_bss,
        );
        if synthetic_bss {
            outsecs.secs[idx].inputs.add_ordinary();
            outsecs.secs[idx].flags |= SHF_ALLOC | SHF_WRITE;
        }
        outsecs.secs[idx].script_command = NonZeroU32::new(ci as u32 + 1);
        outsecs.by_command.insert(ci, idx);
        let memory_eligible = outsecs.secs[idx].flags & SHF_ALLOC != 0;
        bald_layout_script_flags::validate_type(&outsecs.secs[idx], os, lld).map_err(anyhow::Error::msg)?;
        if !lld && writes_bytes && outsecs.secs[idx].sh_type == SHT_NOBITS && !os.noload {
            sc.lazy_warnings.push_once_parts("section `", &outsecs.secs[idx].name, "' type changed to PROGBITS");
        }
        bald_layout_script_flags::apply(&mut outsecs.secs[idx], os, writes_bytes, lld);
        let output = &outsecs.secs[idx];
        if fed.get(idx.index()) == Some(&true)
            || output.backend_metadata.produced()
            || output.inputs.merged()
            || !claimed.is_empty()
            || own_orphan.is_some()
            || synthetic_bss
        {
            inherited_flags = output.flags & (SHF_ALLOC | SHF_WRITE);
        }
        // GNU rounds SUBALIGN; LLD requires a power of two.
        // Only constants are safe before layout knows symbols and output sizes.
        let subalign = os
            .subalign
            .as_ref()
            .filter(|e| bald_script_dot::constant(e))
            .map(|e| {
                bald_script_expr::eval(e, &cenv).map_err(anyhow::Error::from).and_then(|v| output_alignment(v, lld))
            })
            .transpose()?;
        if let Some(align) = subalign {
            outsecs.secs[idx].script_input_policy.cap_subalign(align);
        }
        let mut sec_align = subalign.map_or(outsecs.secs[idx].align, |_| 1);
        // `: ALIGN(n)` raises section alignment; `.name ALIGN(n) :` sets
        // only its address, which INSERT replay evaluates against the cursor.
        if let Some(header) = class_header {
            sec_align = sec_align.max(header_align(header.align, subalign, lld));
        }
        if let Some(e) = &os.align
            && let Ok(a) = bald_script_expr::eval(e, &cenv)
            && (lld || subalign.is_none() || outsecs.secs[idx].flags & bald_elf_types::SHF_TLS != 0)
        {
            sec_align = sec_align.max(output_alignment(a, lld)?);
        }
        // Body commands plus everything its specs claimed: one allocation.
        let claimed: usize = os.body.iter().map(|c| c.input().map_or(1, |spec| spec_range(spec.rank).len())).sum();
        let mut items: Vec<ScriptItem> = Vec::with_capacity(claimed + 1);
        let mut order_groups = Vec::new();
        if let Some(f) = &os.fill {
            items.push(fill_item(&f.bytes));
        }
        let claims_relocations =
            os.body.iter().any(|c| c.input().is_some_and(|s| relocation_slots.contains_key(&s.rank)));
        let mut kept_inputs = false;
        // Dynamic relocation inputs follow the dynobj's matching sections.
        let mut own = own_orphan.map(|&(name, _)| name);
        for c in &os.body {
            match c {
                SecCommand::Assign(a) if a.is_dot() => match bald_script_dot::dot_step(a, &cenv) {
                    Some(bald_script_dot::DotStep::Align(n)) => {
                        items.push(ScriptItem::Align(n.max(1)));
                    }
                    Some(bald_script_dot::DotStep::Advance(n)) => items.push(ScriptItem::Advance(n)),
                    // Anything else: the script computed an address, and
                    // only layout can evaluate it (`. = untrain_thunk | (1 <<
                    // 21)` in the kernel's `.text`).
                    None => items.push(ScriptItem::SetDot { id: a.id }),
                },
                SecCommand::Assign(a) => items.push(ScriptItem::Symbol { id: a.id }),
                SecCommand::Data(d) => items.push(ScriptItem::Data { id: d.id, size: d.size }),
                SecCommand::Fill(f) if !lld || os.fill.is_none() => items.push(fill_item(&f.bytes)),
                SecCommand::Fill(_) => {}
                SecCommand::Input(spec) => {
                    let rank = spec.rank;
                    if let Some(name) = own.take_if(|name| {
                        name.starts_with(b".rel")
                            && (!claims_relocations
                                || pool_at_spec(sc, files, name, rank)
                                || !lld && folded_plt_pool(name, rank, &linker_made))
                    }) {
                        items.push(ScriptItem::Synthetic { name });
                    }
                    let class = sc
                        .classes
                        .as_deref()
                        .and_then(|classes| classes.values().find(|c| c.inputs.iter().any(|i| i.rank == rank)));
                    if class.is_some() {
                        items.push(ScriptItem::ClassSlot { rank, end: false });
                    }
                    if class.is_some() && !emitted_classes.insert(rank) {
                        items.push(ScriptItem::ClassSlot { rank, end: true });
                        continue;
                    }
                    let begin = items.len();
                    let run = &contribs[spec_range(rank)];
                    kept_inputs |= spec.keep && !run.is_empty();
                    for c in run {
                        sec_align = sec_align.max(header_align(c.align, subalign, lld));
                        items.push(ScriptItem::Input {
                            section: c.section,
                            scripted: true,
                            align: c.align,
                            advance: c.advance,
                            zero: files[c.section.file().index()].sections[c.section.section().index()].sh_type
                                == SHT_NOBITS,
                        });
                    }
                    if relocation_slots.contains_key(&rank) {
                        let at = run.iter().take_while(|c| source_key(c).0 == 0).count();
                        let slot = ScriptItem::RelocationSlot { spec: rank };
                        items.insert(begin + at, slot);
                    }
                    // The linker's own sections this pattern claims sit where
                    // ld's internal input — the first input file — sits: after
                    // that file's sections, or by name when the run is sorted.
                    let claimed = linker_made.iter().filter(|(_, r)| *r == rank);
                    for (inserted, &name) in claimed.map(|(n, _)| n).enumerate() {
                        let at = match sc.sort_kind(rank) {
                            SortKind::None => run.iter().take_while(|c| source_key(c).0 == 0).count(),
                            _ => run.iter().take_while(|c| c.name <= name).count(),
                        };
                        items.insert(begin + at + inserted, ScriptItem::Synthetic { name });
                    }
                    if Some(rank) == common_rank {
                        items.push(ScriptItem::Commons { align: 1, size: 0 });
                    }
                    if sc.lld || (sc.sort_kind(rank) == SortKind::None && sc.file_sort(rank) == FileSort::None) {
                        order_groups.push(ScriptOrderGroup::Unsorted(begin..items.len()));
                    } else if linker_made.iter().any(|(_, candidate)| *candidate == rank) {
                        let keys = items[begin..]
                            .iter()
                            .map(|item| match item {
                                ScriptItem::Input { section, .. } => ScriptInputKey::Input(*section),
                                ScriptItem::Synthetic { name } => ScriptInputKey::Synthetic(name),
                                _ => ScriptInputKey::Other,
                            })
                            .collect();
                        order_groups.push(ScriptOrderGroup::Sorted(Box::new(SortedInputs {
                            range: begin..items.len(),
                            kind: sc.sort_kind(rank),
                            pattern_order: sc.lld,
                            patterns: (bald_script_pattern_order::mixed(spec) || sc.lld && spec.sections.len() > 1)
                                .then(|| Box::new(spec.clone())),
                            files: sc.file_sort(rank),
                            keys,
                        })));
                    }
                    if class.is_some() {
                        items.push(ScriptItem::ClassSlot { rank, end: true });
                    }
                }
            }
        }
        if let Some(name) = own {
            items.push(ScriptItem::Synthetic { name });
        }
        outsecs.secs[idx].align = sec_align;
        let address_sensitive = outsecs.secs[idx].flags & SHF_ALLOC != 0
            || subalign.is_some_and(|align| align > 1)
            || items.iter().any(|item| match item {
                ScriptItem::Data { .. }
                | ScriptItem::Symbol { .. }
                | ScriptItem::Fill { .. }
                | ScriptItem::Advance(_) => false,
                ScriptItem::Input { align, .. } => *align > 1,
                _ => true,
            });
        let sorted_backend = order_groups.iter().any(|group| matches!(group, ScriptOrderGroup::Sorted(_)));
        plans.push(ScriptSecPlan {
            address_sensitive,
            input_policy: (u8::from(lld) << 7)
                | (u8::from(sorted_backend) << 6)
                | u8::from(os.noload)
                | (u8::from(kept_inputs) << 1)
                | property_input_policy
                | (u8::from(os.name.starts_with(".note")) << 5),
            memory_eligible,
            zero_contents: os.noload && outsecs.secs[idx].flags & SHF_ALLOC == 0,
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
                scripted: false,
                align: c.align,
                advance: c.advance,
                zero: files[c.section.file().index()].sections[c.section.section().index()].sh_type == SHT_NOBITS,
            });
            let osec = &mut outsecs.secs[osec_i];
            let subalign = if lld { None } else { plan.subalign };
            osec.align = osec.align.max(header_align(c.align, subalign, lld));
        }
        plan.order_groups.push(ScriptOrderGroup::Unsorted(begin..plan.items.len()));
    }
    bald_layout_script_input_order::order_link_order_items(files, link_order_inputs, &mut plans)?;
    bald_layout_script_input_order::merge_types(
        &plans,
        files,
        &crate::linker_made(&outsecs.secs),
        &mut outsecs.secs,
        sc,
    );
    Ok(plans)
}
/// An alignment a script asked for, as ld takes it: rounded up to a power
/// of two, with 0 meaning none.
pub(crate) fn power_of_two(n: u64) -> u64 {
    n.max(1).checked_next_power_of_two().unwrap_or(1 << 63)
}
fn fill_item(bytes: &[u8]) -> ScriptItem {
    ScriptItem::Fill { pattern: bytes.to_vec() }
}
pub fn linker_made(outsecs: &[OutputSection]) -> Vec<LinkerMade> {
    let mut candidates = Vec::with_capacity(LINKER_MADE.len());
    candidates.extend(outsecs.iter().enumerate().filter(|(_, section)| section.backend_metadata.produced()));
    LINKER_MADE
        .iter()
        .filter_map(|&(name, _)| {
            let &(id, section) = candidates.iter().find(|(_, o)| o.name.as_ref() == name)?;
            let empty = section.backend_metadata.empty_payload();
            Some(LinkerMade {
                name,
                id: Some(OutputSectionId::from_usize_unchecked(id)),
                sh_type: section.backend_type(),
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
#[expect(clippy::wildcard_enum_match_arm)]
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
            for run in plan.items[range.clone()].split_mut(|item| match item {
                ScriptItem::Input { section, .. } => !movable(*section),
                ScriptItem::Synthetic { .. } => false,
                _ => true,
            }) {
                run.sort_by_key(|item| match item {
                    ScriptItem::Input { section, .. } => ranks.get(section).copied().unwrap_or(usize::MAX),
                    ScriptItem::Synthetic { .. } => usize::MAX,
                    _ => unreachable!("non-input items split ordering runs"),
                });
            }
        }
    }
    bald_layout_script_input_order::order_link_order_items(files, link_order_inputs, plans)
}
#[cold]
#[expect(clippy::wildcard_enum_match_arm)]
pub fn apply_backend_inputs(
    plan: &ScriptSecPlan,
    linker_made: &[bald_layout_script_types::LinkerMade],
    outsecs: &mut [OutputSection],
    sc: &Sections,
    (relocatable, lld, omagic): (bool, bool, bool),
) {
    if !plan.items.iter().any(|item| matches!(item, ScriptItem::Input { .. } | ScriptItem::Commons { size: 1.., .. })) {
        let mut flags = None;
        for item in &plan.items {
            if let ScriptItem::Synthetic { name } = item
                && let Some(input) = linker_made.iter().find(|m| m.name == *name)
            {
                *flags.get_or_insert(0) |= input.flags;
            }
        }
        if let Some(flags) = flags {
            outsecs[plan.out_sec].flags = flags;
        } else if let Some(description) = output_description(sc, &outsecs[plan.out_sec]) {
            let output = &mut outsecs[plan.out_sec];
            let name_flags = name_flags(&output.name, lld, false);
            output.flags = script_only_flags(description, name_flags);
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
            ScriptItem::Synthetic { name } => linker_made.iter().find(|m| m.name == *name).map(|m| m.sh_type),
            _ => None,
        }) {
            outsecs[plan.out_sec].sh_type = sh_type;
        }
        if flags.is_none()
            && outsecs[plan.out_sec].name.starts_with(b".note")
            && (relocatable || !outsecs[plan.out_sec].is_nobits())
        {
            outsecs[plan.out_sec].sh_type = bald_elf_types::SHT_NOTE;
        }
    }
    let leading_type = (!lld)
        .then(|| {
            let mut data = false;
            plan.items
                .iter()
                .find_map(|item| match item {
                    ScriptItem::Data { .. } => {
                        data = true;
                        None
                    }
                    // Sorted mergeable strings may still be raw inputs. Their
                    // recorded type survives the backend's NOTE header choice.
                    ScriptItem::Input { .. }
                        if data && outsecs[plan.out_sec].script_input_type() == Some(bald_elf_types::SHT_PROGBITS) =>
                    {
                        Some(Some(bald_elf_types::SHT_PROGBITS))
                    }
                    ScriptItem::Input { .. } | ScriptItem::Commons { size: 1.., .. } => Some(None),
                    // Merged ordinary inputs keep PROGBITS after a data prefix.
                    // Synthetic-only hosts retain their earlier orphan contract.
                    ScriptItem::Merged { .. } if data => Some(Some(bald_elf_types::SHT_PROGBITS)),
                    ScriptItem::Synthetic { name } if !data => {
                        linker_made.iter().find(|input| input.name == *name && input.size != 0).map(|input| {
                            (input.name == b".note.gnu.build-id" && input.sh_type == bald_elf_types::SHT_NOTE)
                                .then_some(bald_elf_types::SHT_NOTE)
                        })
                    }
                    _ => None,
                })
                .flatten()
        })
        .flatten();
    if let Some(sh_type) = leading_type {
        outsecs[plan.out_sec].sh_type = sh_type;
        outsecs[plan.out_sec].remember_script_input_type(Some(sh_type));
    }
    for item in &plan.items {
        if let ScriptItem::Synthetic { name } = item
            && let Some(input) = linker_made.iter().find(|m| m.name == *name)
        {
            let host = &mut outsecs[plan.out_sec];
            host.align = host.align.max(if input.size == 0 {
                input.align
            } else {
                header_align(input.align, plan.subalign, lld)
            });
            host.flags |= input.flags;
            if lld
                && input.sh_type == bald_elf_types::SHT_NOTE
                && host.script_input_type().is_some_and(|kind| {
                    matches!(
                        kind,
                        SHT_PROGBITS
                            | SHT_NOBITS
                            | bald_elf_types::SHT_X86_64_UNWIND
                            | bald_elf_types::SHT_INIT_ARRAY
                            | bald_elf_types::SHT_FINI_ARRAY
                            | bald_elf_types::SHT_PREINIT_ARRAY
                    )
                })
            {
                host.sh_type = SHT_PROGBITS;
            }
            if host.is_nobits() && input.sh_type != SHT_NOBITS && input.size != 0 {
                host.sh_type = bald_elf_types::SHT_PROGBITS;
            }
            if input.size != 0 && input.flags & SHF_MERGE == 0 && host.flags & SHF_MERGE != 0 {
                host.flags &= !(SHF_MERGE | bald_elf_types::SHF_STRINGS);
                host.entsize = 0;
            }
            if lld
                && host.script_input_type() == Some(bald_elf_types::SHT_PROGBITS)
                && input.sh_type == bald_elf_types::SHT_NOTE
            {
                host.sh_type = bald_elf_types::SHT_PROGBITS;
            }
            if input.name == b".note.gnu.property" && !host.inputs.any() {
                host.sh_type = input.sh_type;
            }
        }
    }
    if let Some(command) = outsecs[plan.out_sec].script_command
        && let Command::Output(description) = &sc.commands()[command.get() as usize - 1]
    {
        bald_layout_script_flags::apply(
            &mut outsecs[plan.out_sec],
            description,
            plan.items.iter().any(|item| matches!(item, ScriptItem::Data { .. })),
            lld,
        );
    }
    // GNU's special .text output remains read-only after generated inputs
    // contribute their flags, just as it does after ordinary input binning.
    if !relocatable && !lld && !sc.lld && !omagic && outsecs[plan.out_sec].name.as_ref() == b".text" {
        outsecs[plan.out_sec].flags &= !bald_elf_types::SHF_WRITE;
    }
}
// The unclaimed dynamic pool must stay inside DT_REL[A]'s contiguous range.
// When PLT inputs are folded into this host, emit that pool before their
// wildcard, outside its sorting group; appending it would put it after JMPREL.
fn folded_plt_pool(name: &[u8], rank: InputSpecId, made: &[(&[u8], InputSpecId)]) -> bool {
    let plt: &[u8] = match name {
        b".rela.dyn" => b".rela.plt",
        b".rel.dyn" => b".rel.plt",
        _ => return false,
    };
    made.iter().any(|&(name, spec)| name == plt && spec == rank)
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
        assert_eq!(ContribRank::named(InputSpecId::from_u32(17)).unwrap().spec(), Some(InputSpecId::from_u32(17)));
        assert!(ContribRank::named(InputSpecId::from_u32(u32::MAX)).is_err());
    }
}
