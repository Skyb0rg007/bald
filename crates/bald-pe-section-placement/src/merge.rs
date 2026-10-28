//! Merge ordinary output sections while retaining input symbol/relocation sites.
use anyhow::{Context, Result, ensure};
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
};
use bald_pe_section_plan::{DefaultMerges, SectionPlan};
use bald_pe_write_plan::OutSec;
use bald_pe_write_types::OutputSectionId;
use std::collections::BTreeMap;

pub(super) fn apply<'a>(
    objects: &'a [CoffObject<'a>],
    plan: &mut SectionPlan<'a>,
    defaults: DefaultMerges,
) -> Result<()> {
    let mut rules = BTreeMap::<&'a [u8], &'a [u8]>::new();
    let mut attributes = BTreeMap::new();
    // COFF processes CLI options, then defaults, then input .drectve records.
    for command_line in [true, false] {
        if !command_line && defaults != DefaultMerges::None {
            for from in [
                b".idata".as_slice(),
                b".didat",
                b".edata",
                b".xdata",
                b".00cfg",
            ] {
                rules.entry(from).or_insert(b".rdata");
            }
            let previous = *rules.entry(b".bss").or_insert(b".data");
            if previous != b".data" {
                plan.warnings.push(format!(
                    ".bss=.data: already merged into {}",
                    String::from_utf8_lossy(previous)
                ));
            }
            if defaults == DefaultMerges::MinGw {
                for from in [b".ctors".as_slice(), b".dtors", b".CRT"] {
                    rules.entry(from).or_insert(b".rdata");
                }
            }
        }
        for (index, object) in objects
            .iter()
            .enumerate()
            .filter(|(_, object)| (object.name == "<command line>") == command_line)
        {
            for (option, value) in object.directives() {
                if option.eq_ignore_ascii_case(b"section") {
                    let (name, permissions) = bald_pe_section_plan::attributes::parse(
                        value.context("/SECTION requires a value")?,
                    )?;
                    let entry = attributes.entry(name).or_insert((index, permissions));
                    if index >= entry.0 {
                        *entry = (index, permissions);
                    }
                }
                if !option.eq_ignore_ascii_case(b"merge") {
                    continue;
                }
                let value = value.context("/MERGE requires source=destination")?;
                let at = value
                    .iter()
                    .position(|&c| c == b'=')
                    .context("/MERGE requires source=destination")?;
                let (from, to) = (&value[..at], &value[at + 1..]);
                ensure!(
                    !from.is_empty()
                        && !to.is_empty()
                        && !to.contains(&b'=')
                        && !from.contains(&b'$')
                        && !to.contains(&b'$'),
                    "invalid /MERGE directive in {}",
                    object.name
                );
                ensure!(
                    !matches!(from, b".rsrc" | b".reloc") && !matches!(to, b".rsrc" | b".reloc"),
                    "/MERGE cannot merge .rsrc or .reloc with any section"
                );
                // As lld-link: the first destination stays, and another warns.
                let previous = *rules.entry(from).or_insert(to);
                if previous != to {
                    plan.warnings.push(format!(
                        "{}={}: already merged into {}",
                        String::from_utf8_lossy(from),
                        String::from_utf8_lossy(to),
                        String::from_utf8_lossy(previous)
                    ));
                }
            }
        }
    }
    if defaults != DefaultMerges::None {
        // These standard outputs have canonical permissions even if their
        // only contents arrive through a default merge. Follow user chains
        // before reserving them, so /merge:.rdata=X carries the tables too.
        for (name, chars) in [(b".rdata".as_slice(), 0x4000_0040), (b".data", 0xc000_0040)] {
            let mut target = name;
            let mut steps = 0;
            while let Some(&next) = rules.get(target) {
                if next == target {
                    break;
                }
                steps += 1;
                ensure!(steps <= rules.len(), "cyclic /MERGE directives");
                target = next;
            }
            if !plan.out_index.contains_key(target) {
                let id = OutputSectionId::from_usize_unchecked(plan.outsecs.len());
                plan.outsecs.push(OutSec {
                    name: target.to_vec(),
                    chars,
                    align: 1,
                    size: 0,
                    rva: 0,
                    file_off: 0,
                    has_raw: false,
                    initialized_size: None,
                });
                plan.out_index.insert(target, id);
            }
        }
    }
    let mut resolved = Vec::with_capacity(rules.len());
    for (&from, &to) in &rules {
        // lld-link: merging a section into itself does nothing, though a
        // chain through it is still a cycle.
        if from == to {
            continue;
        }
        let mut target = to;
        let mut steps = 0;
        while let Some(&next) = rules.get(target) {
            steps += 1;
            ensure!(steps <= rules.len(), "cyclic /MERGE directives");
            target = next;
        }
        // LLD keeps process-private zero storage out of shared data.
        if defaults != DefaultMerges::None && from == b".bss" {
            let permissions = attributes
                .get(target)
                .map(|(_, p)| *p)
                .or_else(|| {
                    plan.out_index
                        .get(target)
                        .map(|id| plan.outsecs[id.index()].chars)
                })
                .unwrap_or(0);
            if permissions & 0x1000_0000 != 0 {
                continue;
            }
        }
        resolved.push((from, target));
    }
    if resolved
        .iter()
        .any(|(from, to)| directory(from) || directory(to))
    {
        if defaults == DefaultMerges::None {
            plan.deferred_merges = resolved;
            return Ok(());
        }
        // Default directory rules exist even without directory contents.
        // Ordinary aliases must be placed before recording native ownership;
        // only generated storage needs the later reservation-aware batch.
        let (deferred, ordinary) = resolved
            .into_iter()
            .partition(|(from, to)| directory(from) || directory(to));
        plan.deferred_merges = deferred;
        resolved = ordinary;
    }
    // Place uninitialized storage last so it cannot separate initialized data.
    resolved.sort_by_key(|(from, _)| *from == b".bss");
    for (from, to) in resolved {
        let Some(&source) = plan.out_index.get(from) else {
            if defaults != DefaultMerges::None
                && let Some(&destination) = plan.out_index.get(to)
            {
                plan.out_index.insert(from, destination);
            }
            continue;
        };
        let destination = if let Some(&id) = plan.out_index.get(to) {
            id
        } else {
            let id = OutputSectionId::from_usize_unchecked(plan.outsecs.len());
            plan.outsecs.push(OutSec {
                name: to.to_vec(),
                chars: plan.outsecs[source.index()].chars,
                align: 1,
                size: 0,
                rva: 0,
                file_off: 0,
                has_raw: false,
                initialized_size: None,
            });
            plan.out_index.insert(to, id);
            id
        };
        ensure!(source != destination, "cyclic /MERGE output sections");
        let &OutSec {
            align: source_align,
            size: source_size,
            chars: source_chars,
            has_raw: source_raw,
            ..
        } = &plan.outsecs[source.index()];
        let source_initialized = plan.outsecs[source.index()].raw_size();
        let target = &mut plan.outsecs[destination.index()];
        let offset = target
            .size
            .checked_add(source_align - 1)
            .context("merged section offset overflow")?
            & !(source_align - 1);
        target.initialized_size = Some(target.raw_size().max(if source_initialized == 0 {
            0
        } else {
            offset
                .checked_add(source_initialized)
                .context("merged initialized size overflow")?
        }));
        target.size = offset
            .checked_add(source_size)
            .context("merged section size overflow")?;
        target.align = target.align.max(source_align);
        target.has_raw |= source_raw;
        // Destination memory permissions win, matching link.exe and LLD.
        if source_chars & IMAGE_SCN_CNT_CODE != 0 {
            target.chars = (target.chars | IMAGE_SCN_CNT_CODE)
                & !(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_UNINITIALIZED_DATA);
        }
        for placements in &mut plan.placements {
            for placement in placements {
                if !placement.dropped && placement.out == source {
                    placement.out = destination;
                    placement.off = placement
                        .off
                        .checked_add(offset)
                        .context("merged contribution offset overflow")?;
                }
            }
        }
        for id in plan.out_index.values_mut() {
            if *id == source {
                *id = destination;
            }
        }
        plan.outsecs[source.index()].size = 0;
        plan.outsecs[source.index()].has_raw = false;
    }
    Ok(())
}

fn directory(name: &[u8]) -> bool {
    matches!(
        name,
        b".rsrc"
            | b".reloc"
            | b".pdata"
            | b".idata"
            | b".didat"
            | b".edata"
            | b".tls"
            | b".ctors"
            | b".dtors"
    )
}
