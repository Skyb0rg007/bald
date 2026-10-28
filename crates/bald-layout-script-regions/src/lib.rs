//! Collect MEMORY exhaustion diagnostics through the whole layout walk.
use anyhow::Result;
use bald_script_symbol_types::snapshots::Region;

#[derive(Default)]
pub struct RegionChecks {
    exhausted: Vec<bool>,
    failures: Vec<String>,
}
impl RegionChecks {
    /// Match GNU's first failing section per region, then report final totals.
    pub fn check(&mut self, region: &Region, index: usize, section: &[u8]) {
        let end = u128::from(region.origin) + u128::from(region.length);
        if u128::from(region.cursor) <= end {
            return;
        }
        if self.exhausted.len() <= index {
            self.exhausted.resize(index + 1, false);
        }
        if !self.exhausted[index] {
            self.exhausted[index] = true;
            self.failures.push(format!(
                "section `{}' will not fit in region `{}'",
                String::from_utf8_lossy(section),
                region.name
            ));
        }
    }
    pub fn place(
        &mut self,
        region: &mut Region,
        index: usize,
        section: &[u8],
        (address, size): (u64, u64),
        (advances, overlay): (bool, bool),
    ) -> Result<()> {
        check_start(region, address, section)?;
        if advances {
            let floor = if overlay { region.cursor } else { 0 };
            region.cursor = address.saturating_add(size).max(floor);
        }
        self.check(region, index, section);
        Ok(())
    }
    pub fn finish(mut self, regions: &[Region], defer: bool) -> Result<()> {
        if defer {
            return Ok(());
        }
        if self.failures.is_empty() {
            return Ok(());
        }
        for region in regions {
            let end = u128::from(region.origin) + u128::from(region.length);
            if u128::from(region.cursor) > end {
                self.failures.push(format!(
                    "region `{}' overflowed by {} bytes",
                    region.name,
                    u128::from(region.cursor) - end
                ));
            }
        }
        Err(bald_error::invalid_invocation(format!(
            "linker script: {}",
            self.failures.join("\n")
        )))
    }
}
/// An address below the region is invalid even if its end would fit.
pub fn check_start(region: &Region, address: u64, section: &[u8]) -> Result<()> {
    if address < region.origin {
        return Err(bald_error::invalid_invocation(format!(
            "linker script: address {address:#x} of section `{}' is not within region `{}'",
            String::from_utf8_lossy(section),
            region.name
        )));
    }
    Ok(())
}

/// No explicit or attribute-selected MEMORY region can hold a loadable output.
#[cold]
pub fn missing(section: &[u8]) -> Result<()> {
    Err(bald_error::invalid_invocation(format!(
        "linker script: no memory region specified for loadable section `{}`",
        String::from_utf8_lossy(section)
    )))
}

/// The first MEMORY filter matching an allocated or memory-eligible output.
pub fn implicit_region(
    script: &bald_script_sections::Sections,
    regions: &[Region],
    output: &bald_layout_merge_types::OutputSection,
    memory_eligible: bool,
) -> anyhow::Result<Option<usize>> {
    use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS};
    if regions.is_empty() || output.flags & SHF_ALLOC == 0 && !memory_eligible {
        return Ok(None);
    }
    let Some(name) = script.implicit_region(
        output.flags & SHF_WRITE != 0,
        output.flags & SHF_ALLOC != 0,
        output.flags & SHF_EXECINSTR != 0,
        output.sh_type != SHT_NOBITS,
    ) else {
        return Ok(None);
    };
    bald_layout_script_state::region_index(script, regions, name).map(Some)
}

/// Find an orphan's preceding declared output region in script order, else
/// the region its attributes select (`implicit`). A section with no script
/// anchor (a positional script's default-owned one) takes that region before
/// the current one, as GNU's lang_memory_default does.
pub fn orphan_region(
    script: &bald_script_sections::Sections,
    regions: &[Region],
    anchor: Option<i64>,
    (current, implicit): (Option<usize>, Option<usize>),
) -> Result<Option<usize>> {
    let Some(anchor) = anchor else {
        return Ok(if script.lld && script.insert().is_some() {
            current.or(implicit)
        } else {
            implicit.or(current)
        });
    };
    let Ok(anchor) = usize::try_from(anchor) else {
        return Ok(implicit);
    };
    let declared = script.commands()[..=anchor.min(script.commands().len() - 1)]
        .iter()
        .enumerate()
        .rev()
        .find_map(|(index, command)| match command {
            bald_script_sections::Command::Output(output) if !script.dropped(index) => Some(output),
            bald_script_sections::Command::Assign(_)
            | bald_script_sections::Command::Output(_)
            | bald_script_sections::Command::Discard(_)
            | bald_script_sections::Command::Assert(..) => None,
        });
    Ok(declared
        .map(|output| bald_layout_script_state::declared_region(script, regions, output))
        .transpose()?
        .flatten()
        .or(implicit))
}

/// Copy final MEMORY cursor usage without changing placement or diagnostics.
pub fn spent(regions: &[Region]) -> Vec<bald_layout_script_types::MemoryRegionUsage> {
    regions
        .iter()
        .map(|region| bald_layout_script_types::MemoryRegionUsage {
            name: region.name.clone(),
            origin: region.origin,
            length: region.length,
            used: region.cursor - region.origin,
        })
        .collect()
}

/// Nonempty allocated outputs other than TLS zero-fill need a MEMORY region.
pub fn needs_region(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    regions: &[Region],
    output: &bald_layout_merge_types::OutputSection,
) -> bool {
    use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHT_NOBITS};
    use bald_script_sections::SecCommand;
    let kept = output.size != 0
        || bald_layout_script_types::output_description(inputs.layout.sections, output)
            .is_some_and(|d| d.body.iter().any(|c| !matches!(c, SecCommand::Input(_))));
    !inputs.relocatable
        && !regions.is_empty()
        && output.flags & SHF_ALLOC != 0
        && !(output.flags & SHF_TLS != 0 && output.sh_type == SHT_NOBITS)
        && kept
}

/// RISC-V alignment/call relaxation can shrink a provisional MEMORY overflow.
/// Reject exhaustion only after the final layout has applied its deletions.
pub fn check_spent(regions: &[bald_layout_script_types::MemoryRegionUsage]) -> Result<()> {
    let failures: Vec<_> = regions
        .iter()
        .filter(|r| r.used > r.length)
        .map(|r| {
            format!(
                "region `{}` overflowed by {} bytes",
                r.name,
                r.used - r.length
            )
        })
        .collect();
    if !failures.is_empty() {
        return Err(bald_error::invalid_invocation(format!(
            "linker script: {}",
            failures.join("\n")
        )));
    }
    Ok(())
}

/// What GNU ld consults to give a section without `AT` a load address.
#[derive(Default)]
pub struct LoadTracking {
    /// Per run-time region (slot 0 for none): the address and load address
    /// of the last section placed there without a load region.
    pub last: Vec<Option<(u64, u64)>>,
    /// Actual VMA region assignment, independent of address containment.
    pub assigned: Vec<Option<usize>>,
    /// End of TLS NOBITS separate from the image location counter.
    pub tls_bss_end: u64,
    pub recent: Vec<Option<(u32, bool)>>,
    /// The previous output section's run-time and load regions.
    pub previous: Option<(Option<usize>, Option<usize>)>,
}

impl LoadTracking {
    pub fn record(
        &mut self,
        section: usize,
        region: Option<usize>,
        output: &bald_layout_merge_types::OutputSection,
        lld_insert: bool,
    ) {
        if self.last.len() != 1 {
            self.assigned
                .resize(self.assigned.len().max(section + 1), None);
            self.assigned[section] = region;
        }
        if lld_insert && output.size != 0 && output.flags & bald_elf_types::SHF_ALLOC != 0 {
            self.recent.resize(self.last.len(), None);
            self.recent[bald_layout_script_types::region_slot(region)] = Some((
                output.perm(),
                self.previous.is_some_and(|(_, load)| load.is_some()),
            ));
        }
    }
    pub fn new(regions: usize) -> Self {
        Self {
            last: vec![None; regions + 1],
            previous: None,
            assigned: Vec::new(),
            tls_bss_end: 0,
            recent: Vec::new(),
        }
    }
}

/// INSERT's LLD default layout resets an inherited LMA at the next orphan.
pub fn needs_insert_placement(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    loads: &LoadTracking,
    output: &bald_layout_merge_types::OutputSection,
) -> bool {
    let script = inputs.layout.sections;
    !script.regions().is_empty()
        || output
            .script_index()
            .is_some_and(|command| script.command_owns_address(command))
        || inputs.lld
            && loads
                .recent
                .first()
                .copied()
                .flatten()
                .is_some_and(|(_, reset)| reset)
}
/// LLD starts a new virtual page at a default permission/LMA transition,
/// keeping the within-page cursor before applying the section's alignment.
pub fn insert_dot(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    loads: &LoadTracking,
    output: &bald_layout_merge_types::OutputSection,
    region: Option<usize>,
    dot: u64,
) -> Result<u64> {
    let script = inputs.layout.sections;
    if !inputs.lld || script.insert().is_none() {
        return Ok(dot);
    }
    let description = bald_layout_script_types::output_description(script, output);
    if description.is_some_and(|output| output.has_fixed_addr()) {
        return Ok(dot);
    }
    let previous = loads
        .recent
        .get(bald_layout_script_types::region_slot(region))
        .copied()
        .flatten();
    let at = description.is_some_and(|output| output.at.is_some() || output.lma_region.is_some());
    let same_load = description
        .and_then(|output| output.lma_region.as_ref())
        .and_then(|name| {
            script
                .regions()
                .iter()
                .position(|region| region.name.as_bytes() == script.region_of(name.as_bytes()))
        })
        .is_some_and(|index| {
            loads
                .previous
                .is_some_and(|(_, previous)| previous == Some(index))
        });
    if previous.is_some_and(|(perm, reset)| perm != output.perm() || !same_load && (at || reset))
        && !dot.is_multiple_of(inputs.layout.page)
    {
        return dot.checked_add(inputs.layout.page).ok_or_else(|| {
            bald_error::invalid_invocation("INSERT page alignment overflows the address space")
        });
    }
    Ok(dot)
}
