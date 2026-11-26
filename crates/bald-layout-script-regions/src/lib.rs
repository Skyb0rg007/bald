//! Collect MEMORY exhaustion diagnostics through the whole layout walk.
use anyhow::Result;
use bald_script_symbol_types::snapshots::LoadTracking;
use bald_script_symbol_types::snapshots::Region;

#[derive(Default)]
pub struct RegionChecks {
    exhausted: Vec<bool>,
    failures: Vec<String>,
}
impl RegionChecks {
    /// Match GNU's first failing section per region, then report final totals.
    fn check(&mut self, region: &Region, index: usize, section: &[u8]) {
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
        (advances, overlay, lld): (bool, bool, bool),
    ) -> Result<()> {
        if !lld {
            check_start(region, address, section)?;
        }
        if advances {
            let floor = if overlay { region.cursor } else { 0 };
            let base = if lld && !overlay { region.cursor.max(address) } else { address };
            region.cursor = base.saturating_add(size).max(floor);
        } else if !lld {
            region.cursor = region.cursor.max(address);
        }
        self.check(region, index, section);
        Ok(())
    }
    /// GNU noinhibit-exec preserves an overflowing image for inspection.
    pub fn finish_in(self, regions: &[Region], defer: bool, script: &bald_script_sections::Sections) -> Result<()> {
        match self.finish(regions, defer) {
            Err(error) if script.noinhibit_exec && !script.lld => {
                script.lazy_warnings.push_once(error.to_string());
                Ok(())
            }
            result => result,
        }
    }
    pub fn assigned(
        &mut self,
        regions: &mut [Region],
        index: Option<usize>,
        output: &bald_layout_merge_types::OutputSection,
        lld: bool,
        overlay: bool,
    ) -> Result<()> {
        use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHT_NOBITS};
        if let Some(index) = index.filter(|_| lld || output.flags & SHF_ALLOC != 0 || output.allocated_script_inputs())
        {
            self.place(
                &mut regions[index],
                index,
                &output.name,
                (output.addr, output.size),
                (lld || !(output.flags & SHF_TLS != 0 && output.sh_type == SHT_NOBITS), overlay, lld),
            )?;
        }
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
        Err(bald_error::invalid_invocation(format!("linker script: {}", self.failures.join("\n"))))
    }
}
/// An address below the region is invalid even if its end would fit.
fn check_start(region: &Region, address: u64, section: &[u8]) -> Result<()> {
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

/// Partial LLD keeps MEMORY expressions but ignores placement memberships.
pub fn declared_in(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    regions: &[Region],
    output: &bald_script_sections::OutputSection,
) -> Result<Option<usize>> {
    if inputs.relocatable && inputs.lld {
        return Ok(None);
    }
    bald_layout_script_state::declared_region(inputs.layout.sections, regions, output)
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
fn orphan_region(
    script: &bald_script_sections::Sections,
    regions: &[Region],
    anchor: Option<i64>,
    (current, implicit): (Option<usize>, Option<usize>),
) -> Result<Option<usize>> {
    let Some(anchor) = anchor else {
        return Ok(if script.lld && script.insert().is_some() { current.or(implicit) } else { implicit.or(current) });
    };
    let Ok(anchor) = usize::try_from(anchor) else {
        return Ok(implicit);
    };
    let declared = script.commands()[..=anchor.min(script.commands().len() - 1)].iter().enumerate().rev().find_map(
        |(index, command)| match command {
            bald_script_sections::Command::Output(output)
                if !script.dropped(index)
                    && (!script.lld
                        || output
                            .region
                            .as_ref()
                            .is_none_or(|name| regions.iter().any(|r| r.name == script.region_of(name)))) =>
            {
                Some(output)
            }
            bald_script_sections::Command::Assign(_)
            | bald_script_sections::Command::Output(_)
            | bald_script_sections::Command::Discard(_)
            | bald_script_sections::Command::Assert(..) => None,
        },
    );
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
        && (!regions.is_empty() || !inputs.lld && inputs.layout.sections.lazy_warnings.read_undeclared_region())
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
        .map(|r| format!("region `{}` overflowed by {} bytes", r.name, r.used - r.length))
        .collect();
    if !failures.is_empty() {
        return Err(bald_error::invalid_invocation(format!("linker script: {}", failures.join("\n"))));
    }
    Ok(())
}

/// INSERT's LLD default layout resets an inherited LMA at the next orphan.
pub fn replay(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    (outputs, section): (&[bald_layout_merge_types::OutputSection], usize),
    (loads, dot): (&LoadTracking, &mut u64),
) -> Result<bool> {
    if let Some(command) = outputs[section].script_index() {
        *dot = insert_entry(inputs, outputs, command, *dot)?;
    }
    if trailing_insert_dot(inputs, outputs, section) {
        *dot = resume_default(inputs, outputs, section, *dot)?;
        return Ok(true);
    }
    let output = &outputs[section];
    let script = inputs.layout.sections;
    Ok(!script.regions().is_empty()
        || inputs.lld && script.insert().is_some() && output.is_nobits() && output.flags & bald_elf_types::SHF_TLS != 0
        || !inputs.lld
            && !inputs.injected_tails.is_empty()
            && output.name.as_ref() == b".bss"
            && output.script_index().is_none()
        || text_prefix(inputs, output)
        || !inputs.injected_tails.is_empty()
            && output.addr < *dot
            && !(output.is_nobits() && output.flags & bald_elf_types::SHF_TLS != 0)
        || output.script_index().is_some_and(|command| {
            script.command_owns_address(command)
                || bald_script_inserts::dot_owns_address(script, command)
                || !inputs.injected_tails.is_empty() && bald_script_inserts::relative_address(script, command)
        })
        || inputs.lld && loads.recent.first().copied().flatten().is_some_and(|(_, reset)| reset))
}

/// LLD starts a new virtual page at a default permission/LMA transition,
/// keeping the within-page cursor before applying the section's alignment.
pub fn insert_dot(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    loads: &LoadTracking,
    (outputs, section): (&[bald_layout_merge_types::OutputSection], usize),
    region: Option<usize>,
    dot: u64,
) -> Result<u64> {
    let script = inputs.layout.sections;
    if !inputs.lld || script.insert().is_none() {
        return Ok(dot);
    }
    let output = &outputs[section];
    let description = bald_layout_script_types::output_description(script, output);
    if description.is_some_and(|output| output.has_fixed_addr()) {
        return Ok(dot);
    }
    let previous = loads.recent.get(bald_layout_script_types::region_slot(region)).copied().flatten();
    let at = description.is_some_and(|output| output.at.is_some() || output.lma_region.is_some());
    let same_load = description
        .and_then(|output| output.lma_region.as_ref())
        .and_then(|name| {
            script.regions().iter().position(|region| region.name.as_bytes() == script.region_of(name.as_bytes()))
        })
        .is_some_and(|index| loads.previous.is_some_and(|(_, previous)| previous == Some(index)));
    let relro = inputs.layout.segments.lld.and_then(|segments| segments.relro);
    if previous.is_some_and(|(previous, reset)| {
        let previous = &outputs[previous as usize];
        inputs.layout.segments.lld.map_or_else(
            || previous.perm() != output.perm(),
            |policy| policy.breaks(previous.perm_for(true), output.perm_for(true)),
        ) || !same_load && (at || reset)
            || !(output.is_nobits() && output.flags & bald_elf_types::SHF_TLS != 0)
                && relro.is_some_and(|now| {
                    bald_layout_builtin_segments::in_relro_for(previous, now, true)
                        != bald_layout_builtin_segments::in_relro_for(output, now, true)
                })
    }) && !dot.is_multiple_of(inputs.layout.page)
    {
        return dot
            .checked_add(inputs.layout.page)
            .ok_or_else(|| bald_error::invalid_invocation("INSERT page alignment overflows the address space"));
    }
    Ok(dot)
}

/// Resolve an orphan using its pass anchor and current region cursor.
pub fn orphan_in(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    regions: &[Region],
    (section, current, implicit): (usize, Option<usize>, Option<usize>),
) -> Result<Option<usize>> {
    if inputs.relocatable && inputs.lld {
        return Ok(None);
    }
    orphan_region(inputs.layout.sections, regions, inputs.anchors.get(section).copied(), (current, implicit))
}

/// The region of an orphan `--section-start` places: none for GNU; LLD's
/// continues the previous region, wherever it starts.
pub fn started_orphan_in(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    regions: &[Region],
    placement: (usize, Option<usize>, Option<usize>),
) -> Result<Option<usize>> {
    if inputs.lld { orphan_in(inputs, regions, placement) } else { Ok(None) }
}

/// Bind a script dot using the same empty-output policy as region placement.
fn bind_dot(
    dots: &mut bald_script_symbol_types::offsets::DotSections,
    inputs: &bald_layout_script_state::PassInputs<'_>,
    outputs: &[bald_layout_merge_types::OutputSection],
    name: &[u8],
    context: Option<&bald_script_env::SectionRef>,
) -> bald_script_expr::eval::SymbolSection {
    dots.bind(
        name,
        context,
        outputs,
        |index| inputs.stripped_empty_section(index, &outputs[index]),
        |index, previous| inputs.empty_predecessor(index, outputs, previous),
    )
}

/// Capture assignment provenance after the frontend's stripped-output policy.
#[inline]
pub fn bind_value(
    dots: &mut bald_script_symbol_types::offsets::DotSections,
    inputs: &bald_layout_script_state::PassInputs<'_>,
    outputs: &[bald_layout_merge_types::OutputSection],
    placed: &[bool],
    name: &[u8],
    section: bald_script_expr::eval::SymbolSection,
    context: Option<&bald_script_env::SectionRef>,
) -> bald_script_expr::eval::SymbolSection {
    use bald_script_expr::eval::SymbolSection;
    match (inputs.stripped_reference(&section, outputs), section) {
        (Some(index), _) => {
            dots.finals.remove(name);
            let owner = bind_dot(dots, inputs, outputs, name, Some(&bald_script_env::SectionRef::Output(index as u32)));
            // Keep the measured base while pending names await a surviving owner.
            // Otherwise GNU reads this address as a body-relative scalar in aliases.
            if !inputs.lld && owner == SymbolSection::Dot {
                bald_script_symbol_types::offsets::dot_in(index)
            } else {
                owner
            }
        }
        (None, SymbolSection::Dot) => {
            let owner = bind_dot(dots, inputs, outputs, name, context);
            dots.defer = !inputs.lld;
            if !dots.defer {
                return owner;
            }
            // GNU evaluates the script with this value absolute; the owner
            // is the symbol table's (`ldexp_finalize_syms`).
            dots.finals.insert(name.to_vec(), owner);
            SymbolSection::Dot
        }
        (None, section) => {
            dots.finals.remove(name);
            bald_script_symbol_types::offsets::capture(section, outputs, placed, inputs.relocatable && inputs.lld)
        }
    }
}

/// Enter GNU's default alignment statements before an INSERT's leading commands.
pub fn insert_entry(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    outputs: &[bald_layout_merge_types::OutputSection],
    command: usize,
    dot: u64,
) -> Result<u64> {
    let script = inputs.layout.sections;
    if inputs.lld
        || inputs.layout.headerless
        || !matches!(inputs.layout.segments.paging, bald_layout_placement::Paging::Demand)
    {
        return Ok(dot);
    }
    let Some((insert, range)) = script.insert_groups().find(|(_, range)| range.start == command) else {
        return Ok(dot);
    };
    let data_anchor = matches!(
        insert.section.as_bytes(),
        b".tdata"
            | b".tbss"
            | b".preinit_array"
            | b".init_array"
            | b".fini_array"
            | b".ctors"
            | b".dtors"
            | b".jcr"
            | b".data.rel.ro"
            | b".dynamic"
            | b".got"
            | b".got.plt"
            | b".data"
            | b".data1"
    );
    if insert.after && !data_anchor && !matches!(insert.section.as_bytes(), b".rodata" | b".eh_frame") {
        return Ok(dot);
    }
    let order = inputs.layout.order;
    let Some(position) = order.iter().position(|id| outputs[*id].script_index().is_some_and(|ci| range.contains(&ci)))
    else {
        return Ok(dot);
    };
    let previous = order[..position].iter().rev().map(|id| &outputs[*id]).find(|s| {
        s.size != 0
            && s.flags & bald_elf_types::SHF_ALLOC != 0
            && !(s.is_nobits() && s.flags & bald_elf_types::SHF_TLS != 0)
    });
    let address = previous.map_or(inputs.layout.base + inputs.headers_size, |s| s.addr + s.size);

    let transition = match insert.section.as_bytes() {
        b".text" => previous.is_none_or(|s| s.flags & bald_elf_types::SHF_EXECINSTR == 0),
        b".rodata" if !insert.after => false,
        b".rodata" | b".eh_frame" => {
            inputs.layout.segments.separate_code
                && previous.is_some_and(|s| s.flags & bald_elf_types::SHF_EXECINSTR != 0)
        }
        _ if data_anchor => previous.is_none_or(|s| s.flags & bald_elf_types::SHF_WRITE == 0),
        _ => false,
    };
    if !transition {
        return Ok(dot);
    }
    let page = inputs.layout.page;
    let offset = if data_anchor && previous.is_some_and(|s| s.flags & bald_elf_types::SHF_EXECINSTR == 0) {
        address & (page - 1)
    } else {
        0
    };
    address
        .checked_add(page - 1)
        .map(|value| value & !(page - 1))
        .and_then(|value| value.checked_add(offset))
        .ok_or_else(|| bald_error::invalid_invocation("INSERT default alignment overflows the address space"))
}

/// Replayed GNU INSERT statements may advance the next builtin description.
fn resume_default(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    outputs: &[bald_layout_merge_types::OutputSection],
    section: usize,
    dot: u64,
) -> Result<u64> {
    let output = &outputs[section];
    if text_prefix(inputs, output) {
        return Ok(dot);
    }
    if trailing_insert_dot(inputs, outputs, section) {
        let order = inputs.layout.order;
        let position = order.iter().position(|id| id.index() == section).unwrap();
        let previous = order[..position]
            .iter()
            .rev()
            .map(|id| &outputs[*id])
            .find(|s| s.size != 0 && s.flags & bald_elf_types::SHF_ALLOC != 0)
            .unwrap();
        let page = inputs.layout.page;
        if output.flags & bald_elf_types::SHF_WRITE != 0
            && previous.flags & bald_elf_types::SHF_WRITE == 0
            && output.addr / page > previous.addr / page
        {
            return dot
                .checked_add(page - 1)
                .map(|v| v & !(page - 1))
                .and_then(|v| v.checked_add(dot & (page - 1)))
                .ok_or_else(|| bald_error::invalid_invocation("INSERT default alignment overflows the address space"));
        }
        return Ok(dot);
    }
    Ok(output.addr)
}

/// Transfer a group's final dot statement to the following builtin output.
fn trailing_insert_dot(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    outputs: &[bald_layout_merge_types::OutputSection],
    section: usize,
) -> bool {
    let script = inputs.layout.sections;
    if inputs.lld || inputs.injected_tails.is_empty() || outputs[section].script_index().is_some() {
        return false;
    }
    let order = inputs.layout.order;
    let Some(position) = order.iter().position(|id| id.index() == section) else {
        return false;
    };
    let Some(previous) = order[..position]
        .iter()
        .rev()
        .find(|id| {
            outputs[**id].flags & bald_elf_types::SHF_ALLOC != 0
                && (outputs[**id].size != 0
                    || bald_layout_insert_contract::aligned_empty_cursor(script, &outputs[**id]))
        })
        .map(|id| &outputs[*id])
    else {
        return false;
    };
    let Some(command) = previous.script_index() else {
        return false;
    };
    bald_layout_insert_contract::aligned_empty_cursor(script, previous)
        || script.insert_groups().any(|(_, range)| {
            range.contains(&command)
                && script.commands()[command + 1..range.end]
                    .iter()
                    .any(|c| matches!(c, bald_script_sections::Command::Assign(a) if a.is_dot()))
        })
}

fn text_prefix(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    output: &bald_layout_merge_types::OutputSection,
) -> bool {
    !inputs.lld
        && !inputs.injected_tails.is_empty()
        && output.name.as_ref() == b".text"
        && inputs
            .layout
            .sections
            .insert_groups()
            .any(|(insert, _)| !insert.after && insert.section.as_bytes() == b".text")
}

/// GNU advances a load-region cursor only for addresses within that region.
fn contains_address(region: &Region, address: u64) -> bool {
    (region.origin..region.origin.saturating_add(region.length)).contains(&address)
}

/// An explicit MEMORY membership resets an overlay delta on a region change;
/// unqualified descriptions keep the preceding overlay's load offset.
pub fn load_history(
    loads: &bald_script_symbol_types::snapshots::LoadTracking,
    overlay: &bald_script_symbol_types::snapshots::Overlay,
    (vma, lma, declared): (Option<usize>, Option<usize>, Option<usize>),
    (lld, in_overlay): (bool, bool),
    permissions: u32,
) -> Option<(u64, u64)> {
    let delta = lld
        && overlay.group.is_some()
        && !overlay.interrupted
        && overlay.explicit_lma
        && !in_overlay
        && lma.is_none()
        && loads.previous.is_some_and(|(region, _)| region == declared);
    let region = if delta { loads.previous.and_then(|(vma, _)| vma) } else { vma };
    loads.last[bald_layout_script_types::region_slot(region)].filter(|_| {
        delta
            || !lld
            || loads.previous == Some((vma, lma)) && (lma.is_none() || loads.previous_permissions == Some(permissions))
    })
}
/// LLD spends the load region independently of an inherited LMA offset.
fn load_cursor(
    section: &bald_layout_merge_types::OutputSection,
    output: Option<&bald_script_sections::OutputSection>,
    region: &bald_script_symbol_types::snapshots::Region,
    (shared, lld): (bool, bool),
    (padding, lma): (u64, u64),
    advances: bool,
) -> u64 {
    let start = if lld && !shared {
        let padding = if output.is_some_and(|o| o.addr.is_some()) { 0 } else { padding };
        bald_arithmetic::align_up_pow2(region.cursor.saturating_add(padding), section.align.max(1))
    } else {
        lma
    };
    start.saturating_add(if advances { section.size } else { 0 })
}

/// Spend an eligible load region, independently of the section's physical address.
pub fn advance_load_region(
    regions: &mut [Region],
    checks: &mut RegionChecks,
    outsec: &bald_layout_merge_types::OutputSection,
    output: Option<&bald_script_sections::OutputSection>,
    (vma_region, lma_region): (Option<usize>, Option<usize>),
    (lld, allocated): (bool, bool),
    (padding, lma): (u64, u64),
) {
    let size = outsec.size;
    if let Some(index) = lma_region
        && size != 0
        && (allocated || lld || output.is_some_and(|o| o.align_with_input))
        && (lld || output.is_some_and(|o| o.lma_region.is_some()) || contains_address(&regions[index], lma))
        && (!outsec.is_nobits() || lld || output.is_some_and(|o| o.align_with_input))
    {
        let shared = lld && lma_region == vma_region;
        let advances = !shared && (lld || !(outsec.flags & bald_elf_types::SHF_TLS != 0 && outsec.is_nobits()));
        regions[index].cursor =
            load_cursor(outsec, output, &regions[index], (vma_region == lma_region, lld), (padding, lma), advances);
        checks.check(&regions[index], index, &outsec.name);
    }
}

/// Diagnose an allocated address extent before spending MEMORY cursors.
pub fn validate_extent(section: &bald_layout_merge_types::OutputSection) -> anyhow::Result<()> {
    let (address, size) = (section.addr, section.size);
    if !(section.flags & bald_elf_types::SHF_TLS != 0 && section.is_nobits()) && address.checked_add(size).is_none() {
        return Err(bald_error::invalid_invocation(format!(
            "linker script: cannot move location counter backwards: section `{}' at {address:#x} of size {size:#x} runs past the end of the address space",
            String::from_utf8_lossy(&section.name)
        )));
    }
    Ok(())
}

pub fn absent_region(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    regions: &[Region],
    output: &bald_script_sections::OutputSection,
) -> Result<Option<usize>> {
    if inputs.lld { Ok(None) } else { declared_in(inputs, regions, output) }
}

/// The explicit load cursor of an otherwise removed output description.
pub fn absent_load(
    output: &bald_script_sections::OutputSection,
    regions: &[Region],
    (at, align): (Option<u64>, u64),
    script: &bald_script_sections::Sections,
    loads: &mut bald_script_symbol_types::snapshots::LoadTracking,
    region: Option<usize>,
    in_overlay: bool,
) -> anyhow::Result<Option<u64>> {
    let (_, inherited) =
        load_region(Some(output), script, regions, loads.previous, (region, region), (true, in_overlay))?;
    if !script.lld {
        loads.previous = Some((region, inherited));
    }
    Ok(at
        .or_else(|| {
            output.lma_region.as_deref().and_then(|name| {
                regions.iter().find(|r| r.name == name).map(|r| bald_arithmetic::align_up_pow2(r.cursor, align.max(1)))
            })
        })
        .or_else(|| inherited.map(|index| bald_arithmetic::align_up_pow2(regions[index].cursor, align.max(1)))))
}

/// GNU propagates AT> only through an explicitly declared VMA region.
pub fn load_region(
    output: Option<&bald_script_sections::OutputSection>,
    script: &bald_script_sections::Sections,
    regions: &[bald_script_symbol_types::snapshots::Region],
    previous: Option<(Option<usize>, Option<usize>)>,
    (declared, vma): (Option<usize>, Option<usize>),
    (_allocated, in_overlay): (bool, bool),
) -> anyhow::Result<(Option<usize>, Option<usize>)> {
    let effective = vma;
    let load = {
        match output.and_then(|o| o.lma_region.as_deref()) {
            Some(name) => Some(bald_layout_script_state::region_index(script, regions, name)?),
            None if !in_overlay && output.is_none_or(|o| o.at.is_none() && o.addr.is_none()) => previous
                .filter(|&(region, _)| !script.lld && declared.is_some() && region == declared)
                .and_then(|(_, load)| load),
            None => None,
        }
    };
    Ok((effective, load))
}
