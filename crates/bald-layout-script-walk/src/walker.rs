use std::cell::{Cell, RefCell};

use anyhow::{Context, Result};
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS};
use bald_layout_bin_script::power_of_two;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_output::region_fits;
use bald_layout_script_state::{
    DotSections, EmptySections, Event, LayoutEnv, LoadTracking, Overlay, PassInputs, PassResult,
    Region, RelroBounds, Replayed, evaluate_memory_regions, region_index, region_slot,
};
use bald_layout_script_types::{MemoryRegionUsage, ReplayOut, ScriptItem};
use bald_script_expr::eval::{SymbolSection, eval_in_section};
use bald_script_expr::{Assign, AssignId, Expr, SectionRef};
use bald_script_sections::{Command, SecCommand};
use rustc_hash::FxHashMap;

use bald_layout_script_order::events::events;

type BodyAssignment<'a> = (Option<Vec<u8>>, &'a Expr);

/// `.tbss` occupies no address space in the image, so it does not advance `.`.
fn is_tbss(section: &OutputSection) -> bool {
    section.flags & SHF_TLS != 0 && section.sh_type == SHT_NOBITS
}

pub struct Walker<'pass, 'script, 'out, 'link> {
    outsecs: &'out mut [OutputSection],
    placements: &'out mut [&'link mut [Placement]],
    inputs: &'pass PassInputs<'script>,
    body_assignments: FxHashMap<AssignId, BodyAssignment<'script>>,
    symbols: FxHashMap<Vec<u8>, u64>,
    symbol_sections: FxHashMap<Vec<u8>, SymbolSection>,
    dot_sections: DotSections,
    /// (linker-made section, the section it lies in, offset in it).
    absorbed: Vec<(OutputSectionId, usize, u64)>,
    replay: Vec<ReplayOut>,
    local_dots: FxHashMap<AssignId, u64>,
    commons_base: Option<(OutputSectionId, u64)>,
    relro_end: Cell<Option<(u64, u64)>>,
    data_segment: Cell<Option<u64>>,
    placed: Vec<bool>,
    regions: Vec<Region>,
    assertion_failures: RefCell<Vec<String>>,
    dot: u64,
    section_resume: Option<u64>,
    loads: LoadTracking,
    current_region: Option<usize>,
    overlay: Overlay,
    empty: EmptySections,
}

impl<'pass, 'script, 'out, 'link> Walker<'pass, 'script, 'out, 'link> {
    pub fn new(
        outsecs: &'out mut [OutputSection],
        placements: &'out mut [&'link mut [Placement]],
        inputs: &'pass PassInputs<'script>,
    ) -> Result<Self> {
        bald_layout_script_state::validate(outsecs, placements, inputs)?;
        let sections = inputs.layout.sections;
        let mut body_assignments = FxHashMap::default();
        for body in sections
            .commands
            .iter()
            .filter_map(|command| match command {
                Command::Output(output) => Some(&output.body),
                _ => None,
            })
        {
            for command in body {
                let SecCommand::Assign(assignment) = command else {
                    continue;
                };
                if assignment.provide
                    && !inputs
                        .layout
                        .provided_symbols
                        .contains(assignment.name.as_bytes())
                {
                    continue;
                }
                let value = (
                    (!assignment.is_dot()).then(|| assignment.name.clone().into_bytes()),
                    &assignment.expr,
                );
                if body_assignments.insert(assignment.id, value).is_some() {
                    return Err(bald_error::internal(format!(
                        "internal error: script assignment ID {:?} occurs twice",
                        assignment.id
                    )));
                }
            }
        }
        let regions = evaluate_memory_regions(sections, inputs.layout.page)?;
        Ok(Self {
            loads: LoadTracking {
                last: vec![None; regions.len() + 1],
                previous: None,
            },
            regions,
            body_assignments,
            symbols: FxHashMap::default(),
            symbol_sections: FxHashMap::default(),
            dot_sections: DotSections::default(),
            section_resume: None,
            absorbed: Vec::new(),
            replay: Vec::new(),
            local_dots: FxHashMap::default(),
            commons_base: None,
            relro_end: Cell::new(None),
            data_segment: Cell::new(None),
            placed: vec![false; outsecs.len()],
            assertion_failures: RefCell::new(Vec::new()),
            // A script's location counter starts at 0, as ld's does; only an
            // INSERT script, read against the built-in layout, starts where
            // that layout does.
            dot: if inputs.assign_addresses {
                0
            } else {
                inputs.layout.base
            },
            current_region: None,
            overlay: Overlay::default(),
            empty: EmptySections {
                made: inputs.layout.always_made,
                listed: FxHashMap::default(),
            },
            outsecs,
            placements,
            inputs,
        })
    }

    pub fn run(mut self) -> Result<PassResult> {
        let events = events(
            self.inputs.layout.sections,
            self.inputs.layout.order,
            self.outsecs,
            self.inputs.anchors,
        );
        for event in events {
            self.handle_event(event)?;
        }
        self.finish()
    }

    fn handle_event(&mut self, event: Event) -> Result<()> {
        match event {
            Event::Command(index) => {
                if self.section_resume.is_some() {
                    match &self.inputs.layout.sections.commands[index] {
                        // Even an unused PROVIDE commits the counter after a
                        // nonallocated body. A bare output description resumes
                        // the counter from before that body instead.
                        Command::Assign(_) | Command::Assert(_, _) => self.section_resume = None,
                        Command::Output(_) => {
                            if let Some(resume) = self.section_resume.take() {
                                self.dot = resume;
                            }
                        }
                        Command::Discard(_) => {}
                    }
                }
                self.handle_command(index)
            }
            Event::Section(index, command) => {
                if let Some(resume) = self.section_resume.take() {
                    self.dot = resume;
                }
                let before = self.dot;
                if !self.inputs.assign_addresses && self.outsecs[index].flags & SHF_ALLOC != 0 {
                    self.read_placed_section(index)?;
                } else {
                    self.place_section(index, command)?;
                }
                if self.outsecs[index].flags & SHF_ALLOC == 0 {
                    self.section_resume = Some(before);
                }
                self.note_section(index);
                Ok(())
            }
        }
    }

    fn handle_command(&mut self, index: usize) -> Result<()> {
        if self.inputs.layout.sections.dropped(index) {
            return Ok(());
        }
        match &self.inputs.layout.sections.commands[index] {
            Command::Assign(assignment) => {
                if self.unused_provide(assignment) {
                    return Ok(());
                }
                if assignment.is_dot() {
                    self.dot_sections.prefer_next = true;
                } else if assignment.name.trim_start_matches('_') == "end" {
                    self.dot_sections.found_end = true;
                }
                let result = self
                    .eval_in(&assignment.expr, self.dot, None)
                    .with_context(|| format!("the assignment to `{}`", assignment.name))?;
                if assignment.is_dot() {
                    self.dot = result.0;
                } else {
                    self.define(&assignment.name, result, None);
                }
            }
            Command::Assert(expression, message) => {
                if self.eval(expression, self.dot)? == 0 {
                    self.assertion_failures.borrow_mut().push(message.clone());
                }
            }
            Command::Output(output) => {
                let before = self.dot;
                // Nothing went in it: ld drops it without moving `.`, but
                // it has the address it would have had.
                let mut body_dot = self.dot;
                let address = output
                    .addr
                    .as_ref()
                    .map_or(Ok(self.dot), |address| self.eval(address, self.dot));
                let align = output
                    .align
                    .as_ref()
                    .map_or(Ok(1), |align| self.eval(align, self.dot).map(power_of_two));
                if let (Ok(address), Ok(align)) = (address, align) {
                    let place = (align_up(address, align), align);
                    (self.empty.listed).insert(output.name.clone().into_bytes(), place);
                    body_dot = place.0;
                }
                for command in &output.body {
                    if let SecCommand::Assign(assignment) = command
                        && !assignment.is_dot()
                        && !self.unused_provide(assignment)
                    {
                        let result = self.eval_in(
                            &assignment.expr,
                            body_dot,
                            Some(&SectionRef::Name(output.name.clone())),
                        )?;
                        self.define(
                            &assignment.name,
                            result,
                            Some(&SectionRef::Name(output.name.clone())),
                        );
                    }
                }
                self.dot = body_dot;
                self.section_resume = Some(before);
            }
            Command::Discard(_) => {}
        }
        Ok(())
    }

    /// An unused PROVIDE is never evaluated.
    fn unused_provide(&self, assignment: &Assign) -> bool {
        assignment.provide
            && !self
                .inputs
                .layout
                .provided_symbols
                .contains(assignment.name.as_bytes())
    }

    fn read_placed_section(&mut self, section: usize) -> Result<()> {
        let commands = &self.inputs.layout.sections.commands;
        if let Some(Command::Output(output)) = self.outsecs[section]
            .script_index()
            .and_then(|command| commands.get(command))
            && (output.has_fixed_addr()
                || output.region.is_some()
                || output.lma_region.is_some()
                || output.at.is_some())
        {
            return Err(bald_error::invalid_invocation(format!(
                "linker script: {} asks for an address of its own, which an INSERT script cannot give it — the sections around it are placed by the ordinary layout",
                output.name
            )));
        }
        let (address, size) = (self.outsecs[section].addr, self.outsecs[section].size);
        self.dot = address;
        self.placed[section] = true;
        self.write_body_symbols(section, self.outsecs[section].script_index())?;
        if !is_tbss(&self.outsecs[section]) {
            self.dot = address + size;
        }
        Ok(())
    }

    fn place_section(&mut self, section: usize, command: Option<usize>) -> Result<()> {
        let before = self.dot;
        let (declared_align, vma_region, padding) = self.place_vma(section, command)?;
        self.replay_body(section)?;
        self.write_body_symbols(section, command)?;
        self.place_lma(section, command, declared_align, vma_region, padding)?;
        // ld moves a region's cursor past allocated sections only. A section
        // holding nothing but assignments that added no bytes is not
        // allocated, and one holding nothing but empty inputs is dropped:
        // either way the next section starts where this one began, however
        // this one was aligned. Empty inputs beside an assignment keep it.
        let plan = self
            .inputs
            .plans
            .iter()
            .find(|p| p.out_sec.index() == section);
        let input = |item: &ScriptItem| matches!(item, ScriptItem::Input { .. });
        if vma_region.is_none()
            && self.outsecs[section].size == 0
            && plan.is_some_and(|p| {
                p.items.iter().all(ScriptItem::assignment_only) || p.items.iter().all(input)
            })
        {
            self.section_resume = Some(before);
        }
        Ok(())
    }

    /// Give the section its address: returns the alignment its description
    /// declares, its run-time region, and the padding that aligning it added.
    fn place_vma(
        &mut self,
        section: usize,
        command: Option<usize>,
    ) -> Result<(u64, Option<usize>, u64)> {
        let script = self.inputs.layout.sections;
        let mut align = self.outsecs[section].align.max(1);
        let mut declared_align = 1;
        let vma_region;
        // `-Ttext=` and `--section-start` replace the description's address,
        // as ld's address statements do, and place an orphan too.
        let start = self.outsecs[section]
            .script_name_primary
            .then(|| script.overrides().section(&self.outsecs[section].name))
            .flatten();
        if let Some(Command::Output(output)) = command.and_then(|index| script.commands.get(index))
        {
            let fixed_address = output.has_fixed_addr() || start.is_some();
            let explicit_region = output
                .region
                .as_deref()
                .map(|name| region_index(script, &self.regions, name))
                .transpose()?;
            let implicit_region = if explicit_region.is_none() && !fixed_address {
                self.implicit_region(section)?
            } else {
                None
            };
            // ld gives a section with no region of its own the default one
            // (unless region attributes match it), and that is an error once
            // MEMORY declared any.
            if explicit_region.is_none()
                && implicit_region.is_none()
                && !fixed_address
                && !(output.overlay.is_some() && self.overlay.group == output.overlay)
                && self.needs_region(section)
            {
                self.no_implicit_region(section)?;
            }
            if let Some(start) = start {
                self.dot = start;
                vma_region = explicit_region;
            } else if let Some(address) = output.addr.as_ref().filter(|_| fixed_address) {
                self.dot = self.eval(address, self.dot)?;
                vma_region = explicit_region;
            } else if output.overlay.is_some() && self.overlay.group == output.overlay {
                self.dot = self.overlay.vma;
                vma_region = None;
            } else if let Some(index) = explicit_region.or(implicit_region) {
                self.dot = self.regions[index].cursor;
                vma_region = Some(index);
            } else {
                vma_region = None;
            }
            // `.name ALIGN(n) :` is an alignment relative to the selected
            // region's cursor, not a fixed address that bypasses MEMORY.
            if !fixed_address && let Some(address) = &output.addr {
                self.dot = self.eval(address, self.dot)?;
            }
            // ld's section alignment is the `: ALIGN(n)` after the colon; a
            // `.name ALIGN(n) :` is an address, evaluated above.
            if let Some(expression) = &output.align {
                declared_align = power_of_two(self.eval(expression, self.dot)?);
            }
            align = align.max(declared_align);
            self.outsecs[section].align = align;
        } else if let Some(start) = start {
            self.dot = start;
            vma_region = None;
        } else if self.inputs.relocatable {
            // ld puts a `-r` link's orphans at address 0.
            self.dot = 0;
            vma_region = None;
        } else {
            // An orphan takes the region the section it follows declared, as
            // in ld; with none (or none to follow), the attributes choose.
            let region = match self.orphan_region(section)? {
                Some(region) => Some(region),
                None => self.implicit_region(section)?,
            };
            if region.is_none() && self.needs_region(section) {
                self.no_implicit_region(section)?;
            }
            vma_region = region;
            if let Some(index) = vma_region {
                self.dot = self.regions[index].cursor;
            }
        }
        // ld does not align a section whose address an expression gives —
        // `.data 0x3001 :` or `.data ALIGN(4) :` — beyond a `: ALIGN(n)`
        // after the colon; its contents align against the address instead.
        if let Some(Command::Output(output)) = command.and_then(|index| script.commands.get(index))
            && (output.addr.is_some() || start.is_some())
        {
            align = match &output.align {
                Some(expression) => power_of_two(self.eval(expression, self.dot)?),
                None => 1,
            };
        } else if start.is_some() {
            align = 1;
        }
        let unaligned = self.dot;
        self.dot = align_up(self.dot, align);
        self.outsecs[section].addr = self.dot;
        self.placed[section] = true;
        Ok((declared_align, vma_region, self.dot - unaligned))
    }

    /// Whether a section placed in no region is ld's "no memory region
    /// specified for loadable section" error: MEMORY declared regions, and
    /// the section is loadable and survives being empty.
    fn needs_region(&self, section: usize) -> bool {
        let output = &self.outsecs[section];
        let kept = output.size != 0
            || bald_layout_script_types::output_description(self.inputs.layout.sections, output)
                .is_some_and(|d| d.body.iter().any(|c| !matches!(c, SecCommand::Input(_))));
        !self.inputs.relocatable
            && !self.regions.is_empty()
            && output.flags & SHF_ALLOC != 0
            && !is_tbss(output)
            && kept
    }

    /// The region an orphan inherits: the one declared by the script's
    /// section it was placed after (see `order_keys`), if any.
    fn orphan_region(&self, section: usize) -> Result<Option<usize>> {
        let script = self.inputs.layout.sections;
        let Some(&anchor) = self.inputs.anchors.get(section) else {
            return Ok(self.current_region);
        };
        let Ok(anchor) = usize::try_from(anchor) else {
            return Ok(None);
        };
        let declared = script.commands[..=anchor.min(script.commands.len() - 1)]
            .iter()
            .enumerate()
            .rev()
            .find_map(|(index, command)| match command {
                Command::Output(output) if !script.dropped(index) => Some(output.region.as_deref()),
                _ => None,
            })
            .flatten();
        declared
            .map(|name| region_index(script, &self.regions, name))
            .transpose()
    }

    fn implicit_region(&self, section: usize) -> Result<Option<usize>> {
        let output = &self.outsecs[section];
        if output.flags & SHF_ALLOC == 0
            && !self
                .inputs
                .plans
                .iter()
                .any(|p| p.out_sec.index() == section && p.memory_eligible)
        {
            return Ok(None);
        }
        let Some(name) = self.inputs.layout.sections.implicit_region(
            output.flags & SHF_WRITE != 0,
            output.flags & SHF_ALLOC != 0,
            output.flags & SHF_EXECINSTR != 0,
            output.sh_type != SHT_NOBITS,
        ) else {
            return Ok(None);
        };
        region_index(self.inputs.layout.sections, &self.regions, name).map(Some)
    }

    fn no_implicit_region(&self, section: usize) -> Result<()> {
        Err(bald_error::invalid_invocation(format!(
            "linker script: no memory region specified for loadable section `{}`",
            String::from_utf8_lossy(&self.outsecs[section].name)
        )))
    }

    fn replay_body(&mut self, section: usize) -> Result<()> {
        let Some(plan) = self.inputs.plans.iter().find(|plan| {
            plan.out_sec.index() == section
                && (self.inputs.assign_addresses || plan.address_sensitive)
        }) else {
            return Ok(());
        };
        let section_address = self.outsecs[section].addr;
        let mut eval_error = None;
        let mut body_symbols = FxHashMap::default();
        let body_assignments = &self.body_assignments;
        let symbols = &self.symbols;
        let symbol_sections = &self.symbol_sections;
        let section_name = SectionRef::Output(section as u32);
        let assertion_failures = &self.assertion_failures;
        let outsecs = &*self.outsecs;
        let placed = &self.placed;
        let regions = &self.regions;
        let inputs = self.inputs;
        let relro_end = &self.relro_end;
        let data_segment = &self.data_segment;
        let empty = &self.empty;
        let output;
        {
            let mut set_dot = |id: AssignId, dot: u64| -> Option<u64> {
                let (name, expression) = body_assignments.get(&id)?;
                let environment = LayoutEnv {
                    sc: inputs.layout.sections,
                    dot,
                    syms: symbols,
                    sym_sections: symbol_sections,
                    previous: inputs.previous_symbols,
                    body: &body_symbols,
                    asserts: Some(assertion_failures),
                    outsecs,
                    placed,
                    regions,
                    prev: inputs.previous_sections,
                    objsyms: inputs.layout.object_symbols,
                    relro_end,
                    dataseg: data_segment,
                    prev_relro_len: inputs.previous_relro_len,
                    headers_size: inputs.headers_size,
                    page: inputs.layout.page,
                    empty,
                };
                let result = match eval_in_section(expression, &environment, Some(&section_name)) {
                    Ok(result) => result,
                    Err(message) => {
                        eval_error = Some(message);
                        return None;
                    }
                };
                match name {
                    None => Some(result.0),
                    Some(name) => {
                        body_symbols.insert(name.clone(), result);
                        None
                    }
                }
            };
            output = bald_layout_script_replay::replay_script_section(
                plan,
                section_address,
                inputs.linker_made,
                self.placements,
                Some(&mut set_dot),
            )?;
        }
        if let Some(message) = eval_error {
            return Err(bald_error::invalid_invocation(format!(
                "linker script: {message}"
            )));
        }
        if let Some((_, from, to)) = output.moved_back {
            return Err(bald_error::invalid_invocation(format!(
                "linker script: {}: `.` moved backwards, from {from:#x} to {to:#x}",
                String::from_utf8_lossy(&self.outsecs[section].name)
            )));
        }
        // A linker-injected tail (a thunk group after the last contribution)
        // has no placement for the replay to see; it was measured before the
        // walk and goes back on after the body.
        let tail = self
            .inputs
            .injected_tails
            .get(section)
            .copied()
            .unwrap_or(0);
        self.outsecs[section].size = output.size + tail;
        self.absorbed.extend(
            output
                .synthetic
                .iter()
                .map(|&(id, offset)| (id, section, offset)),
        );
        self.local_dots
            .extend(output.dots.iter().map(|dot| (dot.assignment, dot.offset)));
        if let Some(base) = output.commons_base {
            self.commons_base = Some((OutputSectionId::from_usize_unchecked(section), base));
        }
        self.replay.push(output);
        Ok(())
    }

    fn write_body_symbols(&mut self, section: usize, command: Option<usize>) -> Result<()> {
        let Some(Command::Output(output)) =
            command.and_then(|index| self.inputs.layout.sections.commands.get(index))
        else {
            return Ok(());
        };
        let (address, size) = (self.outsecs[section].addr, self.outsecs[section].size);
        for command in &output.body {
            if let SecCommand::Assign(assignment) = command
                && !assignment.is_dot()
                && !self.unused_provide(assignment)
            {
                let offset = self
                    .local_dots
                    .get(&assignment.id)
                    .or_else(|| self.inputs.dots.get(&assignment.id))
                    .copied()
                    .unwrap_or(size);
                let result = self.eval_in(
                    &assignment.expr,
                    address + offset,
                    Some(&SectionRef::Output(section as u32)),
                )?;
                self.define(
                    &assignment.name,
                    result,
                    Some(&SectionRef::Output(section as u32)),
                );
            }
        }
        Ok(())
    }

    /// Give the section its load address, by GNU ld's rules: `AT(...)`;
    /// else a load region's cursor (`AT>`, or the previous section's when
    /// this one runs in the same region and names no address); else the
    /// address-to-load-address difference of the last such section placed in
    /// its region, rounded up to its alignment; else its address.
    fn place_lma(
        &mut self,
        section: usize,
        command: Option<usize>,
        declared_align: u64,
        vma_region: Option<usize>,
        padding: u64,
    ) -> Result<()> {
        let script = self.inputs.layout.sections;
        let output = command
            .and_then(|index| script.commands.get(index))
            .and_then(|command| match command {
                Command::Output(output) => Some(output),
                _ => None,
            });
        let (address, size) = (self.outsecs[section].addr, self.outsecs[section].size);
        // ld cannot move the location counter past the top of the address
        // space either: it would wrap to the bottom, which is backwards.
        if !is_tbss(&self.outsecs[section]) && address.checked_add(size).is_none() {
            return Err(bald_error::invalid_invocation(format!(
                "linker script: cannot move location counter backwards: section `{}' at \
                 {address:#x} of size {size:#x} runs past the end of the address space",
                String::from_utf8_lossy(&self.outsecs[section].name)
            )));
        }
        let nobits = self.outsecs[section].sh_type == SHT_NOBITS;
        let allocated = self.outsecs[section].flags & SHF_ALLOC != 0;
        let overlay_group = output.and_then(|output| output.overlay);
        let in_overlay = overlay_group.is_some() && overlay_group == self.overlay.group;
        let at = output.and_then(|output| output.at.as_ref());
        let lma_region = match output.and_then(|output| output.lma_region.as_deref()) {
            Some(name) => Some(region_index(script, &self.regions, name)?),
            None if at.is_none() && !in_overlay && output.is_none_or(|o| o.addr.is_none()) => self
                .loads
                .previous
                .filter(|&(previous, _)| previous == vma_region)
                .and_then(|(_, load)| load),
            None => None,
        };
        let last = self.loads.last[region_slot(vma_region)];
        // ld aligns neither the address nor the load address of a section
        // that names its address, so there is no padding to carry over.
        let named_address = output.is_some_and(|output| output.addr.is_some());
        let (padding, align) = if named_address {
            (0, 1)
        } else {
            (padding, self.outsecs[section].align.max(1))
        };
        let lma = if in_overlay {
            self.overlay.lma
        } else if let Some(expression) = at {
            self.eval(expression, address)?
        } else if let Some(index) = lma_region {
            let cursor = self.regions[index].cursor;
            if output.is_some_and(|output| output.align_with_input) || Some(index) == vma_region {
                cursor + padding
            } else {
                align_up(cursor, declared_align)
            }
        } else if let Some((last_vma, last_lma)) = last.filter(|_| allocated) {
            if address < last_vma && size != 0 && address + size <= last_vma {
                // `.` moved backwards: ld leaves the load address alone.
                address
            } else {
                align_up(address.wrapping_add(last_lma.wrapping_sub(last_vma)), align)
            }
        } else {
            address
        };
        self.outsecs[section].lma = lma;
        let tracked = allocated
            && !is_tbss(&self.outsecs[section])
            && (size != 0
                || last.map_or(address != lma, |(last_vma, _)| address >= last_vma)
                || (overlay_group.is_some() && !in_overlay));
        if tracked && lma_region.is_none() {
            self.loads.last[region_slot(vma_region)] = Some((address, lma));
        }
        self.loads.previous = Some((vma_region, lma_region));
        if let Some(index) = lma_region
            && !nobits
        {
            self.regions[index].cursor = lma.saturating_add(size);
            region_fits(&self.regions[index], &self.outsecs[section].name)?;
        }
        self.current_region = vma_region;
        if let Some(index) = vma_region {
            let region = &self.regions[index];
            // As ld checks it, by distance from the origin: a region may end
            // at the very top of the address space, where origin + length
            // does not fit in 64 bits.
            if address < region.origin || address - region.origin > region.length {
                return Err(bald_error::invalid_invocation(format!(
                    "linker script: address {address:#x} of section `{}' is not within region `{}'",
                    String::from_utf8_lossy(&self.outsecs[section].name),
                    region.name
                )));
            }
            // `.tbss` takes no address space, in its region as anywhere.
            if !is_tbss(&self.outsecs[section]) {
                let end = address.saturating_add(size);
                self.regions[index].cursor = self.regions[index].cursor.max(end);
            }
            region_fits(&self.regions[index], &self.outsecs[section].name)?;
        }
        self.advance_dot(overlay_group, address, lma, size, section);
        Ok(())
    }

    fn advance_dot(
        &mut self,
        overlay_group: Option<u32>,
        address: u64,
        lma: u64,
        size: u64,
        section: usize,
    ) {
        let advances = !is_tbss(&self.outsecs[section]);
        match overlay_group {
            Some(group) => {
                if self.overlay.group != Some(group) {
                    self.overlay.group = Some(group);
                    self.overlay.vma = address;
                    self.overlay.end = address;
                }
                self.overlay.lma = lma + size;
                self.overlay.end = self.overlay.end.max(address + size);
                if advances {
                    self.dot = self.overlay.end;
                }
            }
            None => {
                self.overlay.group = None;
                if advances {
                    self.dot = address + size;
                }
            }
        }
    }

    fn eval(&self, expression: &Expr, dot: u64) -> Result<u64> {
        self.eval_in(expression, dot, None).map(|(value, _)| value)
    }

    /// Evaluate an assignment in this output description, or outside every section.
    fn eval_in(
        &self,
        expression: &Expr,
        dot: u64,
        section: Option<&SectionRef>,
    ) -> Result<(u64, SymbolSection)> {
        let environment = LayoutEnv {
            sc: self.inputs.layout.sections,
            dot,
            syms: &self.symbols,
            sym_sections: &self.symbol_sections,
            previous: self.inputs.previous_symbols,
            body: &FxHashMap::default(),
            asserts: Some(&self.assertion_failures),
            outsecs: self.outsecs,
            placed: &self.placed,
            regions: &self.regions,
            prev: self.inputs.previous_sections,
            objsyms: self.inputs.layout.object_symbols,
            relro_end: &self.relro_end,
            dataseg: &self.data_segment,
            prev_relro_len: self.inputs.previous_relro_len,
            headers_size: self.inputs.headers_size,
            page: self.inputs.layout.page,
            empty: &self.empty,
        };
        eval_in_section(expression, &environment, section)
            .map_err(|message| anyhow::anyhow!("linker script: {message}"))
    }

    /// Record an assignment and its relocation base.
    fn define(
        &mut self,
        name: &str,
        (value, section): (u64, SymbolSection),
        context: Option<&SectionRef>,
    ) {
        let section = match section {
            SymbolSection::Dot => self.dot_section(name, context),
            section => section,
        };
        self.symbols.insert(name.as_bytes().to_vec(), value);
        self.symbol_sections
            .insert(name.as_bytes().to_vec(), section);
    }

    /// Dot belongs to the allocated body, else the previous or pending next section.
    fn dot_section(&mut self, name: &str, context: Option<&SectionRef>) -> SymbolSection {
        if let Some(section) = context.and_then(|context| {
            if let SectionRef::Output(index) = context {
                return (self.outsecs[*index as usize].flags & (SHF_ALLOC | SHF_TLS) == SHF_ALLOC)
                    .then_some(*index as usize);
            }
            self.outsecs.iter().position(|o| {
                matches!(context, SectionRef::Name(name) if o.name.as_ref() == name.as_bytes())
                    && o.flags & SHF_ALLOC != 0
                    && o.flags & SHF_TLS == 0
            })
        }) {
            return self.dot_in(section);
        }
        let dots = &mut self.dot_sections;
        match dots.previous {
            Some(previous) if !dots.prefer_next || dots.found_end => self.dot_in(previous),
            _ => {
                dots.pending.push(name.to_string());
                SymbolSection::Dot
            }
        }
    }

    fn dot_in(&self, section: usize) -> SymbolSection {
        SymbolSection::DotIn(SectionRef::Output(section as u32))
    }

    /// An output section was placed: the symbols waiting for the next one
    /// belong to it, if it is allocated.
    fn note_section(&mut self, section: usize) {
        let output = &self.outsecs[section];
        // ld strips an output section with nothing in it, unless the script
        // gives it something other than input patterns.
        let stripped = output.size == 0
            && bald_layout_script_types::output_description(self.inputs.layout.sections, output)
                .is_none_or(|description| {
                    description
                        .body
                        .iter()
                        .all(|c| matches!(c, SecCommand::Input(_)))
                });
        if output.flags & SHF_ALLOC == 0 || output.flags & SHF_TLS != 0 || stripped {
            return;
        }
        let owner = self.dot_in(section);
        for name in std::mem::take(&mut self.dot_sections.pending) {
            self.symbol_sections
                .insert(name.into_bytes(), owner.clone());
        }
        self.dot_sections.previous = Some(section);
        self.dot_sections.prefer_next = false;
    }

    fn finish(mut self) -> Result<PassResult> {
        // No allocated section came after them: ld falls back to the last.
        if let Some(previous) = self.dot_sections.previous {
            let owner = self.dot_in(previous);
            for name in std::mem::take(&mut self.dot_sections.pending) {
                self.symbol_sections
                    .insert(name.into_bytes(), owner.clone());
            }
        }
        let absorbed = std::mem::take(&mut self.absorbed);
        let replayed = Replayed::collect(
            self.replay,
            self.outsecs,
            self.commons_base,
            &absorbed,
            self.inputs.linker_made,
        )?;
        let spent = self
            .regions
            .iter()
            .map(|region| MemoryRegionUsage {
                name: region.name.clone(),
                origin: region.origin,
                length: region.length,
                used: region.cursor - region.origin,
            })
            .collect();
        let (segments, file_offset, image_end, relro) =
            if self.inputs.assign_addresses && !self.inputs.relocatable {
                let (segments, offset, image_end) = bald_layout_script_segments::layout(
                    self.outsecs,
                    self.inputs.layout.order,
                    self.inputs.headers_size,
                    self.inputs.layout.base,
                    bald_layout_script_segments::SegmentPolicy {
                        page: self.inputs.layout.page,
                        separate_code: self.inputs.layout.separate_code,
                        load_headers: self.inputs.layout.load_headers,
                    },
                )?;
                let relro = match (self.data_segment.get(), self.relro_end.get()) {
                    (Some(start), Some((content_end, region_end))) => Some(RelroBounds {
                        start,
                        content_end,
                        region_end,
                        align: (self.outsecs.iter())
                            .filter(|o| o.flags & SHF_ALLOC != 0)
                            .filter(|o| (start..content_end).contains(&o.addr))
                            .map(|o| o.align)
                            .max()
                            .unwrap_or(1),
                    }),
                    _ => None,
                };
                (segments, offset, image_end, relro)
            } else {
                (Vec::new(), 0, 0, None)
            };
        // The linker-made sections inside others take their place there.
        for (id, within, offset) in absorbed
            .into_iter()
            .filter(|&(id, within, _)| id.index() != within)
        {
            let (addr, lma, file) = {
                let o = &self.outsecs[within];
                (o.addr, o.lma, o.offset)
            };
            let synthetic = &mut self.outsecs[id.index()];
            synthetic.addr = addr + offset;
            synthetic.lma = lma + offset;
            synthetic.offset = file + offset;
        }
        Ok(PassResult {
            segments,
            file_offset,
            image_end,
            symbols: self.symbols,
            symbol_sections: self.symbol_sections,
            relro,
            replayed,
            regions: spent,
            assertion_failures: self.assertion_failures.into_inner(),
            empty_sections: self.empty.listed,
        })
    }
}
