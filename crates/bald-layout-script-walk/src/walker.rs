use anyhow::{Context, Result};
use bald_address_domains::Lma;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHT_NOBITS};
use bald_layout_bin_script::{output_alignment, power_of_two};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_body_index::BodyAssignment;
use bald_layout_script_defaults::provide;
use bald_layout_script_order::events::events;
use bald_layout_script_output::{is_tbss, pass};
use bald_layout_script_regions::{LoadTracking, RegionChecks, needs_region, needs_insert_placement, insert_dot};
use bald_layout_script_state::{
    EmptySections, Event, LayoutEnv, PassInputs, PassResult, Replayed, declared_region,
    layout_regions, region_index,
};
use bald_layout_script_types::{ReplayOut, ScriptItem, ScriptSecPlan, region_slot};
use bald_script_env::SectionRef;
use bald_script_eval_reuse::eval_assignment;
use bald_script_expr::{AssignId, Expr, eval::SymbolSection};
use bald_script_sections::{Command, SecCommand};
use bald_script_symbol_types::offsets::{DotSections, capture, dot_in};
use bald_script_symbol_types::snapshots::{Overlay, Region};
use rustc_hash::FxHashMap;
use std::cell::{Cell, RefCell};
pub struct Walker<'pass, 'script, 'out, 'link> {
    outsecs: &'out mut [OutputSection],
    placements: &'out mut [&'link mut [Placement]],
    inputs: &'pass PassInputs<'script>,
    body_assignments: FxHashMap<AssignId, BodyAssignment<'script>>,
    plan_indices: Vec<usize>,
    symbols: FxHashMap<Vec<u8>, u64>,
    symbol_sections: FxHashMap<Vec<u8>, SymbolSection>,
    dot_sections: DotSections,
    absorbed: Vec<(OutputSectionId, usize, u64)>,
    replay: Vec<ReplayOut>,
    local_dots: FxHashMap<AssignId, u64>,
    commons_base: Option<(OutputSectionId, u64)>,
    relro_end: Cell<Option<(u64, u64, u64)>>,
    data_segment: Cell<Option<(u64, u64)>>,
    placed: Vec<bool>,
    regions: Vec<Region>,
    region_checks: RegionChecks,
    assertion_failures: RefCell<Vec<Vec<u8>>>,
    dot: u64,
    reset_dot: bool,
    default_cursor: Option<bald_layout_script_defaults::DefaultCursor>,
    section_resume: Option<u64>,
    ignored_dot: Option<u64>,
    rejected_resume: Option<u64>,
    loads: LoadTracking,
    current_region: Option<usize>,
    overlay: Overlay,
    empty: EmptySections,
    load_lmas: Option<Box<bald_layout_script_phdr::LldLoadLmas>>,
}
impl<'pass, 'script, 'out, 'link> Walker<'pass, 'script, 'out, 'link> {
    pub fn new(
        outsecs: &'out mut [OutputSection],
        placements: &'out mut [&'link mut [Placement]],
        inputs: &'pass PassInputs<'script>,
        default_cursor: Option<bald_layout_script_defaults::DefaultCursor>,
    ) -> Result<Self> {
        bald_layout_script_state::validate(outsecs, placements, inputs)?;
        bald_layout_script_early::check(inputs)?;
        let sections = inputs.layout.sections;
        let body = bald_layout_script_body_index::build(sections, |a| inputs.unused_provide(a))?;
        let regions = layout_regions(&inputs.layout)?;
        let (symbols, symbol_sections) = provide::initial(inputs, default_cursor.as_ref());
        Ok(Self {
            load_lmas: bald_layout_script_phdr::LldLoadLmas::new(
                sections,
                outsecs,
                inputs.layout.order,
                inputs.relocatable,
            )?,
            loads: LoadTracking::new(regions.len()),
            regions,
            region_checks: RegionChecks::default(),
            body_assignments: body,
            plan_indices: bald_layout_script_body_index::plan_indices(
                inputs.plans.iter().map(|p| p.out_sec.index()),
                outsecs.len(),
            ),
            symbols,
            symbol_sections,
            dot_sections: DotSections::default(),
            reset_dot: default_cursor.is_some(),
            default_cursor,
            section_resume: None,
            ignored_dot: None,
            rejected_resume: None,
            absorbed: Vec::new(),
            replay: Vec::new(),
            local_dots: FxHashMap::default(),
            commons_base: None,
            relro_end: Cell::new(None),
            data_segment: Cell::new(None),
            placed: vec![false; outsecs.len()],
            assertion_failures: RefCell::new(Vec::new()),
            dot: sections
                .starting_dot(
                    inputs.assign_addresses,
                    inputs.layout.base,
                    inputs.layout.page * u64::from(!inputs.layout.headerless),
                )
                .context("positional default address overflows")?,
            current_region: None,
            overlay: Overlay::default(),
            empty: EmptySections::new(inputs.layout.always_made),
            outsecs,
            placements,
            inputs,
        })
    }
    fn plan(&self, section: usize) -> Option<&'script ScriptSecPlan> {
        self.inputs.plans.get(self.plan_indices[section])
    }
    pub fn run(mut self, defer_regions: bool) -> Result<PassResult> {
        let events = events(
            self.inputs.layout.sections,
            self.inputs.layout.order,
            self.outsecs,
            self.inputs.anchors,
            self.placements,
        );
        let mut upcoming = events
            .iter()
            .enumerate()
            .filter_map(|(at, event)| match event {
                Event::Section(index, _) => Some((at, *index)),
                Event::Command(_) => None,
            })
            .peekable();
        for (at, &event) in events.iter().enumerate() {
            if upcoming.peek().is_some_and(|&(index, _)| index <= at) {
                upcoming.next();
            }
            self.empty.next_section = upcoming.peek().map(|&(_, index)| index);
            self.handle_event(event)?;
        }
        self.finish(defer_regions)
    }
    fn handle_event(&mut self, event: Event) -> Result<()> {
        provide::enter(
            self.default_cursor.as_ref(),
            self.inputs,
            event,
            &mut self.symbols,
            &mut self.symbol_sections,
        );
        let script = self.inputs.layout.sections;
        if let Some(dot) = self
            .default_cursor
            .as_ref()
            .and_then(|cursor| cursor.enter(event, &mut self.dot_sections, &mut self.reset_dot))
        {
            self.dot = dot;
            self.section_resume = None;
        }
        match event {
            Event::Command(index) => {
                let command = &script.commands()[index];
                if script.insert_trailing().start == index {
                    self.dot = 0;
                }
                if let Some(dot) = self.ignored_dot
                    && matches!(command, Command::Assign(_) | Command::Assert(..))
                {
                    self.section_resume = None;
                    let sizing = self.dot;
                    self.dot = dot;
                    self.handle_command(index)?;
                    self.ignored_dot = Some(self.dot);
                    self.dot = sizing;
                    if matches!(&script.commands()[index],Command::Assign(a) if a.is_dot()) {
                        self.handle_command(index)?;
                    }
                    return Ok(());
                }
                if let Some(dot) = self.rejected_resume
                    && (matches!(command, Command::Output(_))
                        || matches!(command, Command::Assign(a) if a.is_dot()))
                {
                    self.dot = dot;
                    self.rejected_resume = None;
                }
                if self.section_resume.is_some() {
                    match &script.commands()[index] {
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
                self.ignored_dot = None;
                if let Some(dot) = self.rejected_resume.take() {
                    self.dot = dot;
                }
                if let Some(resume) = self.section_resume.take() {
                    self.dot = resume;
                }
                let before = self.dot;
                if !self.inputs.assign_addresses && self.outsecs[index].flags & SHF_ALLOC != 0 {
                    self.read_placed_section(index)?;
                } else {
                    self.place_section(index, command)?;
                }
                let resumes = self.inputs.resumes_counter(index, self.outsecs);
                if self.inputs.lld && (resumes || is_tbss(&self.outsecs[index])) {
                    self.dot = before;
                } else if resumes {
                    self.section_resume = Some(before);
                }
                if self.inputs.lld {
                    self.dot_sections.lld_current = Some(index);
                }
                self.note_section(index);
                Ok(())
            }
        }
    }
    fn handle_command(&mut self, index: usize) -> Result<()> {
        if self.inputs.layout.sections.dropped(index) {
            let inputs = self.inputs;
            if let Command::Output(output) = &inputs.layout.sections.commands()[index] {
                let before = self.dot;
                self.dot = bald_script_rejected::walk(
                    &output.body,
                    self.dot,
                    inputs.layout.provided_symbols,
                    |command, dot| {
                        match command {
                            SecCommand::Assign(a) => {
                                let value = self.eval_in(
                                    (&a.expr, Some(&a.name)),
                                    dot,
                                    Some(&SectionRef::Undefined),
                                )?;
                                self.define(&a.name, value, Some(&SectionRef::Undefined));
                            }
                            SecCommand::Data(d) => {
                                self.eval(&d.expr, dot)?;
                            }
                            SecCommand::Input(_) | SecCommand::Fill(_) => unreachable!(),
                        }
                        Ok(())
                    },
                )?;
                self.rejected_resume = Some(before);
            }
            return Ok(());
        }
        match &self.inputs.layout.sections.commands()[index] {
            Command::Assign(assignment) => {
                if self.inputs.unused_provide(assignment)
                    || self
                        .default_cursor
                        .as_ref()
                        .is_some_and(|c| c.provided(assignment, self.inputs))
                {
                    return Ok(());
                }
                if !assignment.is_dot() && assignment.name.strip_leading(b'_') == b"end" {
                    self.dot_sections.found_end = true;
                }
                let result = self
                    .eval_in((&assignment.expr, Some(&assignment.name)), self.dot, None)
                    .with_context(|| format!("the assignment to `{}`", assignment.name))?;
                if assignment.is_dot() {
                    self.dot_sections.prefer_next = result.0 != self.dot;
                    self.dot = result.0;
                } else {
                    self.define(&assignment.name, result, None);
                }
            }
            Command::Assert(expression, message) => {
                if self.eval(expression, self.dot)? == 0 {
                    self.assertion_failures
                        .borrow_mut()
                        .push(message.as_bytes().to_vec());
                }
            }
            Command::Output(output) => {
                let (before, inputs) = (self.dot, self.inputs);
                let assigns = output.body.iter().filter_map(|command| {
                    command
                        .assign()
                        .filter(|a| !a.is_dot() && !inputs.unused_provide(a))
                });
                let region = declared_region(inputs.layout.sections, &self.regions, output)?;
                let start = if output.overwrite_orphan && output.nonalloc {
                    0
                } else if let Some(index) = region.filter(|_| assigns.clone().next().is_some()) {
                    self.regions[index].cursor
                } else if output.overlay.is_some() && output.overlay == self.overlay.group {
                    self.overlay.vma
                } else {
                    self.dot
                };
                let mut body_dot = start;
                let address = output
                    .addr
                    .as_ref()
                    .map_or(Ok(start), |address| self.eval_address(address, start));
                let align = output
                    .align
                    .as_ref()
                    .map_or(Ok(1), |align| self.eval(align, self.dot).map(power_of_two));
                if let (Ok(address), Ok(align)) = (address, align) {
                    let place = (align_up(address, align), align);
                    (self.empty.listed).insert(output.name.clone().into_bytes(), place);
                    body_dot = place.0;
                }
                let at = output
                    .at
                    .as_ref()
                    .map(|at| self.eval(at, body_dot))
                    .transpose()?;
                if let Some(load) = at {
                    self.empty.load_addresses.insert(output.name.to_vec(), load);
                }
                let has_assignments = assigns.clone().next().is_some();
                let section = SectionRef::Name(output.name.clone());
                let owner = self
                    .default_cursor
                    .as_ref()
                    .and_then(|cursor| cursor.empty_owner(index, self.dot_sections.previous))
                    .or(self.dot_sections.previous);
                for assignment in assigns {
                    let result = self.eval_in(
                        (&assignment.expr, Some(&assignment.name)),
                        body_dot,
                        Some(&section),
                    )?;
                    let result =
                        bald_layout_script_defaults::empty_body(result, &section, inputs, owner);
                    self.define(&assignment.name, result, Some(&section));
                }
                if let Some(group) = output
                    .overlay
                    .filter(|&g| !inputs.lld || self.overlay.group == Some(g))
                {
                    let last = &mut self.loads.last[region_slot(region)];
                    let member = (body_dot, at);
                    self.dot = pass::absent_overlay_member(&mut self.overlay, last, group, member);
                    return Ok(());
                }
                self.dot = if !has_assignments && inputs.lld {
                    before
                } else {
                    body_dot
                };
                if !has_assignments {
                    self.ignored_dot.get_or_insert(before);
                }
                self.section_resume = Some(before);
            }
            Command::Discard(_) => {}
        }
        Ok(())
    }
    fn read_placed_section(&mut self, section: usize) -> Result<()> {
        if needs_insert_placement(self.inputs, &self.loads, &self.outsecs[section]) {
            return self.place_section(section, self.outsecs[section].script_index());
        }
        let (address, size) = (self.outsecs[section].addr, self.outsecs[section].size);
        self.dot = address;
        self.placed[section] = true;
        self.write_body_symbols(section, self.outsecs[section].script_index())?;
        self.place_lma(section, None, self.outsecs[section].align.max(1), None, 0)?;
        self.loads.record(section, None, &self.outsecs[section], self.inputs.lld && self.inputs.layout.sections.insert().is_some());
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
        self.loads.record(section, vma_region, &self.outsecs[section], self.inputs.lld && self.inputs.layout.sections.insert().is_some());
        let plan = self.plan(section);
        if self.inputs.empty_backend_orphan(&self.outsecs[section])
            || self
                .inputs
                .restore_empty_cursor(section, &self.outsecs[section], |id| {
                    !self.body_assignments.contains_key(&id)
                })
        {
            self.dot = before;
        }
        if vma_region.is_none()
            && self.outsecs[section].size == 0
            && plan.is_some_and(|p| {
                p.items
                    .iter()
                    .all(|item| item.assignment_only_or_absent(self.inputs.linker_made))
                    || p.items.iter().all(ScriptItem::input_like)
            })
        {
            self.section_resume = Some(before);
        }
        Ok(())
    }
    fn place_vma(
        &mut self,
        section: usize,
        cmd: Option<usize>,
    ) -> Result<(u64, Option<usize>, u64)> {
        let script = self.inputs.layout.sections;
        let mut align = self.outsecs[section].align.max(1);
        if self.inputs.relocatable
            && let Some(plan) = self.plan(section).filter(|p| p.subalign.is_some())
        {
            align = plan.natural_alignment(self.inputs.linker_made);
        }
        let mut declared_align = 1;
        let vma_region;
        let start = self.outsecs[section]
            .script_name_primary
            .then(|| script.overrides().section(&self.outsecs[section].name))
            .flatten();
        if self.inputs.lld && self.outsecs[section].flags & SHF_ALLOC == 0 {
            self.dot = 0;
            vma_region = None;
        } else if let Some(Command::Output(output)) =
            cmd.and_then(|index| script.commands().get(index))
        {
            let fixed_address = output.addr.is_some() || start.is_some();
            let explicit_region = declared_region(script, &self.regions, output)?;
            let implicit_region = if explicit_region.is_none()
                && (!fixed_address || self.inputs.lld && start.is_none())
            {
                self.implicit_region(section)?
            } else {
                None
            };
            if explicit_region.is_none()
                && implicit_region.is_none()
                && (!fixed_address || self.inputs.lld && start.is_none())
                && !(output.overlay.is_some() && self.overlay.group == output.overlay)
                && self.needs_region(section)
            {
                bald_layout_script_regions::missing(&self.outsecs[section].name)?;
            }
            if let Some(start) = start {
                self.dot = start;
                vma_region = explicit_region;
            } else if let Some(address) = output.addr.as_ref().filter(|_| fixed_address) {
                self.dot = self.eval_address(address, self.dot)?;
                vma_region = explicit_region.or(implicit_region);
            } else if output.overlay.is_some() && self.overlay.group == output.overlay {
                self.dot = self.overlay.vma;
                vma_region = explicit_region;
            } else if let Some(index) = explicit_region.or(implicit_region) {
                self.dot = self.regions[index].cursor;
                vma_region = Some(index);
            } else {
                vma_region = None;
            }
            if output.overwrite_orphan
                && !fixed_address
                && self.outsecs[section].flags & SHF_ALLOC == 0
            {
                self.dot = 0;
            }
            if !fixed_address && let Some(address) = &output.addr {
                self.dot = self.eval_address(address, self.dot)?;
            }
        } else if let Some(start) = start {
            self.dot = start;
            vma_region = None;
        } else if self.inputs.relocatable {
            if !self.inputs.lld {
                self.dot = 0;
            }
            vma_region = None;
        } else if script.default_precedes && self.regions.is_empty() {
            self.dot = self.outsecs[section].addr;
            vma_region = None;
        } else {
            let region = self.orphan_region(section, self.implicit_region(section)?)?;
            if region.is_none() && self.needs_region(section) {
                bald_layout_script_regions::missing(&self.outsecs[section].name)?;
            }
            vma_region = region;
            if let Some(index) = vma_region {
                self.dot = self.regions[index].cursor;
            }
        }
        if let Some(Command::Output(output)) = cmd.and_then(|index| script.commands().get(index)) {
            if let Some(expression) = &output.align {
                declared_align =
                    output_alignment(self.eval(expression, self.dot)?, self.inputs.lld)?;
            }
            align = align.max(declared_align);
            if self.inputs.lld || output.subalign.is_none() {
                self.outsecs[section].align = self.outsecs[section].align.max(declared_align);
            }
        }
        if let Some(Command::Output(output)) = cmd.and_then(|index| script.commands().get(index))
            && (output.addr.is_some()
                || start.is_some()
                || (output.overlay.is_some() && self.overlay.group == output.overlay))
        {
            align = match &output.align {
                Some(_) => declared_align,
                None => align.min(1u64 << self.dot.trailing_zeros().min(63)),
            };
        } else if start.is_some() {
            align = 1;
        }
        self.dot = insert_dot(self.inputs, &self.loads, &self.outsecs[section], vma_region, self.dot)?;
        let unaligned = self.dot;
        self.dot = align_up(self.dot, align);
        self.outsecs[section].addr = self.dot;
        self.placed[section] = true;
        Ok((declared_align, vma_region, self.dot.wrapping_sub(unaligned)))
    }
    fn needs_region(&self, section: usize) -> bool {
        needs_region(self.inputs, &self.regions, &self.outsecs[section])
    }
    fn orphan_region(&self, section: usize, implicit: Option<usize>) -> Result<Option<usize>> {
        bald_layout_script_regions::orphan_region(
            self.inputs.layout.sections,
            &self.regions,
            self.inputs.anchors.get(section).copied(),
            (self.current_region, implicit),
        )
    }
    fn implicit_region(&self, section: usize) -> Result<Option<usize>> {
        bald_layout_script_regions::implicit_region(
            self.inputs.layout.sections,
            &self.regions,
            &self.outsecs[section],
            self.plan(section).is_some_and(|p| p.memory_eligible),
        )
    }
    fn replay_body(&mut self, section: usize) -> Result<()> {
        let Some(plan) = self
            .plan(section)
            .filter(|plan| self.inputs.assign_addresses || plan.address_sensitive)
        else {
            return Ok(());
        };
        let section_address = self.outsecs[section].addr;
        let mut eval_error = None;
        let mut body_symbols = FxHashMap::default();
        let inputs = self.inputs;
        let output = {
            let mut set_dot = |id: AssignId, dot: u64| -> Option<u64> {
                let (name, expression) = self.body_assignments.get(&id)?;
                let environment = LayoutEnv {
                    relocatable: inputs.relocatable,
                    assignment: name.as_deref(),
                    dot_section: None,
                    sc: inputs.layout.sections,
                    dot,
                    syms: &self.symbols,
                    sym_sections: &self.symbol_sections,
                    previous: inputs.previous_symbols,
                    body: &body_symbols,
                    asserts: Some(&self.assertion_failures),
                    outsecs: self.outsecs,
                    placed: &self.placed,
                    regions: &self.regions,
                    prev: inputs.previous_sections,
                    objsyms: inputs.layout.object_symbols,
                    relro_end: &self.relro_end,
                    dataseg: &self.data_segment,
                    prev_relro_len: inputs.previous_relro_len,
                    headers_size: inputs.headers_size * u64::from(!inputs.layout.headerless),
                    page: inputs.layout.page,
                    empty: &self.empty,
                };
                let result = eval_assignment(
                    expression,
                    &environment,
                    Some(&SectionRef::Output(section as u32)),
                    inputs.reuse,
                    name.is_none(),
                );
                let result = match result.or_else(|error| {
                    bald_layout_script_early::defer(expression, &environment, error)
                }) {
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
            bald_layout_script_replay::replay_script_section(
                plan,
                section_address,
                inputs.linker_made,
                self.placements,
                Some(&mut set_dot),
            )?
        };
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
        let tails = self.inputs.injected_tails;
        let tail = tails.get(section).copied().unwrap_or(0);
        self.inputs
            .update_output_size(plan, self.outsecs, &output, tail);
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
        if self.body_assignments.is_empty() {
            return Ok(());
        }
        let Some(Command::Output(output)) =
            command.and_then(|index| self.inputs.layout.sections.commands().get(index))
        else {
            return Ok(());
        };
        let (address, size) = (self.outsecs[section].addr, self.outsecs[section].size);
        let context = Some(SectionRef::Output(section as u32));
        for command in &output.body {
            if let SecCommand::Assign(assignment) = command
                && !assignment.is_dot()
                && !self.inputs.unused_provide(assignment)
            {
                let offset = self
                    .local_dots
                    .get(&assignment.id)
                    .or_else(|| self.inputs.dots.get(&assignment.id))
                    .copied()
                    .unwrap_or(size);
                let result = self.eval_in(
                    (&assignment.expr, Some(&assignment.name)),
                    address + offset,
                    context.as_ref(),
                )?;
                self.define(&assignment.name, result, context.as_ref());
            }
        }
        Ok(())
    }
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
            .and_then(|index| script.commands().get(index))
            .and_then(Command::output);
        let (address, size) = (self.outsecs[section].addr, self.outsecs[section].size);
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
        let at_value = at.map(|e| self.eval(e, address)).transpose()?;
        let declared = match output {
            Some(output) => declared_region(script, &self.regions, output)?,
            None => self.orphan_region(section, None)?,
        };
        let lma_region = match output.and_then(|output| output.lma_region.as_deref()) {
            Some(name) => Some(region_index(script, &self.regions, name)?),
            None if at.is_none() && !in_overlay && !(self.inputs.lld && script.insert().is_some()) && output.is_none_or(|o| o.addr.is_none()) => self
                .loads
                .previous
                .filter(|&(previous, _)| !self.inputs.lld && previous == declared)
                .and_then(|(_, load)| load),
            None => None,
        };
        let inherits = !self.inputs.lld || self.loads.previous == Some((declared, None));
        let last = self.loads.last[region_slot(vma_region)].filter(|_| inherits);
        let named_address = output.is_some_and(|output| output.addr.is_some());
        let (padding, align) = if named_address {
            (0, 1)
        } else {
            (padding, self.outsecs[section].align.max(1))
        };
        let partial = self.inputs.relocatable;
        let lma = if partial && (self.inputs.lld || at.is_none() && lma_region.is_none()) {
            address
        } else if in_overlay {
            self.overlay
                .continuation_lma(address, partial && !self.inputs.lld)
        } else if let Some(value) = at_value {
            value
        } else if let Some(index) = lma_region {
            let cursor = self.regions[index].cursor;
            if output.is_some_and(|output| output.align_with_input)
                || Some(index) == vma_region && !named_address
            {
                cursor + padding
            } else {
                align_up(cursor, declared_align)
            }
        } else if self.inputs.lld && script.insert().is_some() && self.loads.previous.is_some_and(|(_, load)| load.is_some()) {
            address
        } else if let Some((last_vma, last_lma)) = last.filter(|_| allocated) {
            if address < last_vma && size != 0 && address + size <= last_vma {
                address
            } else {
                align_up(address.wrapping_add(last_lma.wrapping_sub(last_vma)), align)
            }
        } else {
            address
        };
        let lma = self.load_lmas.as_mut().map_or(lma, |policy| {
            if allocated {
                policy.region(lma_region, address, lma)
            } else {
                lma
            }
        });
        self.outsecs[section].lma = Lma::new(
            (self.load_lmas.as_mut()).map_or(lma, |groups| groups.place(section, address, lma)),
        );
        if self
            .inputs
            .restore_empty_cursor(section, &self.outsecs[section], |id| {
                !self.body_assignments.contains_key(&id)
            })
        {
            self.dot = address;
            return Ok(());
        }
        if self.inputs.layout.headerless
            && (output.is_some_and(|output| output.noload || output.nonalloc)
                || self.inputs.empty_backend_orphan(&self.outsecs[section]))
        {
            self.dot = address;
            return Ok(());
        }
        if self.inputs.empty_backend_orphan(&self.outsecs[section]) {
            return Ok(());
        }
        let tracked = allocated
            && !is_tbss(&self.outsecs[section])
            && (size != 0
                || last.map_or(address != lma, |(last_vma, _)| address >= last_vma)
                || (overlay_group.is_some() && !in_overlay));
        if tracked && lma_region.is_none() {
            self.loads.last[region_slot(vma_region)] = Some((address, lma));
        }
        self.loads.previous = Some((declared, lma_region));
        if let Some(index) = lma_region
            && !nobits
        {
            self.regions[index].cursor = lma.saturating_add(size);
            self.region_checks
                .check(&self.regions[index], index, &self.outsecs[section].name);
        }
        self.current_region = vma_region;
        if let Some(index) = vma_region {
            self.region_checks.place(
                &mut self.regions[index],
                index,
                &self.outsecs[section].name,
                (address, size),
                (!is_tbss(&self.outsecs[section]), overlay_group.is_some()),
            )?;
        }
        bald_layout_script_output::advance_cursor(
            &mut self.overlay,
            &mut self.dot,
            overlay_group,
            (address, lma, size),
            !is_tbss(&self.outsecs[section]),
        );
        Ok(())
    }
    fn eval_address(&mut self, expression: &Expr, dot: u64) -> Result<u64> {
        let saved = provide::address(
            self.default_cursor.as_ref(),
            self.inputs,
            expression,
            &mut self.symbols,
            &mut self.symbol_sections,
        );
        let result = self.eval(expression, dot);
        provide::restore(saved, &mut self.symbols, &mut self.symbol_sections);
        result
    }
    fn eval(&self, expression: &Expr, dot: u64) -> Result<u64> {
        self.eval_in((expression, None), dot, None)
            .map(|(value, _)| value)
    }
    fn eval_in(
        &self,
        (expression, assignment): (&Expr, Option<&[u8]>),
        dot: u64,
        section: Option<&SectionRef>,
    ) -> Result<(u64, SymbolSection)> {
        let environment = LayoutEnv {
            relocatable: self.inputs.relocatable,
            assignment,
            dot_section: self
                .dot_sections
                .owner(self.inputs.lld, self.empty.next_section),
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
            headers_size: self.inputs.headers_size * u64::from(!self.inputs.layout.headerless),
            page: self.inputs.layout.page,
            empty: &self.empty,
        };
        let result = eval_assignment(
            expression,
            &environment,
            section,
            self.inputs.reuse,
            assignment == Some(b".".as_slice()),
        );
        result
            .or_else(|error| bald_layout_script_early::defer(expression, &environment, error))
            .map_err(|message| anyhow::anyhow!("linker script: {message}"))
    }
    fn define(
        &mut self,
        name: &[u8],
        (value, section): (u64, SymbolSection),
        context: Option<&SectionRef>,
    ) {
        let section = match (
            self.inputs.stripped_reference(&section, self.outsecs),
            section,
        ) {
            (Some(index), _) => self.dot_section(name, Some(&SectionRef::Output(index as u32))),
            (None, SymbolSection::Dot) => self.dot_section(name, context),
            (None, section) => capture(
                section,
                self.outsecs,
                &self.placed,
                self.inputs.relocatable && self.inputs.lld,
            ),
        };
        self.symbols.insert(name.to_vec(), value);
        self.symbol_sections.insert(name.to_vec(), section);
    }
    fn dot_section(&mut self, name: &[u8], context: Option<&SectionRef>) -> SymbolSection {
        let (inputs, outputs) = (self.inputs, &*self.outsecs);
        self.dot_sections.bind(
            name,
            context,
            outputs,
            |index| inputs.stripped_empty_section(index, &outputs[index]),
            |index, previous| inputs.empty_predecessor(index, outputs, previous),
        )
    }
    fn note_section(&mut self, section: usize) {
        let output = &self.outsecs[section];
        let stripped = self.inputs.stripped_output(section, output);
        if output.flags & SHF_ALLOC == 0 || output.flags & SHF_TLS != 0 || stripped {
            return;
        }
        let owner = dot_in(section);
        for name in std::mem::take(&mut self.dot_sections.pending) {
            self.symbol_sections.insert(name, owner.clone());
        }
        self.dot_sections.previous = Some(section);
        self.dot_sections.prefer_next = false;
    }
    fn finish(mut self, defer_regions: bool) -> Result<PassResult> {
        std::mem::take(&mut self.region_checks).finish(&self.regions, defer_regions)?;
        if let Some(previous) = self.dot_sections.previous {
            let owner = dot_in(previous);
            for name in std::mem::take(&mut self.dot_sections.pending) {
                self.symbol_sections.insert(name, owner.clone());
            }
        }
        let absorbed = std::mem::take(&mut self.absorbed);
        let mut replayed = Replayed::collect(
            self.replay,
            self.outsecs,
            self.commons_base,
            &absorbed,
            self.inputs.linker_made,
        )?;
        let assign = self.inputs.assign_addresses && !self.inputs.relocatable;
        let (segments, file_offset, image_end, relro) = if assign {
            let laid = bald_layout_script_segments::layout(
                self.outsecs,
                self.inputs.layout.order,
                self.inputs.headers_size,
                self.inputs.layout.base,
                bald_layout_script_segments::SegmentPolicy {
                    headerless: self.inputs.layout.headerless,
                    page: self.inputs.layout.page,
                    rules: self.inputs.layout.segments,
                    load_headers: self.inputs.layout.load_headers,
                    script: self.inputs.layout.sections,
                    regions: &self.regions,
                    assigned_regions: &self.loads.assigned,
                    relro_padding: self.relro_end.get().map(|(from, to, _)| (from, to)),
                },
            )?;
            let relro = match self.inputs.layout.segments.lld.and_then(|lld| lld.relro) {
                Some(_) => laid.relro,
                None => pass::relro_bounds(
                    self.outsecs,
                    (self.data_segment.get(), self.relro_end.get()),
                    (self.inputs.gnu_relro_adjusted(), self.inputs.lld),
                )?,
            };
            (laid.segments, laid.file_end, laid.image_end, relro)
        } else {
            (Vec::new(), 0, 0, None)
        };
        bald_layout_script_output::place_absorbed(self.outsecs, absorbed);
        self.empty.memory_cursor = Some(self.dot);
        replayed.empty = self.empty;
        Ok(PassResult {
            segments,
            file_offset,
            image_end,
            symbols: self.symbols,
            symbol_sections: self.symbol_sections,
            relro,
            replayed,
            regions: bald_layout_script_regions::spent(&self.regions),
            assigned_regions: self.loads.assigned,
            assertion_failures: self.assertion_failures.into_inner(),
        })
    }
}
