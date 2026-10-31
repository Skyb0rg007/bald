use anyhow::{Context, Result};
use bald_address_domains::Lma;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::SHF_ALLOC;
use bald_error::invalid_invocation as invalid;
use bald_layout_bin_script::output_alignment;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_body_index::BodyAssignment;
use bald_layout_script_defaults::provide;
use bald_layout_script_empty::EmptySections;
use bald_layout_script_order::events::{events, section_events};
use bald_layout_script_output::{is_tbss, pass, place_absorbed};
use bald_layout_script_regions::{
    RegionChecks, contains_address, declared_in, insert_dot, insert_entry, needs_region, replay,
};
use bald_layout_script_state::{
    Event, LayoutEnv, PassInputs, PassResult, Replayed, layout_regions,
};
use bald_layout_script_types::{ReplayOut, ScriptSecPlan, region_slot};
use bald_script_env::SectionRef;
use bald_script_eval_reuse::eval_assignment;
use bald_script_expr::{AssignId, Expr, eval::SymbolSection};
use bald_script_sections::{Command, SecCommand};
use bald_script_symbol_types::{
    offsets::DotSections,
    snapshots::{LoadTracking, Overlay, Region},
};
use rustc_hash::FxHashMap;
use std::cell::{Cell, RefCell};
pub struct Walker<'pass, 'script, 'out, 'link> {
    outsecs: &'out mut [OutputSection],
    placements: &'out mut [&'link mut [Placement]],
    inputs: &'pass PassInputs<'script>,
    body_assignments: FxHashMap<AssignId, BodyAssignment<'script>>,
    type_choices: RefCell<Option<Box<bald_script_type_choices::Choices>>>,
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
        bald_layout_script_replay::validation::validate(outsecs, placements, inputs)?;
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
            loads: LoadTracking::new(regions.len(), inputs.lld && sections.insert().is_some()),
            regions,
            region_checks: RegionChecks::default(),
            body_assignments: body,
            type_choices: RefCell::new(None),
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
    pub fn run(mut self, defer_regions: bool, arch: bald_elf_types::Arch) -> Result<PassResult> {
        let events = events(
            arch,
            self.inputs.layout.sections,
            self.inputs.layout.order,
            self.outsecs,
            self.inputs.anchors,
            self.placements,
        );
        let mut upcoming = section_events(&events).peekable();
        for (at, &event) in events.iter().enumerate() {
            if upcoming.peek().is_some_and(|&(index, _)| index <= at) {
                upcoming.next();
            }
            self.empty.next_section = upcoming.peek().map(|&(_, index)| index);
            self.handle_event(event)?;
        }
        self.finish(defer_regions, arch)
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
                self.dot = insert_entry(self.inputs, self.outsecs, index, self.dot)?;
                let command = &script.commands()[index];
                if script.insert_trailing().start == index {
                    self.dot = 0;
                }
                if let Some(dot) = self.rejected_resume
                    && (matches!(command, Command::Output(_))
                        || matches!(command, Command::Assign(a) if a.is_dot()))
                {
                    self.dot = dot;
                    self.rejected_resume = None;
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
                if self.section_resume.is_some() {
                    match &script.commands()[index] {
                        Command::Assign(_) | Command::Assert(_, _) => self.section_resume = None,
                        Command::Output(_) => {
                            if let Some(resume) = self.section_resume.take()
                                && !matches!(&script.commands()[index], Command::Output(o) if o.addr.is_some())
                            {
                                self.dot = resume;
                            }
                        }
                        Command::Discard(_) => {}
                    }
                }
                self.handle_command(index)
            }
            Event::Section(index, command) => {
                let ignored = self.ignored_dot.take();
                if let Some(dot) = self.rejected_resume.take() {
                    self.dot = dot;
                }
                if let Some(resume) = self.section_resume.take()
                    && !command.is_some_and(
                        |c| matches!(&script.commands()[c], Command::Output(o) if o.addr.is_some()),
                    )
                {
                    self.dot = resume;
                }
                let before = self.dot;
                if !self.inputs.assign_addresses && self.outsecs[index].flags & SHF_ALLOC != 0 {
                    self.read_placed_section(index)?;
                } else {
                    self.place_section(index, command)?;
                }
                let resumes = self.inputs.resumes_counter(index, self.outsecs);
                if self
                    .inputs
                    .resume_empty_output(&self.outsecs[index], self.plan(index))
                {
                    self.ignored_dot = ignored;
                    self.section_resume = ignored.or(self.section_resume);
                }
                if self.inputs.lld && (resumes || is_tbss(&self.outsecs[index])) {
                    self.dot = before;
                } else if resumes {
                    self.section_resume = Some(self.ignored_dot.unwrap_or(before));
                }
                if self.inputs.lld {
                    self.dot_sections.lld_current = Some(index);
                }
                self.dot_sections.note(
                    index,
                    &self.outsecs[index],
                    self.inputs.stripped_output(index, &self.outsecs[index]),
                    &mut self.symbol_sections,
                );
                Ok(())
            }
        }
    }
    fn handle_command(&mut self, index: usize) -> Result<()> {
        if self.inputs.layout.sections.dropped(index) {
            let inputs = self.inputs;
            if inputs.layout.sections.lld && inputs.layout.sections.constraints_after_gc() {
                return Ok(());
            }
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
                                    (&a.expr, Some(a)),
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
                    .eval_in((&assignment.expr, Some(assignment)), self.dot, None)
                    .with_context(|| format!("the assignment to `{}`", assignment.name))?;
                if assignment.is_dot() {
                    self.dot_sections.prefer_next = !self.inputs.lld || result.0 != self.dot;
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
                let region = declared_in(inputs, &self.regions, output)?;
                let start = if output.overwrite_orphan && output.nonalloc {
                    0
                } else if let Some(index) = region {
                    self.regions[index].cursor
                } else if output.overlay.is_some() && output.overlay == self.overlay.group {
                    self.overlay.vma
                } else {
                    self.dot
                };
                let has_assignments = assigns.clone().next().is_some();
                let (body_dot, align, at) = pass::absent_header(
                    output,
                    start,
                    self.dot,
                    inputs.lld,
                    has_assignments,
                    |expression, dot, address| {
                        if address {
                            self.eval_address(expression, dot)
                        } else {
                            self.eval(expression, dot)
                        }
                    },
                )?;
                self.empty.remember(
                    &output.name,
                    (body_dot, align),
                    inputs.lld
                        || has_assignments
                        || self
                            .inputs
                            .empty_retention
                            .address_referenced(inputs.layout.sections, index),
                );
                let load = at.or_else(|| {
                    output.lma_region.as_deref().and_then(|name| {
                        self.regions
                            .iter()
                            .find(|region| region.name == name)
                            .map(|region| {
                                bald_arithmetic::align_up_pow2(region.cursor, align.max(1))
                            })
                    })
                });
                if let Some(load) = load {
                    self.empty.load_addresses.insert(output.name.to_vec(), load);
                    if assigns.clone().next().is_some()
                        && let Some(groups) = self.load_lmas.as_mut()
                    {
                        groups.absent(inputs.layout.sections, index, body_dot, load);
                    }
                }
                if !inputs.lld {
                    let (_, load) = pass::load_region(
                        Some(output),
                        inputs.layout.sections,
                        &self.regions,
                        self.loads.previous,
                        (region, region),
                        (true, output.overlay.is_some()),
                    )?;
                    self.loads.previous = Some((region, load));
                }
                let section = SectionRef::Name(output.name.clone());
                let owner = self
                    .default_cursor
                    .as_ref()
                    .and_then(|cursor| cursor.empty_owner(index, self.dot_sections.previous))
                    .or(self.dot_sections.previous);
                for assignment in assigns {
                    let result = self.eval_in(
                        (&assignment.expr, Some(assignment)),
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
                    let member = (body_dot, load);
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
        if replay(
            self.inputs,
            (self.outsecs, section),
            (&self.loads, &mut self.dot),
        )? {
            return self.place_section(section, self.outsecs[section].script_index());
        }
        let (address, size) = (self.outsecs[section].addr, self.outsecs[section].size);
        self.dot = address;
        self.placed[section] = true;
        self.write_body_symbols(section, self.outsecs[section].script_index())?;
        self.place_lma(section, None, self.outsecs[section].align.max(1), None, 0)?;
        self.loads.record(section, None, &self.outsecs[section]);
        if !bald_layout_script_output::cursor_tbss(&self.outsecs[section], self.inputs.lld) {
            self.dot = address + size;
        }
        Ok(())
    }
    fn place_section(&mut self, section: usize, command: Option<usize>) -> Result<()> {
        let (before, raw) = (self.dot, self.inputs.layout.headerless && !self.inputs.lld);
        let description = command.and_then(|c| self.inputs.layout.sections.commands().get(c));
        let raw_noload = raw && matches!(description, Some(Command::Output(o)) if o.noload);
        let (declared_align, vma_region, padding) = self.place_vma(section, command)?;
        self.replay_body(section)?;
        self.write_body_symbols(section, command)?;
        self.place_lma(section, command, declared_align, vma_region, padding)?;
        if self.inputs.lld && is_tbss(&self.outsecs[section]) {
            self.loads.tls_bss_end = pass::tls_bss_end(&self.outsecs[section])?;
        }
        self.loads
            .record(section, vma_region, &self.outsecs[section]);
        let plan = self.plan(section);
        if raw_noload
            || self.inputs.empty_backend_orphan(&self.outsecs[section])
            || self
                .inputs
                .restore_empty_cursor((section, plan), &self.outsecs[section], |id| {
                    !self.body_assignments.contains_key(&id)
                })
        {
            self.dot = before;
        }
        if vma_region.is_none()
            && self
                .inputs
                .resume_empty_output(&self.outsecs[section], plan)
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
            let explicit_region = declared_in(self.inputs, &self.regions, output)?;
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
                && needs_region(self.inputs, &self.regions, &self.outsecs[section])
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
            let region = bald_layout_script_regions::orphan_in(
                self.inputs,
                &self.regions,
                (section, self.current_region, self.implicit_region(section)?),
            )?;
            if region.is_none() && needs_region(self.inputs, &self.regions, &self.outsecs[section])
            {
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
            self.outsecs[section].align = self.outsecs[section].align.max(declared_align);
        }
        if let Some(Command::Output(output)) = cmd.and_then(|index| script.commands().get(index))
            && (output.addr.is_some()
                || start.is_some()
                || (output.overlay.is_some() && self.overlay.group == output.overlay))
        {
            align = match &output.align {
                Some(_) if !self.inputs.lld => declared_align,
                Some(_) => 1,
                None => align.min(1u64 << self.dot.trailing_zeros().min(63)),
            };
        } else if start.is_some() {
            align = 1;
        }
        if self.inputs.lld && is_tbss(&self.outsecs[section]) {
            self.dot = self.dot.max(self.loads.tls_bss_end);
        }
        self.dot = insert_dot(
            self.inputs,
            &self.loads,
            &self.outsecs[section],
            vma_region,
            self.dot,
        )?;
        let unaligned = self.dot;
        self.dot = align_up(self.dot, align);
        self.outsecs[section].addr = self.dot;
        self.placed[section] = true;
        Ok((declared_align, vma_region, self.dot.wrapping_sub(unaligned)))
    }
    fn implicit_region(&self, section: usize) -> Result<Option<usize>> {
        if self.inputs.relocatable && self.inputs.lld {
            return Ok(None);
        }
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
                    defined_at: inputs.definition_facts(Some(id)),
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
            return Err(invalid(format!("linker script: {message}")));
        }
        if let Some((_, from, to)) = output.moved_back {
            return Err(invalid(format!(
                "linker script: {}: `.` moved backwards, from {from:#x} to {to:#x}",
                String::from_utf8_lossy(&self.outsecs[section].name)
            )));
        }
        let tail = self
            .inputs
            .injected_tails
            .get(section)
            .copied()
            .unwrap_or(0);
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
                    (&assignment.expr, Some(assignment)),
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
        if self.inputs.lld && self.inputs.relocatable {
            pass::partial_lma(
                &mut self.outsecs[section],
                (command, self.inputs),
                (&mut self.overlay, &mut self.dot),
            );
            return Ok(());
        }
        let script = self.inputs.layout.sections;
        let plan = self.plan(section);
        let output = command
            .and_then(|index| script.commands().get(index))
            .and_then(Command::output);
        let (address, size) = (self.outsecs[section].addr, self.outsecs[section].size);
        if !is_tbss(&self.outsecs[section]) && address.checked_add(size).is_none() {
            return Err(invalid(format!(
                "linker script: cannot move location counter backwards: section `{}' at \
                 {address:#x} of size {size:#x} runs past the end of the address space",
                String::from_utf8_lossy(&self.outsecs[section].name)
            )));
        }
        let allocated = self.outsecs[section].flags & SHF_ALLOC != 0;
        let overlay_group = output.and_then(|output| output.overlay);
        let in_overlay = overlay_group.is_some() && overlay_group == self.overlay.group;
        let at_value = output
            .and_then(|o| o.at.as_ref())
            .map(|e| self.eval(e, if self.inputs.lld { address } else { 0 }))
            .transpose()?;
        let declared = match output {
            Some(output) => declared_in(self.inputs, &self.regions, output)?,
            None => bald_layout_script_regions::orphan_in(
                self.inputs,
                &self.regions,
                (section, self.current_region, None),
            )?,
        };
        let (tracking_region, lma_region) = pass::load_region(
            output.filter(|_| !self.inputs.relocatable || !self.inputs.lld),
            script,
            &self.regions,
            self.loads.previous,
            (declared, vma_region),
            (allocated, in_overlay),
        )?;
        let last = self.loads.last[region_slot(vma_region)]
            .filter(|_| !self.inputs.lld || self.loads.previous == Some((vma_region, lma_region)));
        pass::warn_inherited_backwards(
            script,
            (&self.outsecs[section], output),
            &self.overlay,
            (at_value, lma_region, last),
        );
        let lma = pass::load_address(
            (&self.outsecs[section], output),
            &self.overlay,
            &self.regions,
            (vma_region, lma_region),
            (at_value, last),
            (self.inputs.relocatable, self.inputs.lld),
            (padding, declared_align),
        );
        self.outsecs[section].lma = Lma::new(if self.inputs.lld && self.inputs.layout.headerless {
            address
        } else {
            (self.load_lmas.as_mut()).map_or(lma, |groups| groups.place(section, address, lma))
        });
        pass::note_input_load(
            (script, plan),
            &mut self.loads,
            &self.outsecs[section],
            (vma_region, tracking_region, lma_region),
            (address, lma),
        );
        if self
            .inputs
            .restore_empty_cursor((section, plan), &self.outsecs[section], |id| {
                !self.body_assignments.contains_key(&id)
            })
        {
            self.dot = address;
            return Ok(());
        }
        if pass::finish_empty_load(
            self.inputs,
            &self.outsecs[section],
            output,
            (&mut self.loads, &mut self.dot),
            (vma_region, tracking_region, lma_region),
        ) {
            return Ok(());
        }
        let tracked = allocated
            && !is_tbss(&self.outsecs[section])
            && (size != 0
                || last.map_or(address != lma, |(last_vma, _)| address >= last_vma)
                || (overlay_group.is_some() && !in_overlay));
        if tracked && (self.inputs.lld || lma_region.is_none()) {
            self.loads.last[region_slot(vma_region)] = Some((address, lma));
        }
        if allocated || script.lld || output.is_some_and(|o| !o.nonalloc) {
            self.loads.previous = Some((tracking_region, lma_region));
        }
        if self.inputs.empty_backend_orphan(&self.outsecs[section]) {
            return Ok(());
        }
        if let Some(index) = lma_region
            && size != 0
            && (self.inputs.lld || contains_address(&self.regions[index], lma))
            && (!self.outsecs[section].is_nobits()
                || self.inputs.lld
                || output.is_some_and(|o| o.align_with_input))
        {
            let shared = self.inputs.lld && lma_region == vma_region;
            self.regions[index].cursor = lma.saturating_add(
                if shared || !self.inputs.lld && is_tbss(&self.outsecs[section]) {
                    0
                } else {
                    size
                },
            );
            self.region_checks
                .check(&self.regions[index], index, &self.outsecs[section].name);
        }
        self.current_region = vma_region;
        self.region_checks.assigned(
            &mut self.regions,
            vma_region,
            &self.outsecs[section],
            script.lld,
            overlay_group.is_some(),
        )?;
        if overlay_group.is_some() && !in_overlay {
            self.overlay.explicit_lma =
                at_value.is_some() || output.is_some_and(|o| o.lma_region.is_some());
        }
        bald_layout_script_output::advance_cursor(
            &mut self.overlay,
            &mut self.dot,
            overlay_group,
            (address, lma, size),
            !bald_layout_script_output::cursor_tbss(&self.outsecs[section], self.inputs.lld),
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
        Ok(self.eval_in((expression, None), dot, None)?.0)
    }
    fn eval_in(
        &self,
        (expression, assignment): (&Expr, Option<&bald_script_expr::Assign>),
        dot: u64,
        section: Option<&SectionRef>,
    ) -> Result<(u64, SymbolSection)> {
        let environment = LayoutEnv {
            relocatable: self.inputs.relocatable,
            assignment: assignment.map(|assignment| assignment.name.as_bytes()),
            defined_at: self.inputs.definition_facts(assignment.map(|a| a.id)),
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
        environment.capture_type_choice(&self.type_choices, assignment.map(|a| a.id), expression);
        eval_assignment(
            expression,
            &environment,
            section,
            self.inputs.reuse,
            assignment.is_some_and(|assignment| assignment.is_dot()),
        )
        .or_else(|error| bald_layout_script_early::defer(expression, &environment, error))
        .map_err(|message| anyhow::anyhow!("linker script: {message}"))
    }
    fn define(
        &mut self,
        name: &[u8],
        (value, section): (u64, SymbolSection),
        context: Option<&SectionRef>,
    ) {
        let section = bald_layout_script_regions::bind_value(
            &mut self.dot_sections,
            self.inputs,
            self.outsecs,
            &self.placed,
            name,
            section,
            context,
        );
        self.symbols.insert(name.to_vec(), value);
        self.symbol_sections.insert(name.to_vec(), section);
    }
    fn finish(mut self, defer_regions: bool, arch: bald_elf_types::Arch) -> Result<PassResult> {
        pass::validate_phdr_names(self.inputs, self.outsecs)?;
        self.region_checks
            .finish_in(&self.regions, defer_regions, self.inputs.layout.sections)?;
        self.dot_sections.finish_pending(&mut self.symbol_sections);
        let mut replayed = Replayed::collect(
            self.replay,
            self.outsecs,
            self.commons_base,
            &self.absorbed,
            self.inputs.linker_made,
        )?;
        let laid = bald_layout_script_segments::finish(
            self.inputs,
            self.outsecs,
            &self.regions,
            &self.loads.assigned,
            (self.data_segment.get(), self.relro_end.get()),
            bald_layout_script_state::ScriptSymbols {
                values: &self.symbols,
                sections: &self.symbol_sections,
            },
            arch,
        )?;
        place_absorbed(self.outsecs, std::mem::take(&mut self.absorbed));
        self.empty.memory_cursor = Some(self.dot);
        replayed.empty = self.empty;
        replayed.type_choices = self.type_choices.into_inner();
        Ok(PassResult {
            address_diagnostics: laid.address_diagnostics,
            segments: laid.segments,
            file_offset: laid.file_end,
            image_end: laid.image_end,
            symbols: self.symbols,
            symbol_sections: self.symbol_sections,
            relro: laid.relro,
            replayed,
            regions: bald_layout_script_regions::spent(&self.regions),
            assigned_regions: self.loads.assigned,
            assertion_failures: self.assertion_failures.into_inner(),
        })
    }
}
