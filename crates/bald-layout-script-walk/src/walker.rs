use anyhow::{Context, Result};
use bald_address_domains::Lma;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::SHF_ALLOC;
use bald_error::invalid_invocation as invalid;
use bald_layout_bin_script::output_alignment;
use bald_layout_placement::Placement;
use bald_layout_script_defaults::provide;
use bald_layout_script_empty::EmptySections;
use bald_layout_script_order::events::{events, section_events};
use bald_layout_script_output::{is_tbss, pass, place_absorbed};
use bald_layout_script_phdr::LldLoadLmas as Lmas;
use bald_layout_script_regions::{
    RegionChecks, bind_value, declared_in, insert_dot, insert_entry, needs_region, replay, started_orphan_in,
};
use bald_layout_script_state::{Event, PassInputs, PassResult, Replayed};
use bald_layout_script_types::{ReplayOut, ScriptSecPlan, region_slot};
use bald_script_env::SectionRef;
use bald_script_eval_reuse::eval_assignment;
use bald_script_expr::{AssignId, Expr, eval::SymbolSection};
use bald_script_sections::{Command, SecCommand};
use bald_script_symbol_types::offsets::DotSections;
use bald_script_symbol_types::snapshots::{LoadTracking, Overlay, Region};
use rustc_hash::FxHashMap;
use std::cell::RefCell;
pub struct Walker<'pass, 'script, 'out, 'link> {
    outsecs: &'out mut [bald_layout_merge_types::OutputSection],
    placements: &'out mut [&'link mut [Placement]],
    inputs: &'pass PassInputs<'script>,
    body_assignments: FxHashMap<AssignId, bald_layout_script_body_index::BodyAssignment<'script>>,
    type_choices: RefCell<Option<Box<bald_script_type_choices::Choices>>>,
    plan_indices: Vec<usize>,
    symbols: FxHashMap<Vec<u8>, u64>,
    symbol_sections: FxHashMap<Vec<u8>, SymbolSection>,
    dot_sections: DotSections,
    absorbed: Vec<(bald_layout_merge_types::OutputSectionId, usize, u64)>,
    replay: Vec<ReplayOut>,
    local_dots: FxHashMap<AssignId, u64>,
    commons_base: Option<(bald_layout_merge_types::OutputSectionId, u64)>,
    effects: bald_layout_script_body_index::data::EvaluationEffects,
    placed: Vec<bool>,
    regions: Vec<Region>,
    region_checks: RegionChecks,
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
        outsecs: &'out mut [bald_layout_merge_types::OutputSection],
        placements: &'out mut [&'link mut [Placement]],
        (inputs, arch): (&'pass PassInputs<'script>, bald_elf_types::Arch),
        default_cursor: Option<bald_layout_script_defaults::DefaultCursor>,
    ) -> Result<Self> {
        bald_layout_script_replay::validation::validate(outsecs, placements, inputs)?;
        bald_layout_script_early::check_pass(inputs, outsecs, arch)?;
        let sections = inputs.layout.sections;
        let body = bald_layout_script_body_index::build(sections, |a| inputs.unused_provide(a))?;
        let (effects, regions) =
            bald_layout_script_body_index::data::regions_and_effects(&inputs.layout, outsecs, inputs.headers_size)?;
        let (symbols, symbol_sections) = provide::initial(inputs, default_cursor.as_ref());
        Ok(Self {
            load_lmas: Lmas::for_pass(inputs, outsecs)?,
            loads: LoadTracking::new(regions.len(), inputs.lld && sections.insert().is_some()),
            regions,
            region_checks: RegionChecks::default(),
            body_assignments: body,
            type_choices: RefCell::new(None),
            plan_indices: bald_layout_script_body_index::pass_plan_indices(inputs, outsecs.len()),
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
            effects,
            placed: vec![false; outsecs.len()],
            dot: bald_layout_script_defaults::starting_dot(inputs)?,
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
            self.inputs.relocatable,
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
            self.handle_event(event, arch)?;
        }
        self.finish(defer_regions, arch)
    }
    fn handle_event(&mut self, event: Event, arch: bald_elf_types::Arch) -> Result<()> {
        let inputs = self.inputs;
        provide::enter(self.default_cursor.as_ref(), inputs, event, &mut self.symbols, &mut self.symbol_sections);
        let script = inputs.layout.sections;
        let cursor = self.default_cursor.as_ref();
        if let Some(dot) = cursor.and_then(|cursor| cursor.enter(event, &mut self.dot_sections, &mut self.reset_dot)) {
            self.dot = dot;
            self.section_resume = None;
        }
        match event {
            Event::Command(index) => {
                self.dot = insert_entry(inputs, self.outsecs, index, self.dot)?;
                let command = &script.commands()[index];
                if script.insert_trailing().start == index {
                    self.dot = 0;
                }
                if let Some(dot) = self.rejected_resume
                    && (matches!(command, Command::Output(_)) || matches!(command, Command::Assign(a) if a.is_dot()))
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
                    self.handle_command(index, arch)?;
                    self.ignored_dot = Some(self.dot);
                    self.dot = sizing;
                    if matches!(&script.commands()[index],Command::Assign(a) if a.is_dot()) {
                        self.handle_command(index, arch)?;
                    }
                    return Ok(());
                }
                if self.section_resume.is_some() {
                    match &script.commands()[index] {
                        Command::Assign(_) | Command::Assert(_, _) => self.section_resume = None,
                        Command::Output(o) if !inputs.lld && o.addr.is_none() && !inputs.body_symbols(o) => {}
                        Command::Output(_) => {
                            if !matches!(&script.commands()[index], Command::Output(o) if o.addr.is_some())
                                && let Some(resume) = self.section_resume.take()
                            {
                                self.dot = resume;
                            }
                        }
                        Command::Discard(_) => {}
                    }
                }
                self.handle_command(index, arch)
            }
            Event::Section(index, command) => {
                if let Some(command) = command {
                    self.dot = insert_entry(inputs, self.outsecs, command, self.dot)?;
                }
                let (cursor, ignored) = ((self.dot, self.ignored_dot, self.section_resume), self.ignored_dot.take());
                if let Some(dot) = self.rejected_resume.take() {
                    self.dot = dot;
                }
                if !command.is_some_and(|c| matches!(&script.commands()[c], Command::Output(o) if o.addr.is_some()))
                    && let Some(resume) = self.section_resume.take()
                {
                    self.dot = resume;
                }
                let before = self.section_resume.unwrap_or(self.dot);
                if command.is_some_and(|c| matches!(&script.commands()[c], Command::Output(o) if o.addr.is_some())) {
                    self.section_resume = None;
                }
                let default_owned = inputs.default_owned_section(command, &self.outsecs[index]);
                if (!inputs.assign_addresses || default_owned) && self.outsecs[index].flags & SHF_ALLOC != 0 {
                    self.read_placed_section(index)?;
                } else {
                    self.place_section(index, command)?;
                }
                if inputs.layout.headerless
                    && !inputs.lld
                    && command.is_some_and(|c| matches!(&script.commands()[c], Command::Output(o) if o.noload))
                {
                    self.section_resume = Some(before);
                }
                let resumes = inputs.resumes_counter(index, self.outsecs);
                if inputs.resume_empty_output(&self.outsecs[index], self.plan(index)) {
                    self.ignored_dot = ignored;
                    self.section_resume = ignored.or(self.section_resume).or(Some(before));
                }
                if inputs.lld && (resumes || is_tbss(&self.outsecs[index])) {
                    self.dot = before;
                } else if resumes {
                    self.section_resume.get_or_insert(self.ignored_dot.unwrap_or(before));
                }
                let output = &self.outsecs[index];
                let stripped = inputs.stripped_output(index, output);
                (self.dot, self.ignored_dot, self.section_resume) = inputs.removed_cursor(
                    output,
                    (stripped, before, ignored),
                    cursor,
                    (self.dot, self.ignored_dot, self.section_resume),
                );
                if inputs.ignored_after_removed(output, stripped, cursor.2.is_some()) {
                    (self.dot, self.ignored_dot, self.section_resume) = cursor;
                }
                if inputs.lld {
                    if !bald_layout_script_segments::lld::absent(output, script, &inputs.empty_retention)
                        && (output.inputs.any() || output.inputs.boundary() || !stripped)
                    {
                        self.dot_sections.lld_current = Some(index);
                    }
                } else if inputs.relocatable
                    && self.outsecs[index].size == 0
                    && self.outsecs[index].flags & SHF_ALLOC == 0
                    && command.is_some()
                {
                    self.dot_sections.finish_pending(&mut self.symbol_sections);
                }
                self.dot_sections.note(index, &self.outsecs[index], stripped, &mut self.symbol_sections);
                Ok(())
            }
        }
    }
    fn handle_command(&mut self, index: usize, arch: bald_elf_types::Arch) -> Result<()> {
        let inputs = self.inputs;
        if inputs.layout.sections.dropped(index) {
            if inputs.layout.sections.lld {
                return Ok(());
            }
            if let Command::Output(output) = &inputs.layout.sections.commands()[index] {
                let region = bald_layout_script_regions::absent_region(inputs, &self.regions, output)?;
                let (_, load) = bald_layout_script_regions::load_region(
                    Some(output),
                    inputs.layout.sections,
                    &self.regions,
                    self.loads.previous,
                    (region, region),
                    (true, false),
                )?;
                self.loads.previous = Some((region, load));
                let before = self.dot;
                self.dot = bald_script_rejected::walk(
                    &output.body,
                    self.dot,
                    inputs.layout.provided_symbols,
                    |command, dot| {
                        match command {
                            SecCommand::Assign(a) => {
                                let value =
                                    self.eval_in((&a.expr, Some(a)), dot, Some(&SectionRef::Undefined), false)?;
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
        match &inputs.layout.sections.commands()[index] {
            Command::Assign(assignment) => {
                if inputs.unused_provide(assignment)
                    || self.default_cursor.as_ref().is_some_and(|c| c.provided(assignment, inputs))
                {
                    return Ok(());
                }
                if !assignment.is_dot() && assignment.name.strip_leading(b'_') == b"end" {
                    self.dot_sections.found_end = true;
                }
                let result = self
                    .eval_in((&assignment.expr, Some(assignment)), self.dot, None, false)
                    .with_context(|| format!("the assignment to `{}`", assignment.name))?;
                if assignment.is_dot() {
                    self.dot_sections.prefer_next = !inputs.lld || result.0 != self.dot;
                    self.dot = result.0;
                    bald_layout_script_defaults::insert_bounds(
                        inputs,
                        arch,
                        self.outsecs,
                        index,
                        self.dot,
                        &mut self.symbols,
                    );
                } else {
                    self.define(&assignment.name, result, None);
                }
            }
            Command::Assert(expression, message) => {
                if self.eval(expression, self.dot)? == 0 {
                    self.effects.assertions.borrow_mut().push(message.as_bytes().to_vec());
                }
            }
            Command::Output(output) => {
                let (before, inputs) = (self.dot, inputs);
                let assigns = output
                    .body
                    .iter()
                    .filter_map(|command| command.assign().filter(|a| !a.is_dot() && !inputs.unused_provide(a)));
                let region = bald_layout_script_regions::absent_region(inputs, &self.regions, output)?;
                let default_region = !inputs.lld
                    && !self.regions.is_empty()
                    && region.is_none()
                    && output.addr.is_none()
                    && assigns.clone().next().is_some();
                let start = if output.overlay.is_some() && output.overlay == self.overlay.group {
                    self.overlay.vma
                } else if default_region || output.overwrite_orphan && output.nonalloc {
                    0
                } else if let Some(index) = region {
                    self.regions[index].cursor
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
                        if address { self.eval_address(expression, dot) } else { self.eval(expression, dot) }
                    },
                )?;
                self.empty.remember(
                    &output.name,
                    (body_dot, align),
                    inputs.lld
                        || inputs.empty_retention.has_statements(output)
                        || inputs.empty_retention.address_referenced(
                            inputs.layout.sections,
                            index,
                            self.outsecs.iter().filter_map(|o| o.script_index()),
                        ),
                );
                let load = bald_layout_script_regions::absent_load(
                    output,
                    &self.regions,
                    (at, align),
                    inputs.layout.sections,
                    &mut self.loads,
                    region,
                    output.overlay.is_some() && output.overlay == self.overlay.group,
                )?;
                self.empty.load_addresses.insert(output.name.to_vec(), load.unwrap_or(body_dot));
                let section = SectionRef::Name(output.name.clone());
                let owner = self
                    .default_cursor
                    .as_ref()
                    .and_then(|cursor| cursor.empty_owner(index, self.dot_sections.previous))
                    .or(self.dot_sections.previous);
                for assignment in assigns {
                    let result = self.eval_in((&assignment.expr, Some(assignment)), body_dot, Some(&section), false)?;
                    let result = bald_layout_script_defaults::empty_body(result, &section, inputs, owner);
                    self.define(&assignment.name, result, Some(&section));
                }
                if let Some(group) = output.overlay.filter(|&g| !inputs.lld || self.overlay.group == Some(g)) {
                    let last = &mut self.loads.last[region_slot(region)];
                    if load.is_none() && self.overlay.group != Some(group) {
                        self.loads.last_end[region_slot(region)] = Some(body_dot);
                    }
                    let member = (body_dot, load);
                    self.dot = pass::absent_overlay_member(&mut self.overlay, last, group, member);
                    return Ok(());
                }
                (self.dot, self.ignored_dot) = bald_layout_script_empty::absent_dot(
                    inputs.lld,
                    has_assignments,
                    output.addr.is_some() || has_assignments && (output.align.is_some() || output.region.is_some()),
                    if default_region { body_dot } else { before },
                    body_dot,
                    self.ignored_dot,
                );
                if inputs.resumes_empty_next(has_assignments, output) {
                    self.section_resume.get_or_insert(before);
                }
            }
            Command::Discard(_) => {}
        }
        Ok(())
    }
    fn read_placed_section(&mut self, section: usize) -> Result<()> {
        let cursor = (&self.loads, &mut self.dot);
        if replay(self.inputs, (self.outsecs, section), cursor)? {
            return self.place_section(section, self.outsecs[section].script_index());
        }
        let (address, size) = (self.outsecs[section].addr, self.outsecs[section].size);
        self.dot = address;
        self.placed[section] = true;
        self.replay_body(section)?;
        self.write_body_symbols(section, self.outsecs[section].script_index())?;
        self.place_lma(section, None, self.outsecs[section].align.max(1), None, 0, false)?;
        self.loads.record(section, None, &self.outsecs[section]);
        if !bald_layout_script_output::cursor_tbss(&self.outsecs[section], self.inputs.lld) {
            self.dot = address + size;
        }
        Ok(())
    }
    fn place_section(&mut self, section: usize, command: Option<usize>) -> Result<()> {
        let inputs = self.inputs;
        let (before, raw) = (self.dot, inputs.layout.headerless && !inputs.lld);
        let description = command.and_then(|c| inputs.layout.sections.commands().get(c));
        let raw_noload = raw && matches!(description, Some(Command::Output(o)) if o.noload);
        let (declared_align, vma_region, padding) = self.place_vma(section, command)?;
        if inputs.lld
            && description.and_then(Command::output).is_some_and(bald_layout_script_body_index::data::needs_lma)
        {
            self.place_lma(section, command, declared_align, vma_region, padding, true)?;
        }
        self.replay_body(section)?;
        self.write_body_symbols(section, command)?;
        self.place_lma(section, command, declared_align, vma_region, padding, false)?;
        if inputs.lld && is_tbss(&self.outsecs[section]) {
            self.loads.tls_bss_end = pass::tls_bss_end(&self.outsecs[section])?;
        }
        self.loads.record(section, vma_region, &self.outsecs[section]);
        let plan = self.plan(section);
        if inputs.removed_addressed_output(section, &self.outsecs[section]) {
            self.ignored_dot = Some(before);
        }
        self.section_resume = raw_noload.then_some(before).or(self.section_resume);
        if inputs.empty_backend_orphan(&self.outsecs[section])
            || inputs.restore_empty_cursor((section, plan), &self.outsecs[section], |id| {
                !self.body_assignments.contains_key(&id)
            })
        {
            self.dot = before;
        }
        if vma_region.is_none() && inputs.resume_empty_output(&self.outsecs[section], plan) {
            self.section_resume = Some(before);
        }
        if !inputs.lld
            && !self.regions.is_empty()
            && vma_region.is_none()
            && description.and_then(Command::output).is_some_and(|o| o.addr.is_none() && o.region.is_none())
            && !self.outsecs[section].inputs.any()
            && plan.is_some_and(ScriptSecPlan::flagless)
        {
            self.dot = self.outsecs[section].addr + self.outsecs[section].size;
            self.section_resume = None;
        }
        Ok(())
    }
    fn place_vma(&mut self, section: usize, cmd: Option<usize>) -> Result<(u64, Option<usize>, u64)> {
        let inputs = self.inputs;
        let script = inputs.layout.sections;
        let mut align = self.outsecs[section].align.max(1);
        if inputs.relocatable
            && let Some(plan) = self.plan(section).filter(|p| p.subalign.is_some())
        {
            align = plan.natural_alignment(inputs.linker_made);
        }
        if let Some(e) = cmd.and_then(|c| script.commands()[c].output()).and_then(|o| o.subalign.as_ref()) {
            let subalign = output_alignment(self.subalign(e, self.dot)?, inputs.lld)?;
            let header = self.plan(section).map_or(1, |p| p.header_alignment(inputs.linker_made, subalign, inputs.lld));
            if !inputs.relocatable || inputs.lld {
                align = header;
            }
            self.outsecs[section].align = header;
        }
        let mut declared_align = 1;
        let vma_region;
        let start = self.outsecs[section]
            .script_name_primary
            .then(|| script.overrides().section(&self.outsecs[section].name))
            .flatten();
        if inputs.lld && self.outsecs[section].flags & SHF_ALLOC == 0 {
            self.dot = 0;
            vma_region = None;
        } else if let Some(Command::Output(output)) = cmd.and_then(|index| script.commands().get(index)) {
            let default_region = !inputs.lld
                && !self.regions.is_empty()
                && output.region.is_none()
                && output.addr.is_none()
                && start.is_none()
                && !self.outsecs[section].inputs.any()
                && self.plan(section).is_some_and(ScriptSecPlan::flagless);
            let fixed_address = output.addr.is_some() || start.is_some();
            let explicit_region = declared_in(inputs, &self.regions, output)?;
            let implicit_region = if !default_region && explicit_region.is_none() && (!fixed_address || inputs.lld) {
                self.implicit_region(section)?
            } else {
                None
            };
            if !default_region
                && explicit_region.is_none()
                && implicit_region.is_none()
                && (!fixed_address || inputs.lld)
                && !(output.overlay.is_some() && self.overlay.group == output.overlay)
                && needs_region(inputs, &self.regions, &self.outsecs[section])
            {
                bald_layout_script_regions::missing(&self.outsecs[section].name)?;
            }
            if default_region {
                self.dot = 0;
                vma_region = None;
            } else if let Some(start) = start {
                self.dot = start;
                vma_region = if inputs.lld { explicit_region.or(implicit_region) } else { explicit_region };
            } else if let Some(address) = output.addr.as_ref().filter(|_| fixed_address) {
                self.dot = self.eval_address(address, self.dot)?;
                vma_region = explicit_region.or(implicit_region);
            } else if output.overlay.is_some() && self.overlay.group == output.overlay {
                self.dot = self.overlay.vma;
                vma_region = explicit_region;
            } else if let Some(index) = explicit_region.or(implicit_region) {
                if !(inputs.lld && is_tbss(&self.outsecs[section])) {
                    self.dot = self.regions[index].cursor;
                }
                vma_region = Some(index);
            } else {
                if output.overwrite_orphan && script.default_precedes && output.addr.is_none() {
                    self.dot = self.outsecs[section].addr;
                }
                vma_region = None;
            }
            if output.overwrite_orphan && !fixed_address && self.outsecs[section].flags & SHF_ALLOC == 0 {
                self.dot = 0;
            }
            if !fixed_address && let Some(address) = &output.addr {
                self.dot = self.eval_address(address, self.dot)?;
            }
        } else if let Some(start) = start {
            self.dot = start;
            let implicit = if inputs.lld { self.implicit_region(section)? } else { None };
            vma_region = started_orphan_in(inputs, &self.regions, (section, self.current_region, implicit))?;
        } else if inputs.relocatable {
            if !inputs.lld {
                self.dot = 0;
            }
            vma_region = None;
        } else if script.default_precedes && self.regions.is_empty() {
            self.dot = self.outsecs[section].addr;
            vma_region = None;
        } else {
            let region = bald_layout_script_regions::orphan_in(
                inputs,
                &self.regions,
                (section, self.current_region, self.implicit_region(section)?),
            )?;
            if region.is_none() && needs_region(inputs, &self.regions, &self.outsecs[section]) {
                bald_layout_script_regions::missing(&self.outsecs[section].name)?;
            }
            vma_region = region;
            if let Some(index) = vma_region {
                self.dot = self.regions[index].cursor;
            }
        }
        if let Some(Command::Output(output)) = cmd.and_then(|index| script.commands().get(index)) {
            if let Some(expression) = &output.align {
                declared_align = output_alignment(self.eval(expression, self.dot)?, inputs.lld)?;
            }
            let header = if !inputs.lld && output.subalign.is_some() { 1 } else { declared_align };
            align = align.max(header);
            self.outsecs[section].align = self.outsecs[section].align.max(header);
        }
        // Default LLD INSERT replay retains its input alignment.
        if let Some(Command::Output(output)) = cmd.and_then(|index| script.commands().get(index))
            && (inputs.assign_addresses || !inputs.lld)
            && (output.addr.is_some()
                || start.is_some()
                || (output.overlay.is_some() && self.overlay.group == output.overlay))
        {
            align = match &output.align {
                Some(_) if !inputs.lld => declared_align,
                Some(_) => 1,
                None => align.min(1u64 << self.dot.trailing_zeros().min(63)),
            };
        } else if start.is_some() {
            align = 1;
        }
        if inputs.lld && is_tbss(&self.outsecs[section]) {
            self.dot = self.dot.max(self.loads.tls_bss_end);
        }
        self.dot = insert_dot(inputs, &self.loads, (self.outsecs, section), vma_region, self.dot)?;
        let unaligned = self.dot;
        self.dot = align_up(self.dot, align);
        self.outsecs[section].addr = self.dot;
        self.placed[section] = true;
        Ok((declared_align, vma_region, self.dot.wrapping_sub(unaligned)))
    }
    fn implicit_region(&self, section: usize) -> Result<Option<usize>> {
        bald_layout_script_body_index::data::implicit_region(
            self.inputs,
            &self.regions,
            &self.outsecs[section],
            self.plan(section).is_some_and(|p| p.memory_eligible),
        )
    }
    fn replay_body(&mut self, section: usize) -> Result<()> {
        let inputs = self.inputs;
        let Some(plan) = self.plan(section).filter(|plan| {
            inputs.assign_addresses || plan.address_sensitive || inputs.layout.sections.insert().is_some()
        }) else {
            return Ok(());
        };
        let subalign = self.outsecs[section]
            .script_index()
            .and_then(|c| inputs.layout.sections.commands()[c].output())
            .and_then(|o| o.subalign.as_ref())
            .map(|e| self.subalign(e, self.outsecs[section].addr).and_then(|v| output_alignment(v, inputs.lld)))
            .transpose()?;
        let adjusted = bald_layout_script_body_index::data::subalignment(plan, subalign);
        let plan = adjusted.as_ref();
        let section_address = self.outsecs[section].addr;
        let mut eval_error = None;
        let mut body_symbols = FxHashMap::default();
        let output = {
            let mut set_dot = |id: AssignId, dot: u64| -> Option<u64> {
                let (name, expression) = self.body_assignments.get(&id)?;
                let environment = bald_layout_script_state::LayoutEnv {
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
                    asserts: Some(&self.effects.assertions),
                    outsecs: self.outsecs,
                    placed: &self.placed,
                    regions: &self.regions,
                    prev: inputs.previous_sections,
                    objsyms: inputs.layout.object_symbols,
                    relro_end: &self.effects.relro_end,
                    dataseg: &self.effects.data_segment,
                    headers_used: &self.effects.headers_used,
                    prev_relro_len: inputs.previous_relro_len,
                    headers_size: inputs.headers_size * u64::from(!inputs.layout.headerless),
                    page: inputs.layout.page,
                    empty: &self.empty,
                };
                if name.is_none() && bald_layout_script_early::pending_dot(expression, &environment) {
                    return Some(dot);
                }
                let result = eval_assignment(
                    expression,
                    &environment,
                    Some(&SectionRef::Output(section as u32)),
                    inputs.reuse,
                    name.is_none(),
                );
                let result =
                    match result.or_else(|error| bald_layout_script_early::defer(expression, &environment, error)) {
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
        let tail = inputs.injected_tails.get(section).copied().unwrap_or(0);
        inputs.update_output_size(plan, self.outsecs, &output, tail);
        self.absorbed.extend(output.synthetic.iter().map(|&(id, offset)| (id, section, offset)));
        self.local_dots.extend(output.dots.iter().map(|dot| (dot.assignment, dot.offset)));
        if let Some(base) = output.commons_base {
            self.commons_base = Some((bald_layout_merge_types::OutputSectionId::from_usize_unchecked(section), base));
        }
        self.replay.push(output);
        Ok(())
    }
    fn write_body_symbols(&mut self, section: usize, command: Option<usize>) -> Result<()> {
        let inputs = self.inputs;
        let Some(Command::Output(output)) = command.and_then(|index| inputs.layout.sections.commands().get(index))
        else {
            return Ok(());
        };
        let (address, size) = (self.outsecs[section].addr, self.outsecs[section].size);
        let context = Some(SectionRef::Output(section as u32));
        let mut data_site = 0;
        for command in &output.body {
            if let SecCommand::Data(data) = command {
                let site = self
                    .replay
                    .last()
                    .and_then(|r| r.data.get(data_site))
                    .filter(|site| site.command == data.id)
                    .map(|_| data_site);
                if let Some(index) = site {
                    data_site += 1;
                    if !bald_layout_script_body_index::data::needs_capture(
                        &data.expr,
                        inputs.lld,
                        self.outsecs[section].is_nobits(),
                    ) {
                        continue;
                    }
                    let value = self
                        .eval_in(
                            (&data.expr, None),
                            address + self.replay.last().unwrap().data[index].offset,
                            None,
                            true,
                        )?
                        .0;
                    self.replay.last_mut().unwrap().data[index].value = Some(value);
                }
            }
            if let SecCommand::Assign(assignment) = command
                && !assignment.is_dot()
                && !inputs.unused_provide(assignment)
            {
                let offset = self
                    .local_dots
                    .get(&assignment.id)
                    .or_else(|| inputs.dots.get(&assignment.id))
                    .copied()
                    .unwrap_or(size);
                let result =
                    self.eval_in((&assignment.expr, Some(assignment)), address + offset, context.as_ref(), false)?;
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
        provisional: bool,
    ) -> Result<()> {
        let inputs = self.inputs;
        if inputs.lld && inputs.relocatable {
            pass::partial_lma(&mut self.outsecs[section], (command, inputs), (&mut self.overlay, &mut self.dot));
            return Ok(());
        }
        let script = inputs.layout.sections;
        let plan = self.plan(section);
        let output = command.and_then(|index| script.commands().get(index)).and_then(Command::output);
        let (address, size) = (self.outsecs[section].addr, self.outsecs[section].size);
        bald_layout_script_regions::validate_extent(&self.outsecs[section])?;
        let allocated = self.outsecs[section].flags & SHF_ALLOC != 0;
        let overlay_group = output.and_then(|output| output.overlay);
        let in_overlay = overlay_group.is_some() && overlay_group == self.overlay.group;
        let at_value = output
            .and_then(|o| o.at.as_ref())
            .map(|e| self.eval(e, if inputs.lld { address } else { 0 }))
            .transpose()?;
        let declared = match output {
            Some(output) => declared_in(inputs, &self.regions, output)?,
            None => bald_layout_script_regions::orphan_in(inputs, &self.regions, (section, self.current_region, None))?,
        };
        let (tracking_region, lma_region) = bald_layout_script_regions::load_region(
            output.filter(|_| !inputs.relocatable || !inputs.lld),
            script,
            &self.regions,
            self.loads.previous,
            (declared, vma_region),
            (allocated, in_overlay),
        )?;
        let last = bald_layout_script_regions::load_history(
            &self.loads,
            &self.overlay,
            (vma_region, lma_region, declared),
            (inputs.lld, in_overlay),
            self.outsecs[section].perm(),
        );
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
            (vma_region, lma_region, self.loads.previous.is_some_and(|(_, load)| load.is_some())),
            (at_value, last, self.loads.last_end[region_slot(vma_region)]),
            (inputs.relocatable, inputs.lld, script.insert().is_some(), pass::started(&self.outsecs[section], script)),
            (padding, declared_align),
        );
        if provisional {
            self.outsecs[section].lma = Lma::new(lma);
            return Ok(());
        }
        self.outsecs[section].lma = Lma::new(if inputs.lld && inputs.layout.headerless {
            address
        } else {
            (self.load_lmas.as_mut()).filter(|_| size != 0).map_or(lma, |groups| groups.place(section, address, lma))
        });
        let outsec = &self.outsecs[section];
        pass::note_input_load(
            (script, plan),
            &mut self.loads,
            outsec,
            (vma_region, tracking_region, lma_region),
            (address, lma),
        );
        if !(inputs.lld && overlay_group.is_some())
            && inputs.restore_empty_cursor((section, plan), outsec, |id| !self.body_assignments.contains_key(&id))
        {
            if !inputs.lld {
                self.loads.previous = Some((tracking_region, lma_region));
            }
            self.dot = address;
            return Ok(());
        }
        if pass::finish_empty_load(
            inputs,
            outsec,
            output,
            (&mut self.loads, &mut self.dot),
            (vma_region, tracking_region, lma_region),
        ) {
            return Ok(());
        }
        let tracked = allocated
            && (inputs.lld || !is_tbss(outsec))
            && (size != 0
                || inputs.lld
                || last.map_or(address != lma, |(last_vma, _)| address >= last_vma)
                || (overlay_group.is_some() && !in_overlay));
        if tracked && (inputs.lld || lma_region.is_none()) {
            self.loads.last[region_slot(vma_region)] = Some((address, lma));
            self.loads.last_end[region_slot(vma_region)] = Some(lma.wrapping_add(size));
        }
        if allocated || script.lld || output.is_some_and(|o| !o.nonalloc) {
            self.loads.previous = Some((tracking_region, lma_region));
        }
        if inputs.empty_backend_orphan(outsec) {
            return Ok(());
        }
        bald_layout_script_regions::advance_load_region(
            &mut self.regions,
            &mut self.region_checks,
            outsec,
            output,
            (vma_region, lma_region),
            (inputs.lld, allocated),
            (padding, lma),
        );
        self.current_region = vma_region;
        self.region_checks.assigned(&mut self.regions, vma_region, outsec, script.lld, overlay_group.is_some())?;
        if overlay_group.is_some() && !in_overlay {
            self.overlay.explicit_lma = at_value.is_some() || output.is_some_and(|o| o.lma_region.is_some());
        }
        bald_layout_script_output::advance_cursor(
            &mut self.overlay,
            &mut self.dot,
            overlay_group,
            (address, lma, size),
            !bald_layout_script_output::cursor_tbss(outsec, inputs.lld),
        )
        .map_err(|error| bald_error::invalid_invocation(format!("{}: {error}", String::from_utf8_lossy(&outsec.name))))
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
    fn subalign(&self, expression: &Expr, dot: u64) -> Result<u64> {
        if self.inputs.lld {
            bald_layout_script_body_index::subalign::evaluate(expression, &self.inputs.layout, self.outsecs)
        } else {
            self.eval(expression, dot)
        }
    }
    fn eval(&self, expression: &Expr, dot: u64) -> Result<u64> {
        Ok(self.eval_in((expression, None), dot, None, false)?.0)
    }
    fn eval_in(
        &self,
        (expression, assignment): (&Expr, Option<&bald_script_expr::Assign>),
        dot: u64,
        section: Option<&SectionRef>,
        data: bool,
    ) -> Result<(u64, SymbolSection)> {
        bald_layout_script_body_index::data::evaluate_current(
            self.inputs,
            (expression, assignment, dot, section, data),
            (&self.symbols, &self.symbol_sections),
            (self.outsecs, &self.placed),
            (&self.regions, &self.empty),
            &self.effects,
            (&self.type_choices, self.dot_sections.owner(self.inputs.lld, self.empty.next_section)),
        )
    }
    fn define(&mut self, name: &[u8], (value, section): (u64, SymbolSection), context: Option<&SectionRef>) {
        let section =
            bind_value(&mut self.dot_sections, self.inputs, self.outsecs, &self.placed, name, section, context);
        self.symbols.insert(name.to_vec(), value);
        self.symbol_sections.insert(name.to_vec(), section);
    }
    fn finish(mut self, defer_regions: bool, arch: bald_elf_types::Arch) -> Result<PassResult> {
        let inputs = self.inputs;
        pass::validate_phdr_names(inputs, self.outsecs)?;
        self.region_checks.finish_in(&self.regions, defer_regions, inputs.layout.sections)?;
        self.dot_sections.finish_pending(&mut self.symbol_sections);
        let mut replayed =
            Replayed::collect(self.replay, self.outsecs, self.commons_base, &self.absorbed, inputs.linker_made)?;
        let laid = bald_layout_script_segments::finish(
            inputs,
            self.outsecs,
            &self.regions,
            &self.loads.assigned,
            (self.effects.segment_bounds(), self.effects.headers_used.get()),
            bald_layout_script_state::ScriptSymbols { values: &self.symbols, sections: &self.symbol_sections },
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
            assertion_failures: self.effects.assertions.into_inner(),
        })
    }
}
