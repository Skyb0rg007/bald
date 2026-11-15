use bald_input_origin::Source;
use bald_script_decls::{AddressOverrides, Insert, MemoryRegion, PhdrDecl};
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_file_match::FilePattern;
use bald_script_linker_made::default_input;
use bald_script_name::Name;
use bald_script_spec_index::{SpecAt, SpecIndex, name_bit, pattern_bits};
use bald_symbol_pattern::Pattern;
bald_id::define_u32_id! {
    /// Document-order identity of an input-section specification.
    pub struct InputSpecId;
}
use bald_script_sort_kind::{FileSort, SortKind};
#[derive(Clone, Debug)]
pub struct InputSpec {
    /// Script-wide encounter order across files, preserving hot/cold pattern order.
    pub rank: InputSpecId,
    pub file: FilePattern,
    /// `EXCLUDE_FILE(...)`: files this spec skips.
    pub exclude: Vec<FilePattern>,
    pub sections: Vec<Pattern>,
    /// `*(COMMON)`: this spec also claims allocated common symbols.
    pub common: bool,
    /// `KEEP(...)`: the sections it matches survive `--gc-sections`.
    pub keep: bool,
    /// `SORT...(...)`: how the matched sections are ordered.
    pub sort: SortKind,
    /// Sort and SORT_NONE scope for each section pattern.
    pub pattern_sorts: Vec<(SortKind, bool)>,
    /// `SORT(file)(...)`: how the files they come from are ordered.
    pub file_sort: FileSort,
    /// `INPUT_SECTION_FLAGS(...)`: flags an input section must have, and
    /// flags it must not (the `!` forms).
    pub want_flags: u64,
    pub reject_flags: u64,
}
impl InputSpec {
    #[inline]
    pub fn matches(&self, file: Source<'_>, section: &[u8], flags: u64) -> bool {
        if self.file.scopes().is_none_or(|scope| !scope.has_file_exclusions()) {
            return self.matches_flags(flags)
                && self.sections.iter().any(|pattern| pattern.matches(section))
                && self.matches_file(file);
        }
        self.matches_flags(flags)
            && self.matches_file(file)
            && self.sections.iter().enumerate().any(|(index, pattern)| {
                pattern.matches(section) && self.file.scopes().is_none_or(|scope| scope.section_matches(index, file))
            })
    }
    #[inline]
    pub fn matches_file<'f>(&self, file: impl Into<Source<'f>>) -> bool {
        if self.file.is_any() && self.exclude.is_empty() {
            return true;
        }
        let file = file.into();
        if self.exclude.iter().any(|p| p.matches_exclusion(file)) {
            return false;
        }
        self.file.matches(file)
    }
    pub fn matches_flags(&self, flags: u64) -> bool {
        flags & self.want_flags == self.want_flags && flags & self.reject_flags == 0
    }
    #[inline]
    pub fn file_sensitive(&self) -> bool {
        !self.file.is_any()
            || !self.exclude.is_empty()
            || self.file.scopes().is_some_and(|scope| scope.has_file_exclusions())
    }
    pub fn add_section(&mut self, name: &str, exclusions: Vec<FilePattern>) {
        let pattern = Pattern::parse(name);
        self.add_pattern(pattern, exclusions);
    }
    pub fn add_pattern(&mut self, pattern: Pattern, exclusions: Vec<FilePattern>) {
        if pattern.matches(b"COMMON") {
            self.add_common(exclusions.clone());
        }
        if !exclusions.is_empty() {
            self.file.scopes_mut().add_section(self.sections.len(), exclusions);
        }
        self.sections.push(pattern);
        self.pattern_sorts.push((SortKind::None, false));
    }
    pub fn add_common(&mut self, exclusions: Vec<FilePattern>) {
        if !exclusions.is_empty() || self.file.scopes().is_some() {
            self.file.scopes_mut().add_common(self.common, exclusions);
        }
        self.common = true;
    }
    #[inline]
    pub fn matches_common_file(&self, file: Source<'_>) -> bool {
        self.matches_file(file) && self.file.scopes().is_none_or(|scope| scope.common_matches(file))
    }
}
const _: () = assert!(
    std::mem::size_of::<InputSpec>()
        == std::mem::size_of::<FilePattern>() + 3 * std::mem::size_of::<Vec<Pattern>>() + 32
);
fn spec_index(commands: &[Command], source_order: bool) -> (SpecIndex, bool, bool) {
    let classes = commands.iter().filter_map(Command::output).any(|output| output.class_reference);
    let mut idx = SpecIndex::default();
    let mut unconditional = rustc_hash::FxHashSet::default();
    let mut sensitive = false;
    let mut common = false;
    for (ci, cmd) in commands.iter().enumerate() {
        match cmd {
            Command::Discard(specs) => {
                for (ii, spec) in specs.iter().enumerate() {
                    sensitive |= spec.file_sensitive();
                    common |= spec.common;
                    idx.add(
                        SpecAt {
                            ordinary: true,
                            priority: if classes || source_order { spec.rank.index() } else { ci },
                            cmd_index: ci as u32,
                            item_index: ii,
                        },
                        &spec.sections,
                    );
                }
            }
            Command::Output(os) => {
                for (ii, c) in os.body.iter().enumerate() {
                    if let SecCommand::Input(spec) = c {
                        if classes && os.only_if_write.is_none() && !unconditional.insert((os.overwrite, spec.rank)) {
                            continue;
                        }
                        sensitive |= spec.file_sensitive();
                        common |= spec.common;
                        idx.add(
                            SpecAt {
                                ordinary: !os.overwrite,
                                priority: if classes || source_order { spec.rank.index() } else { ci },
                                cmd_index: ci as u32,
                                item_index: ii,
                            },
                            &spec.sections,
                        );
                    }
                }
            }
            Command::Assign(_) | Command::Assert(..) => {}
        }
    }
    idx.finish();
    (idx, sensitive, common)
}
fn relro_command_range(commands: &[Command]) -> std::ops::Range<usize> {
    let mut start = None;
    for (index, command) in commands.iter().enumerate() {
        if matches!(command, Command::Assign(assign) if assign.expr.marks_relro_end())
            || matches!(command, Command::Assert(expr, _) if expr.marks_relro_end())
        {
            return start.unwrap_or(index)..index;
        }
        if let Command::Assign(assign) = command
            && assign.expr.any(&|expr| matches!(expr, Expr::DataSegmentAlign(..)))
        {
            start = Some(index + 1);
        }
    }
    0..0
}

/// A command inside an output section's body.
#[derive(Clone, Debug)]
pub enum SecCommand {
    Assign(Assign),
    Input(InputSpec),
    /// BYTE/SHORT/LONG/QUAD data: little-endian at `.`, without extra alignment.
    Data(DataCommand),
    /// `FILL(e)`: the pattern padding takes from here on.
    Fill(Fill),
}
/// One `BYTE`/`SHORT`/`LONG`/`QUAD` command.
#[derive(Clone, Debug)]
pub struct DataCommand {
    /// Position among the script's data commands, in document order:
    /// binning records where each one lands, layout evaluates it there.
    pub id: bald_script_expr::DataCommandId,
    pub size: u8,
    pub expr: Expr,
}
/// Source-width padding bytes, repeated most significant byte first.
#[derive(Debug, Clone)]
pub struct Fill {
    pub bytes: Vec<u8>,
}
#[derive(Clone, Debug, Default)]
pub struct OutputSection {
    pub name: bald_script_name::Name,
    pub overwrite_orphan: bool,
    /// GNU section-ordering fragment followed by its default input selector.
    pub ordering_fragment: bool,
    /// This description takes input-selection precedence over SECTIONS.
    pub overwrite: bool,
    pub addr: Option<Expr>,
    /// `: ALIGN(n)` — the section's alignment, overriding the inputs' max.
    pub align: Option<Expr>,
    /// `: SUBALIGN(n)` — the alignment forced on every input section in it.
    pub subalign: Option<Expr>,
    /// `(NOLOAD)`: occupies address space, no file contents.
    pub noload: bool,
    /// `(READONLY)`: clear SHF_WRITE even for writable inputs.
    pub readonly: bool,
    pub sh_type: Option<u32>,
    pub type_expression: Option<Box<Expr>>,
    /// INFO, COPY, DSECT and OVERLAY output sections are not allocated.
    pub nonalloc: bool,
    pub raw_contents: bool,
    /// `> region`: the memory region the section's addresses come from.
    pub region: Option<bald_script_name::Name>,
    /// `AT > region`: the region its LOAD address comes from.
    pub lma_region: Option<bald_script_name::Name>,
    /// `AT(expr)`: an explicit load address.
    pub at: Option<Expr>,
    /// `ALIGN_WITH_INPUT`: the load address takes the same alignment padding
    /// as the address, so the two keep their distance.
    pub align_with_input: bool,
    /// `=fill`: what padding inside this section is made of.
    pub fill: Option<Fill>,
    /// `:name`: the declared segments this section belongs to. Empty means
    /// "the same ones as the section before it", which is ld's rule.
    pub phdrs: Vec<bald_script_name::Name>,
    /// `ONLY_IF_RO` / `ONLY_IF_RW`: the description accepts only read-only
    /// (false) or only writable (true) input sections. ld's own script
    /// declares `.eh_frame` twice this way, once in each segment.
    pub only_if_write: Option<bool>,
    /// A CLASS reference preserves its output header even after its inputs were consumed.
    pub class_reference: bool,
    /// Membership in an `OVERLAY` group: every section in one group runs at
    /// the same address and is stored at a different one, so a program can
    /// swap them in and out of the same memory.
    pub overlay: Option<u32>,
    /// The group's lead (first) member. It carries the group's address and
    /// load address, and its statement keeps the group's effects even when
    /// it is empty: GNU still positions the group, LLD keeps its header.
    pub overlay_lead: bool,
    /// `SPECIAL`: one of ppc32's per-PLT-ABI `.got`/`.plt` descriptions.
    pub special: bool,
    pub body: Vec<SecCommand>,
}
impl OutputSection {
    /// `.name ALIGN(n) :` only rounds `.` up, so it is an alignment
    /// rather than a placement, and a layout that does not own addresses can
    /// still honor it.
    #[expect(clippy::wildcard_enum_match_arm)]
    fn addr_align(&self) -> Option<&Expr> {
        match self.addr.as_ref()? {
            Expr::Align(None, a) => Some(a),
            Expr::Align(Some(v), a) if **v == Expr::Dot => Some(a),
            _ => None,
        }
    }
    /// Does the section ask to start at a particular address?
    pub fn has_fixed_addr(&self) -> bool {
        self.addr.is_some() && self.addr_align().is_none()
    }
    /// Both `: ALIGN(n)` and `.name ALIGN(n) :` alignments.
    pub fn alignments(&self) -> impl Iterator<Item = &Expr> {
        self.align.iter().chain(self.addr_align())
    }
}
#[derive(Clone, Debug)]
pub enum Command {
    Assign(Assign),
    Output(Box<OutputSection>),
    /// `/DISCARD/ : { ... }`
    Discard(bald_script_decls::Discard<InputSpec>),
    /// `ASSERT(cond, "message");` between output sections.
    Assert(Expr, bald_script_name::Name),
}
/// Where the script says an input section goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place<'a> {
    /// `/DISCARD/`: drop the section entirely.
    Discard,
    /// Into this output section, as the `rank`th input spec of the script.
    Into { name: &'a [u8], rank: InputSpecId, sort: SortKind, keep: bool },
}
impl Sections {
    /// The symbol assignments, when they are all this holds: no output
    /// section, `MEMORY`, `PHDRS` or `.` assignment. GNU ld adds such an
    /// implicit script's symbols to the link.
    pub fn only_assignments(&self) -> Option<Vec<&Assign>> {
        if !self.regions.is_empty() || !self.phdrs.is_empty() {
            return None;
        }
        self.commands
            .iter()
            .map(|command| match command {
                Command::Assign(a) if !a.is_dot() => Some(a),
                Command::Assign(_) | Command::Output(_) | Command::Discard(_) | Command::Assert(..) => None,
            })
            .collect()
    }
    /// The files input specs name literally (`crt0.o(.text)`), in script
    /// order. ld loads each when its statement walk reaches the spec, so
    /// one named by a script ahead of it on the command line loads first.
    pub fn named_files_bytes(&self) -> Vec<&[u8]> {
        if !self.file_sensitive {
            return Vec::new();
        }
        self.commands.iter().flat_map(Command::input_specs).filter_map(|spec| spec.file.named_file_bytes()).collect()
    }
    pub fn named_files(&self) -> Vec<std::borrow::Cow<'_, str>> {
        if !self.file_sensitive {
            return Vec::new();
        }
        (self.commands.iter()).flat_map(Command::input_specs).filter_map(|spec| spec.file.named_identity()).collect()
    }
}
impl SecCommand {
    pub fn input(&self) -> Option<&InputSpec> {
        match self {
            SecCommand::Input(spec) => Some(spec),
            SecCommand::Assign(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
        }
    }
    pub fn assign(&self) -> Option<&Assign> {
        match self {
            SecCommand::Assign(assign) => Some(assign),
            SecCommand::Input(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
        }
    }
}
impl Command {
    #[inline]
    pub fn output(&self) -> Option<&OutputSection> {
        match self {
            Command::Output(output) => Some(output),
            Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => None,
        }
    }
    pub fn phdrs(&self) -> &[bald_script_name::Name] {
        match self {
            Self::Output(output) => &output.phdrs,
            Self::Discard(discard) => &discard.phdrs,
            Self::Assign(_) | Self::Assert(..) => &[],
        }
    }
    /// The input descriptions of a `/DISCARD/` or output section, in order.
    pub fn input_specs(&self) -> impl Iterator<Item = &InputSpec> {
        let (specs, body): (&[InputSpec], &[SecCommand]) = match self {
            Command::Discard(specs) => (specs, &[]),
            Command::Output(output) => (&[], &output.body),
            Command::Assign(_) | Command::Assert(..) => (&[], &[]),
        };
        specs.iter().chain(body.iter().filter_map(SecCommand::input))
    }
}
fn command_bloom(cmd: &Command) -> u64 {
    (cmd.input_specs()).flat_map(|spec| spec.sections.iter()).fold(0, |bits, pattern| bits | pattern_bits(pattern))
}
pub type Classes = rustc_hash::FxHashMap<Name, bald_script_class_state::Class<InputSpec>>;
#[derive(Clone, Debug, Default)]
pub struct Sections {
    outputs: std::sync::OnceLock<rustc_hash::FxHashMap<Name, Vec<usize>>>,
    at_effects: std::sync::OnceLock<bald_layout_script_loadaddr::effects::Index>,
    pub cli_defined: bald_script_assignments::cli::Definitions,
    pub type_observations: std::sync::OnceLock<Option<Box<rustc_hash::FxHashSet<AssignId>>>>,
    pub assignment_dependencies: std::sync::OnceLock<bool>,
    pub classes: Option<Box<Classes>>,
    pub check_assignment_arithmetic: bool,
    pub lld: bool,
    pub pending_inserts: bool,
    /// Keep first-match input claims in source order when INSERT moves outputs.
    pub match_source_order: bool,
    pub noinhibit_exec: bool,
    has_deferred_types: bool,
    /// GNU positional sections follow the built-in descriptions.
    pub default_precedes: bool,
    /// GNU -r has no built-in COMMON allocation before positional descriptions.
    pub common_before_default: bool,
    /// Shared GNU scripts provide their bounds instead of overriding definitions.
    pub default_bounds_provided: bool,
    has_output_addresses: bool,
    has_ordering_fragments: bool,
    relro_commands: std::ops::Range<usize>,
    /// Private with everything derived from it below: mutation goes through
    /// [`Self::edit_commands`], which rebuilds them all.
    commands: bald_script_assignments::commands::Commands<Command>,
    spec_flags: Vec<(bool, SortKind, FileSort)>,
    /// Insert descriptions into the built-in layout, or replace it when absent.
    pub inserts: Vec<Insert>,
    regions: Vec<MemoryRegion>,
    aliases: bald_script_aliases::Aliases,
    phdrs: Vec<PhdrDecl>,
    discard_orphans: bool,
    sane_expr: bool,
    common_page_size: u64,
    pub z: bald_script_relro_types::ZRelro,
    bloom: u64,
    index: SpecIndex,
    constrained: bool,
    file_sensitive: bool,
    has_common: bool,
    overrides: AddressOverrides,
    dropped: std::sync::OnceLock<Box<bald_script_clause_policy::constraints::Decision>>,
    linker_file: std::sync::OnceLock<Box<bald_input_origin::OwnedSource>>,
    pub lazy_warnings: bald_script_decls::LazyWarnings,
}
const SHF_WRITE: u64 = 0x1;
impl Sections {
    #[doc(hidden)]
    pub fn from_parsed(
        commands: Vec<Command>,
        spec_flags: Vec<(bool, SortKind, FileSort)>,
        inserts: Vec<Insert>,
        regions: Vec<MemoryRegion>,
        aliases: Vec<(bald_script_name::Name, bald_script_name::Name)>,
        phdrs: Vec<PhdrDecl>,
    ) -> Self {
        let mut sections = Self {
            outputs: std::sync::OnceLock::new(),
            at_effects: std::sync::OnceLock::new(),
            cli_defined: Default::default(),
            classes: None,
            type_observations: std::sync::OnceLock::new(),
            assignment_dependencies: std::sync::OnceLock::new(),
            has_output_addresses: false,
            has_ordering_fragments: false,
            relro_commands: 0..0,
            has_deferred_types: false,
            default_precedes: false,
            common_before_default: false,
            default_bounds_provided: false,
            commands: commands.into(),
            check_assignment_arithmetic: false,
            spec_flags,
            inserts,
            regions,
            aliases: bald_script_aliases::Aliases::new(aliases),
            phdrs,
            discard_orphans: false,
            sane_expr: false,
            lld: false,
            pending_inserts: false,
            match_source_order: false,
            noinhibit_exec: false,
            common_page_size: 0x1000,
            z: Default::default(),
            bloom: 0,
            index: SpecIndex::default(),
            constrained: false,
            file_sensitive: false,
            has_common: false,
            overrides: AddressOverrides::default(),
            dropped: std::sync::OnceLock::new(),
            linker_file: std::sync::OnceLock::new(),
            lazy_warnings: Default::default(),
        };
        sections.rebuild();
        sections
    }
    fn rebuild(&mut self) {
        self.outputs.take();
        self.at_effects.take();
        self.assignment_dependencies.take();
        let commands = &self.commands;
        self.relro_commands = relro_command_range(commands);
        self.bloom = commands.iter().map(command_bloom).fold(0, |a, b| a | b);
        (self.index, self.file_sensitive, self.has_common) = spec_index(commands, self.match_source_order);
        let outputs = || commands.iter().filter_map(Command::output);
        self.has_ordering_fragments = outputs().any(|os| os.ordering_fragment);
        self.constrained = outputs().any(|os| os.only_if_write.is_some());
        self.has_deferred_types = outputs().any(|os| os.type_expression.is_some());
        self.has_output_addresses =
            outputs().any(|os| os.addr.is_some() || os.region.is_some() || os.lma_region.is_some() || os.at.is_some());
    }
    /// The commands in document order; [`Self::edit_commands`] changes them.
    pub fn commands(&self) -> &bald_script_assignments::commands::Commands<Command> {
        &self.commands
    }
    /// Edit during argument preparation and rebuild all derived caches.
    /// Callers maintain INSERT positions. Panics after `decide_constraints`,
    /// whose input facts cannot be recollected here.
    pub fn edit_commands<R>(&mut self, edit: impl FnOnce(&mut Vec<Command>) -> R) -> R {
        assert!(self.dropped.get().is_none(), "cannot change script commands after deciding constraints");
        let result = edit(&mut self.commands);
        self.rebuild();
        result
    }
    pub fn into_commands(self) -> Vec<Command> {
        self.commands.into_vec()
    }
    pub fn replace_commands(&mut self, commands: Vec<Command>) {
        self.edit_commands(|current| *current = commands);
    }
    pub fn replace_spec_flags(&mut self, flags: Vec<(bool, SortKind, FileSort)>) {
        self.spec_flags = flags;
    }
    /// Seed the generated-name selection from the walk that numbered these
    /// commands (see `bald_script_assignments::commands::Commands::seed`).
    pub fn seed_assignments(&mut self, parsed: bald_script_assignments::parsed::Parsed) {
        self.commands.seed(parsed);
    }
    /// Set each deferred `TYPE` from its expression. No derived fact reads a
    /// section type, so this rebuilds nothing and is valid in any phase.
    pub fn resolve_types<E>(&mut self, mut eval: impl FnMut(&Expr) -> Result<u32, E>) -> Result<(), E> {
        for command in self.commands.iter_mut() {
            if let Command::Output(os) = command
                && let Some(expression) = os.type_expression.as_deref()
            {
                os.sh_type = Some(eval(expression)?);
            }
        }
        Ok(())
    }
    pub fn has_deferred_types(&self) -> bool {
        self.has_deferred_types
    }
    /// Output descriptions parsed between the DATA_SEGMENT RELRO markers.
    pub fn relro_commands(&self) -> std::ops::Range<usize> {
        self.relro_commands.clone()
    }
    pub fn has_output_addresses(&self) -> bool {
        self.has_output_addresses
    }
    /// Which output section an input section belongs to, or None when the
    /// script names nothing that matches it (an orphan, placed by the
    /// linker's own rules).
    #[inline]
    pub fn place<'f>(&self, file: impl Into<Source<'f>>, section: &[u8], flags: u64) -> Option<Place<'_>> {
        (self.claim(file.into(), section, flags)).or_else(|| self.unclaimed())
    }
    pub fn file_sensitive(&self) -> bool {
        self.file_sensitive
    }
    pub fn set_linker_file(&self, file: Source<'_>) {
        let _ = self.linker_file.set(Box::new(file.to_owned_source()));
    }
    pub fn linker_file(&self) -> Source<'_> {
        (self.linker_file.get()).map_or_else(|| "".into(), |file| file.source())
    }
    /// Where a section the linker makes itself goes when a pattern of this
    /// script claims it for another output section or for
    /// `/DISCARD/`, as ld's patterns claim the sections of its internal input.
    /// None when nothing claims it, or a description of its own name does.
    #[expect(clippy::wildcard_enum_match_arm)]
    pub fn claim_linker_made(&self, name: &[u8]) -> Option<Place<'_>> {
        let flags = bald_script_linker_made::input_flags(name)?;
        match self.claim(self.linker_file(), name, flags)? {
            // GNU generated inputs have per-source names, never the pooled output's name.
            Place::Discard if !self.lld && matches!(name, b".rela.dyn" | b".rel.dyn") => None,
            Place::Into { name: out, .. } if out == name || self.lld && !self.inserts.is_empty() => None,
            place => Some(place),
        }
    }
    /// The description whose pattern claims a section, if any.
    #[inline]
    fn claim(&self, file: Source<'_>, section: &[u8], flags: u64) -> Option<Place<'_>> {
        if self.file_sensitive {
            self.claim_impl::<true>(&file, section, flags)
        } else {
            self.claim_impl::<false>(&file, section, flags)
        }
    }
    fn claim_impl<const FILE_SENSITIVE: bool>(
        &self,
        file: &Source<'_>,
        section: &[u8],
        flags: u64,
    ) -> Option<Place<'_>> {
        // Nothing in the script names anything like this section.
        if self.bloom & name_bit(section) == 0
            || self.default_precedes && !self.lld && !self.has_ordering_fragments && default_input(section)
        {
            return None;
        }
        let writable = flags & SHF_WRITE != 0;
        let dropped = self.dropped.get();
        for at in self.index.candidates(section) {
            let Some((spec, os)) = self.spec_at(at) else {
                continue;
            };
            if let Some(os) = os.filter(|os| os.ordering_fragment) {
                let original =
                    bald_layout_default_names::output_name(bald_layout_default_names::gnu_extra_output_name(section));
                let target = os.name.as_bytes();
                let fallback = os.body.last().and_then(SecCommand::input).is_some_and(|last| last.rank == spec.rank);
                if (fallback && original != target)
                    || (!fallback
                        && bald_gnu_default_order::default_order(target, flags, 0)
                            > bald_gnu_default_order::default_order(original, flags, 0))
                {
                    continue;
                }
            }
            // Until the link decides the description as a whole, each
            // section answers for itself.
            if let Some(os) = os
                && match dropped {
                    Some(dropped) => dropped.dropped[at.cmd_index as usize],
                    None => os.only_if_write.is_some_and(|w| w != writable),
                }
            {
                continue;
            }
            // Candidates arrive in document order, so the first spec that
            // really matches is the one that claims the section. Only that
            // one builds a `Place`.
            if if FILE_SENSITIVE {
                spec.matches(*file, section, flags)
            } else {
                spec.matches_flags(flags) && spec.sections.iter().any(|pattern| pattern.matches(section))
            } {
                return Some(match os {
                    None => Place::Discard,
                    Some(os) => {
                        Place::Into { name: os.name.as_bytes(), rank: spec.rank, sort: spec.sort, keep: spec.keep }
                    }
                });
            }
        }
        None
    }
    /// The input spec a candidate names, and its output section description
    /// (None for `/DISCARD/`).
    #[inline(always)]
    fn spec_at(&self, at: SpecAt) -> Option<(&InputSpec, Option<&OutputSection>)> {
        match &self.commands[at.cmd_index as usize] {
            Command::Discard(specs) => Some((&specs[at.item_index], None)),
            Command::Output(os) => match &os.body[at.item_index] {
                SecCommand::Input(spec) => Some((spec, Some(os))),
                SecCommand::Assign(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
            },
            Command::Assign(_) | Command::Assert(..) => None,
        }
    }
    /// The `ONLY_IF_RO`/`ONLY_IF_RW` descriptions an input section meets,
    /// in document order, before the description that claims it whatever
    /// its flags; None for a section that meets none. Feed every input's
    /// answer to [`Self::decide_constraints`].
    pub fn constrained_matches<'f>(&self, file: impl Into<Source<'f>>, section: &[u8], flags: u64) -> Option<Vec<u32>> {
        let file = file.into();
        if !self.constrained
            || self.bloom & name_bit(section) == 0
            || self.default_precedes && !self.lld && !self.has_ordering_fragments && default_input(section)
        {
            return None;
        }
        let mut met: Vec<u32> = Vec::new();
        for at in self.index.candidates(section) {
            let Some((spec, os)) = self.spec_at(at) else {
                continue;
            };
            if !spec.matches(file, section, flags) {
                continue;
            }
            match os {
                Some(os) if os.only_if_write.is_some() => {
                    let index = at.cmd_index;
                    if met.last() != Some(&index) {
                        met.push(index);
                    }
                }
                _ => break,
            }
        }
        (!met.is_empty()).then_some(met)
    }
    /// Keep or drop each `ONLY_IF_RO`/`ONLY_IF_RW` description as ld does,
    /// for the description as a whole: one writable input among those it
    /// would take drops an `ONLY_IF_RO`, and none drops an `ONLY_IF_RW`.
    /// A dropped description's inputs fall to the descriptions after it,
    /// or become orphans. `met` holds, for each input section that meets a
    /// constrained description, whether it is writable and the answer of
    /// [`Self::constrained_matches`].
    pub fn decide_constraints(&self, met: &[(bool, Vec<u32>)]) {
        self.decide_in(met, false);
    }
    pub fn decide_live_constraints(&self, met: &[(bool, Vec<u32>)]) {
        self.decide_in(met, true);
    }
    fn decide_in(&self, met: &[(bool, Vec<u32>)], after_gc: bool) {
        let wanted = self.commands.iter().map(|command| match command {
            Command::Output(output) => output.only_if_write,
            Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => None,
        });
        let decision = bald_script_clause_policy::constraints::decide(wanted, met, after_gc);
        let _ = self.dropped.set(Box::new(decision));
    }
    pub fn constraints_after_gc(&self) -> bool {
        self.dropped.get().is_some_and(|d| d.after_gc)
    }
    /// Whether the link dropped this command, an `ONLY_IF_RO`/`ONLY_IF_RW`
    /// description whose inputs did not qualify: ld then acts as though
    /// the script never had it.
    pub fn dropped(&self, command: usize) -> bool {
        self.dropped.get().is_some_and(|decision| decision.dropped[command])
    }
    pub fn overrides(&self) -> &AddressOverrides {
        &self.overrides
    }
    pub fn set_overrides(&mut self, overrides: AddressOverrides) {
        self.overrides = overrides;
    }
    /// What happens to a section no description named: nothing, or — under
    /// `--orphan-handling=discard` — the same as `/DISCARD/`.
    #[inline]
    fn unclaimed(&self) -> Option<Place<'_>> {
        self.discard_orphans.then_some(Place::Discard)
    }
    /// `LD_FEATURE("SANE_EXPR")`: numbers outside sections are plain
    /// numbers rather than absolute addresses.
    pub fn sane_expr(&self) -> bool {
        self.sane_expr
    }
    pub fn set_sane_expr(&mut self) {
        self.sane_expr = true;
    }
    pub fn common_page_size(&self) -> u64 {
        self.common_page_size
    }
    pub fn set_common_page_size(&mut self, size: u64) {
        self.common_page_size = size;
    }
    /// `--orphan-handling=discard`: drop what no description claims.
    pub fn set_discard_orphans(&mut self) {
        self.discard_orphans = true;
    }
    pub fn common_place(&self) -> Option<Place<'_>> {
        self.common_place_for(None)
    }
    /// Output filters see zero flags; discard filters are ignored.
    pub fn common_place_for(&self, file: Option<Source<'_>>) -> Option<Place<'_>> {
        if !self.has_common || self.default_precedes && !self.common_before_default {
            return None;
        }
        let mut candidates = self.commands.iter().enumerate().flat_map(|(ci, command)| {
            command.input_specs().filter_map(move |spec| {
                if !spec.common || file.is_some_and(|file| !spec.matches_common_file(file)) {
                    return None;
                }
                let place = match command {
                    Command::Discard(_) if file.is_some() || spec.file.is_any() && spec.exclude.is_empty() => {
                        Place::Discard
                    }
                    Command::Output(output) if !self.dropped(ci) && spec.matches_flags(0) => Place::Into {
                        name: output.name.as_bytes(),
                        rank: spec.rank,
                        sort: SortKind::None,
                        keep: spec.keep,
                    },
                    Command::Assign(_) | Command::Output(_) | Command::Discard(_) | Command::Assert(..) => return None,
                };
                Some((spec.rank, place))
            })
        });
        if self.classes.is_some() || self.match_source_order {
            candidates.min_by_key(|(rank, _)| *rank)
        } else {
            candidates.next()
        }
        .map(|(_, place)| place)
    }
    pub fn names(&self) -> impl Iterator<Item = &[u8]> {
        (self.commands.iter()).filter_map(|c| Some(c.output()?.name.as_bytes()))
    }

    pub fn has_dropped(&self) -> bool {
        self.dropped.get().is_some_and(|commands| commands.dropped.iter().any(|&dropped| dropped))
    }
    /// Nondot assignments at every level in document order.
    /// All named assignments in statement order, before PROVIDE selection.
    pub fn symbol_assignments(&self) -> impl Iterator<Item = &Assign> + Clone {
        self.commands
            .iter()
            .flat_map(|cmd| {
                let (top, body): (Option<&Assign>, &[SecCommand]) = match cmd {
                    Command::Assign(a) => (Some(a), &[]),
                    Command::Output(os) => (None, &os.body),
                    Command::Discard(_) | Command::Assert(..) => (None, &[]),
                };
                top.into_iter().chain(body.iter().filter_map(SecCommand::assign))
            })
            .filter(|a| !a.is_dot())
    }
    /// Script assignments in order, excluding PROVIDEs after a definition of
    /// the same name. Input-definition and reference checks still belong to
    /// resolution. Assignment identities let layout skip exactly these nodes.
    pub fn effective_assignments(&self) -> impl Iterator<Item = &Assign> {
        self.commands.effective(self.symbol_assignments())
    }
    /// A built-in unconditional assignment follows the user's assignment.
    pub fn default_overrides(&self, name: &[u8]) -> bool {
        !self.lld
            && self.default_precedes
            && !self.default_bounds_provided
            && bald_script_linker_made::unconditional_bound(name)
    }
    /// Explicit ABSOLUTE() and expressions independent of places yield SHN_ABS.
    pub fn absolute_symbols(&self) -> Vec<&[u8]> {
        self.effective_assignments()
            .filter(|a| a.expr.has_absolute() || !a.expr.is_place_relative())
            .map(|a| a.name.as_bytes())
            .collect()
    }
    pub fn symbols(&self) -> Vec<(&[u8], bool, bool)> {
        self.effective_assignments().map(|a| (a.name.as_bytes(), a.provide, a.hidden)).collect()
    }

    /// Does the script mark where the RELRO region ends? Without the mark
    /// there is nothing to build a PT_GNU_RELRO from: the linker may not
    /// round the region up itself when the addresses are the script's.
    pub fn marks_relro_end(&self) -> bool {
        self.commands.iter().any(|cmd| match cmd {
            Command::Assign(a) => a.expr.marks_relro_end(),
            Command::Assert(e, _) => e.marks_relro_end(),
            Command::Output(os) => os.body.iter().any(|c| match c {
                SecCommand::Assign(a) => a.expr.marks_relro_end(),
                SecCommand::Input(_) | SecCommand::Data(_) | SecCommand::Fill(_) => false,
            }),
            Command::Discard(_) => false,
        })
    }

    /// SIZEOF_HEADERS causes ld to load the headers.
    pub fn reads_headers_size(&self) -> bool {
        let reads = |e: &Expr, out: &mut Vec<&[u8]>| out.extend(e.reads_headers_size().then_some(b"".as_slice()));
        !self.refs(reads).is_empty()
    }

    /// Symbol names read by expressions, including input definitions.
    pub fn symbol_refs(&self) -> Vec<&[u8]> {
        self.refs(Expr::symbol_refs)
    }

    /// [`Self::symbol_refs`] excluding DEFINED-only reads ([`Expr::value_refs`]).
    pub fn value_refs(&self) -> Vec<&[u8]> {
        self.refs(Expr::value_refs)
    }

    pub fn refs<'a>(&'a self, f: impl Fn(&'a Expr, &mut Vec<&'a [u8]>) + Copy) -> Vec<&'a [u8]> {
        let mut out = Vec::new();
        for phdr in &self.phdrs {
            for expression in phdr.at.iter().chain(&phdr.flags) {
                f(expression, &mut out);
            }
        }
        for region in &self.regions {
            f(&region.origin, &mut out);
            f(&region.length, &mut out);
        }
        for cmd in &self.commands {
            match cmd {
                Command::Assign(a) => f(&a.expr, &mut out),
                Command::Assert(e, _) => f(e, &mut out),
                Command::Output(os) => {
                    for e in os.addr.iter().chain(&os.align).chain(&os.subalign).chain(&os.at) {
                        f(e, &mut out);
                    }
                    for c in &os.body {
                        match c {
                            SecCommand::Assign(a) => f(&a.expr, &mut out),
                            SecCommand::Data(d) => f(&d.expr, &mut out),
                            SecCommand::Input(_) | SecCommand::Fill(_) => {}
                        }
                    }
                }
                Command::Discard(_) => {}
            }
        }
        out
    }

    /// `INSERT AFTER|BEFORE`, when the script only adds to the layout.
    pub fn insert(&self) -> Option<&Insert> {
        self.inserts.first()
    }

    /// Each INSERT moves only commands preceding that statement.
    pub fn insert_groups(&self) -> impl Iterator<Item = (&Insert, std::ops::Range<usize>)> {
        self.inserts.iter().map(|insert| {
            let end = insert.end.min(self.commands.len());
            (insert, insert.start.min(end)..end)
        })
    }
    /// Commands following the final INSERT stay before the default script.
    pub fn insert_trailing(&self) -> std::ops::Range<usize> {
        self.inserts.last().map_or(self.commands.len(), |insert| insert.end)..self.commands.len()
    }

    pub fn regions(&self) -> &[MemoryRegion] {
        &self.regions
    }

    /// Replacing scripts and positional MEMORY/PHDRS own the address pass.
    pub fn owns_addresses(&self) -> bool {
        self.inserts.is_empty() || self.default_precedes && (!self.regions.is_empty() || !self.phdrs.is_empty())
    }
    /// LLD OVERWRITE_SECTIONS retains built-in ordering for unclaimed arrays.
    #[inline]
    pub fn owns_init_priority(&self) -> bool {
        self.owns_addresses() && !(self.lld && self.default_precedes)
    }
    pub fn starting_dot(&self, assign: bool, base: u64, headers: u64) -> Option<u64> {
        bald_script_linker_made::starting_dot(
            assign,
            base,
            headers,
            self.default_precedes,
            (self.regions.is_empty(), self.lld),
        )
    }
    pub fn command_owns_address(&self, command: usize) -> bool {
        matches!(self.commands.get(command), Some(Command::Output(output)) if output.has_fixed_addr() || output.region.is_some() || output.lma_region.is_some() || output.at.is_some())
    }

    pub fn aliases(&self) -> &[(Name, Name)] {
        self.aliases.as_slice()
    }
    pub fn discards_orphans(&self) -> bool {
        self.discard_orphans
    }

    /// The first `MEMORY` region whose attribute filter accepts an output
    /// section that did not use `>region`. A region without `(attrs)` is only
    /// selected explicitly.
    pub fn implicit_region(
        &self,
        writable: bool,
        allocatable: bool,
        executable: bool,
        initialized: bool,
    ) -> Option<&[u8]> {
        bald_script_decls::implicit_region(&self.regions, (writable, allocatable, executable, initialized))
    }

    #[inline]
    pub fn region_of<'a>(&'a self, name: &'a [u8]) -> &'a [u8] {
        self.aliases.region_of(name)
    }
    pub fn phdrs(&self) -> &[PhdrDecl] {
        &self.phdrs
    }

    pub fn spec_count(&self) -> usize {
        self.spec_flags.len()
    }

    /// Reorder a spec's sections (`--sort-section`).
    pub fn set_sort_kind(&mut self, rank: InputSpecId, kind: SortKind) {
        if let Some(flags) = self.spec_flags.get_mut(rank.index()) {
            flags.1 = kind;
        }
    }

    pub fn sort_kind(&self, rank: InputSpecId) -> SortKind {
        self.spec_flags.get(rank.index()).map(|f| f.1).unwrap_or_default()
    }

    /// How the files this spec rank draws from are ordered.
    pub fn file_sort(&self, rank: InputSpecId) -> FileSort {
        self.spec_flags.get(rank.index()).map(|f| f.2).unwrap_or_default()
    }

    /// The surviving output description of this name.
    pub fn output(&self, name: &[u8]) -> Option<&OutputSection> {
        let outputs = self.outputs.get_or_init(|| {
            let mut index: rustc_hash::FxHashMap<Name, Vec<usize>> = Default::default();
            for (ci, command) in self.commands.iter().enumerate() {
                if let Some(output) = command.output() {
                    index.entry(output.name.clone()).or_default().push(ci);
                }
            }
            index
        });
        outputs.get(name)?.iter().find_map(|&ci| self.commands[ci].output().filter(|_| !self.dropped(ci)))
    }
    /// Conservative across same-name/dropped descriptions; command edits reset it.
    fn at_effects(&self) -> &bald_layout_script_loadaddr::effects::Index {
        self.at_effects.get_or_init(|| {
            bald_layout_script_loadaddr::effects::classify(
                self.commands
                    .iter()
                    .filter_map(Command::output)
                    .filter_map(|o| o.at.as_ref().map(|at| (o.name.as_bytes(), at))),
            )
        })
    }
    pub fn loadaddr_has_effects(&self, name: &[u8]) -> bool {
        self.at_effects().contains(name)
    }
    pub fn loadaddr_is_stable(&self, name: &[u8]) -> bool {
        self.at_effects().stable(name)
    }

    pub fn has_keep(&self) -> bool {
        self.spec_flags.iter().any(|f| f.0)
    }
}
