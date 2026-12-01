use bald_args_common::{IcfArg, Input, InputKind};
use bald_args_elf::{
    Bsymbolic, BuildId, ContentOptions, DebugCompress, HashStyle, Magic, OrphanHandling, SectionOrder, UndefAction,
    Unresolved, ZFlags,
};
use bald_args_elf_formats::Memtag;
use bald_args_macho::MachoArgs;
use bald_args_pe::PeArgs;
use bald_call_graph_types::NamedCallGraphEdge;
use std::path::PathBuf;
pub enum ParseAction {
    Unrecognized,
    Handled,
    Print(PrintRequest),
}
pub enum PrintRequest {
    Help,
    DetailedHelp,
    Version,
    TargetHelp,
    OutputFormat,
    Sysroot(PathBuf),
}
#[derive(Default)]
pub struct ParseState<'arg> {
    pub relink_ignored_args: bald_args_common::IgnoredArgs<'arg>,
    pub input: InputState<'arg>,
    pub common: CommonState,
    pub elf_layout: ElfLayoutState,
    pub elf_link: ElfLinkState,
    pub elf_dynamic: ElfDynamicState,
    pub diagnostics: DiagnosticsState,
    pub macho: MachoArgs,
    pub script: ScriptState,
    pub pe: PeArgs,
    pub optimization: OptimizationState,
    pub input_stack: Vec<SavedInputState>,
}
#[derive(Clone, Copy)]
pub struct SavedInputState {
    as_needed: bool,
    copy_needed: bool,
    whole_archive: bool,
    link_static: bool,
}
pub struct InputScope<'state, 'arg> {
    input: &'state mut InputState<'arg>,
    stack: &'state mut Vec<SavedInputState>,
}
impl<'state, 'arg> InputScope<'state, 'arg> {
    pub fn new(input: &'state mut InputState<'arg>, stack: &'state mut Vec<SavedInputState>) -> Self {
        Self { input, stack }
    }
    pub fn push_state(&mut self) {
        self.stack.push(SavedInputState {
            as_needed: self.input.as_needed,
            copy_needed: self.input.copy_needed,
            whole_archive: self.input.whole_archive,
            link_static: self.input.link_static,
        });
    }
    pub fn pop_state(&mut self) -> bool {
        let Some(saved) = self.stack.pop() else {
            return false;
        };
        self.input.as_needed = saved.as_needed;
        self.input.copy_needed = saved.copy_needed;
        self.input.whole_archive = saved.whole_archive;
        self.input.link_static = saved.link_static;
        true
    }
    pub fn set_as_needed(&mut self, enabled: bool) {
        self.input.as_needed = enabled;
    }
    pub fn set_whole_archive(&mut self, enabled: bool) {
        self.input.whole_archive = enabled;
    }
    pub fn lld_bracket(&mut self, start: bool, lib: bool) {
        self.input.lld_bracket(start, lib);
    }
    /// Enter (`true`) or leave a group; the previous state.
    pub fn set_in_group(&mut self, inside: bool) -> bool {
        let previous = self.input.in_group();
        if inside {
            if self.input.group_depth == 0 {
                self.input.groups += 1;
            }
            self.input.group_depth += 1;
        } else {
            self.input.group_depth = self.input.group_depth.saturating_sub(1);
        }
        previous
    }
}
#[derive(Default)]
pub struct InputState<'arg> {
    pub native_argv: bald_native_argv::Parse,
    pub inputs: Vec<Input<'arg>>,
    pub lib_dirs: Vec<PathBuf>,
    pub as_needed: bool,
    pub copy_needed: bool,
    pub whole_archive: bool,
    pub link_static: bool,
    pub binary_format: bool,
    pub lazy_objects: bool,
    /// How deeply `--start-group` ... `--end-group` brackets are open.
    pub group_depth: u32,
    pub groups: u32,
    /// LLD bracket policy and its first misuse; GNU ignores it.
    pub lld_in_lib: bool,
    pub lld_in_group: bool,
    pub lld_bracket_error: Option<&'static str>,
    /// A GNU failure with an LLD-only option suggests running as ld.lld.
    pub lld_options: bool,
    /// Last -Y [P,]DIRS default list, searched after -L.
    pub default_dirlist: Option<String>,
}
impl InputState<'_> {
    /// Inside `--start-group` ... `--end-group`.
    fn in_group(&self) -> bool {
        self.group_depth > 0
    }
    pub fn group(&self) -> u32 {
        if self.in_group() { self.groups } else { 0 }
    }
    fn finish_default_dirlist(&mut self) {
        if let Some(list) = self.default_dirlist.take() {
            let list = list.strip_prefix("P,").unwrap_or(&list);
            let dirs = list.split(':').filter(|dir| !dir.is_empty());
            self.lib_dirs.extend(dirs.map(PathBuf::from));
        }
    }
    /// Track LLD group/lib brackets, preserving the first error.
    pub fn lld_bracket(&mut self, start: bool, lib: bool) {
        let error = match (start, lib) {
            (true, false) if self.lld_in_group => Some("nested --start-group"),
            (false, false) if !self.lld_in_group => Some("stray --end-group"),
            (true, true) if self.lld_in_lib => Some("nested --start-lib"),
            (true, true) if self.lld_in_group => Some("may not nest --start-lib in --start-group"),
            (false, true) if !self.lld_in_lib => Some("stray --end-lib"),
            _ => None,
        };
        self.lld_bracket_error = self.lld_bracket_error.or(error);
        if lib {
            self.lld_in_lib = start;
        }
        self.lld_in_group = start;
    }
}
impl InputState<'_> {
    pub fn named_file_position(&self, index: usize) -> bald_args_common::NamedFilePosition {
        bald_args_common::NamedFilePosition {
            index,
            as_needed: self.as_needed,
            whole_archive: self.whole_archive,
            lazy: self.lazy_objects,
            binary: self.binary_format,
            link_static: self.link_static,
        }
    }
}
impl<'arg> InputState<'arg> {
    #[inline]
    pub fn input(&self, kind: InputKind<'arg>, direct: bool) -> Input<'arg> {
        Input {
            kind,
            direct,
            script_applied: false,
            as_needed: self.as_needed,
            copy_needed: self.copy_needed,
            weak: false,
            whole_archive: self.whole_archive,
            link_static: self.link_static,
            binary: self.binary_format,
            lazy: self.lazy_objects,
            group: if self.in_group() || self.lazy_objects { self.groups } else { 0 },
        }
    }
    #[inline]
    pub fn push_file(&mut self, path: impl Into<std::borrow::Cow<'arg, str>>) {
        self.inputs.push(self.input(InputKind::File(path.into()), true));
    }
    pub fn push_transported_file(&mut self, path: &str) -> anyhow::Result<bool> {
        if let Some(path) = self.native_argv.file(path).map_err(anyhow::Error::msg)? {
            self.inputs.push(self.input(InputKind::NativeFile(path), true));
            return Ok(true);
        }
        Ok(false)
    }
    pub fn push(&mut self, kind: InputKind<'arg>) {
        self.inputs.push(self.input(kind, false));
    }
}
pub struct CommonState {
    pub output: PathBuf,
    pub output_explicit: bool,
    pub entry: String,
    pub entry_native: Option<Vec<u8>>,
    pub strip_all: bool,
    pub strip_debug: bool,
    pub strip_debug_gdb: bool,
    pub discard_locals: bool,
    pub temporaries: bald_args_common::Temporaries,
    pub stats: bool,
    /// `--cache=0|PATH`, checked; `None` leaves it to `BALD_CACHE`.
    pub cache: Option<String>,
    pub fork: bool,
    pub quick_exit: bool,
    pub threads: Option<usize>,
    pub invalid_thread_jobs: Option<String>,
    pub icf: IcfArg,
    pub llvm_options: Vec<String>,
    pub fatal_warnings: bool,
    pub dependency_file: Option<PathBuf>,
    pub no_warnings: bool,
    pub shared: bool,
    pub shared_seen: bool,
    /// An explicit Mach-O output option on the native CLI, where -arch is optional.
    pub macho_output_options: bool,
    pub soname: Option<String>,
    pub rpath: Vec<String>,
    pub aux_hash: u64,
    pub aux_files: Vec<PathBuf>,
    pub time_trace: Option<PathBuf>,
    pub time_trace_on: bool,
    pub time_trace_granularity: u64,
    pub reproduce: Option<PathBuf>,
    pub repro: bool,
    pub init: Option<String>,
    pub map_file: Option<PathBuf>,
    pub trace: u8,
    pub image_base: Option<u64>,
    pub entry_explicit: bool,
    /// `--thumb-entry=SYM`: the entry is SYM, entered in Thumb state.
    pub thumb_entry: bool,
    pub entry_from_script: bool,
    pub relocatable: bool,
    pub chroot: Option<PathBuf>,
    /// `-v`/`-V`: print the version, then link any inputs named.
    pub print_version: bool,
    /// ld.lld's `--version`/`--help`: answered once the whole command line
    /// has parsed and checked, as lld does.
    pub deferred_print: Option<PrintRequest>,
    pub lld: bool,
    pub llvm_grammar: bool,
    pub cross_driver_options: bool,
    pub information: bald_args_gnu_defaults::Information,
}
impl CommonState {
    /// GNU uses the last map destination; LLD gives -M precedence.
    pub fn select_map_file(&mut self, reports: &mut DiagnosticsState, value: &str) {
        if !self.lld || !reports.print_map {
            self.map_file = (!value.is_empty()).then(|| value.into());
            reports.print_map = false;
        }
    }
}
pub struct ElfLayoutState {
    pub xosegment: bool,
    pub gc_sections: bool,
    pub static_mode: bool,
    pub dynamic_linker: String,
    pub dynamic_linker_given: bool,
    pub pie: bool,
    pub build_id: Option<BuildId>,
    /// The selected GNU style is unsupported; warn after option ordering and -w.
    pub build_id_ignored: bool,
    /// Only the final selected style is diagnosed; earlier invalid styles may be replaced.
    pub build_id_error: Option<anyhow::Error>,
    pub package_metadata: Option<String>,
    pub magic: Magic,
    pub lld_nmagic: bool,
    pub unique: Option<String>,
    pub section_order: SectionOrder,
    pub compress_rules: Vec<(String, DebugCompress)>,
    pub symbol_order: Vec<Vec<u8>>,
    pub symbol_order_file: bool,
    pub section_ordering: Vec<Vec<u8>>,
    pub section_ordering_script: Option<Box<bald_script_sections::Sections>>,
    pub warn_symbol_ordering: bool,
    pub print_icf_sections: bool,
    pub keep_unique: Vec<String>,
    pub ignore_data_address_equality: bool,
    pub ignore_function_address_equality: bool,
    pub spare_program_headers: Option<u64>,
    pub rosegment: bool,
    pub eh_frame_hdr: bool,
    pub no_ld_generated_unwind_info: bool,
    /// Whether `--[no-]eh-frame-hdr` was given.
    pub eh_frame_hdr_explicit: bool,
    pub hash_style: HashStyle,
    pub compress_debug: DebugCompress,
    pub section_start: Vec<(String, u64)>,
    pub section_start_short: [bool; 3],
    pub content: ContentOptions,
    pub control: bald_layout_control::LayoutControl,
}
pub struct ElfLinkState {
    pub ignored_z: Vec<String>,
    pub retain_symbols: Option<Vec<Vec<u8>>>,
    pub undef_action: UndefAction,
    pub noinhibit_exec: bool,
    pub allow_shlib_undefined: bool,
    /// The final shlib-reference option requested reporting, even in shared output.
    pub report_shlib_undefined: bool,
    pub just_symbols: Vec<String>,
    pub just_symbol_positions: Vec<usize>,
    pub z: ZOptions,
    pub print_gc_sections: bool,
    pub print_gc_sections_file: Option<std::path::PathBuf>,
    pub target_options: Vec<bald_args_targets::TargetOption>,
    pub orphan_handling: OrphanHandling,
    pub verbose: bool,
    pub gc_keep_exported: bool,
    pub ignore_unresolved: Vec<String>,
    pub cmse_implib: bool,
    pub in_implib: Option<PathBuf>,
    pub export_dynamic: bool,
    pub sysroot: Option<PathBuf>,
    pub spare_dynamic_tags: Option<u64>,
    pub unresolved: Unresolved,
    pub fini: Option<String>,
    /// The incremental layout. On by default; see `default_incremental`.
    pub incremental: bool,
    /// `--[no-]incremental` or `/INCREMENTAL[:NO]` was given.
    pub incremental_explicit: bool,
    pub force_common: bool,
    /// GNU `-Ur`: bind encapsulation symbols inside the partial object.
    pub relocatable_constructors: bool,
    pub fortran_common: Option<bool>,
    pub sort_common: bald_args_elf::SortCommon,
    pub inhibit_common: bool,
    pub default_symver: bool,
    pub dependent_libraries: bool,
    pub gnu_unique: bool,
    pub no_cross_refs: Vec<(bool, Vec<Vec<u8>>)>,
    pub plugins: Vec<(String, Vec<String>)>,
    pub plugin: Option<String>,
    pub plugin_opts: Vec<String>,
    pub fat_lto_objects: bool,
}
impl ElfLinkState {
    /// `--[no-]incremental`, `/INCREMENTAL[:NO]`: last wins over the default.
    pub fn set_incremental(&mut self, on: bool) {
        self.incremental = on;
        self.incremental_explicit = true;
    }
    /// GNU options belong to the most recently named plugin. ld.lld accepts the compiler driver's plugin selection without loading it.
    pub fn set_plugin(&mut self, path: String, lld: bool) {
        if lld {
            return;
        }
        if let Some(previous) = self.plugin.replace(path) {
            self.plugins.push((previous, std::mem::take(&mut self.plugin_opts)));
        }
    }
    pub fn push_plugin_option(&mut self, option: String, lld: bool) {
        if lld
            && (option.ends_with("lto-wrapper")
                || option.starts_with("-fresolution=")
                || option.starts_with("-pass-through="))
        {
            return;
        }
        self.plugin_opts.push(option);
    }

    /// `--unresolved-symbols` replaces the shlib policy; it and `-z defs` are last-wins.
    /// GNU and LLD both apply command-line order.
    pub fn set_unresolved(&mut self, mode: Unresolved) {
        self.unresolved = mode;
        if matches!(mode, Unresolved::IgnoreAll | Unresolved::IgnoreInObjectFiles) {
            self.z.no_undefined = false;
        }
        self.allow_shlib_undefined = mode.ignores_shared_libs();
        self.report_shlib_undefined = !mode.ignores_shared_libs();
    }

    /// `--no-undefined`/`-z defs`: report undefined references from objects,
    /// replacing that half of an earlier `--unresolved-symbols=MODE`.
    pub fn set_no_undefined(&mut self) {
        self.z.no_undefined = true;
        if matches!(self.unresolved, Unresolved::IgnoreAll | Unresolved::IgnoreInObjectFiles) {
            self.unresolved = Unresolved::ReportAll.with_shlib_undefined(self.allow_shlib_undefined);
        }
    }

    /// `--(no-)allow-shlib-undefined`, replacing the shared-library half of
    /// an earlier `--unresolved-symbols=MODE`.
    pub fn set_allow_shlib_undefined(&mut self, allow: bool) {
        self.allow_shlib_undefined = allow;
        self.report_shlib_undefined = !allow;
        self.unresolved = self.unresolved.with_shlib_undefined(allow);
    }

    /// GNU ld's -shared makes unresolved symbols ignored unless a policy was
    /// given, and a later -pie or -no-pie makes an executable that keeps it;
    /// -z defs is a policy too. An explicit --no-allow-shlib-undefined still
    /// has shared libraries' references reported.
    pub fn keep_shared_unresolved(&mut self, common: &CommonState) {
        if common.shared_seen && !common.shared && self.unresolved == Unresolved::Default && !self.z.no_undefined {
            self.unresolved =
                if self.report_shlib_undefined { Unresolved::IgnoreInObjectFiles } else { Unresolved::IgnoreAll };
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DefsymKind {
    Absolute,
    Alias,
    Expression,
}

impl ParseState<'_> {
    pub fn finish_map_file(&mut self, pe_gnu: bool) {
        if !pe_gnu
            && !self.common.lld
            && !self.macho.ld64_syntax
            && let Some(path) = &mut self.common.map_file
        {
            *path = bald_args_gnu_defaults::map_path(path, &self.common.output);
            if !path.is_dir() {
                return;
            }
            let mut name = self.common.output.file_name().unwrap_or_default().to_os_string();
            name.push(".map");
            path.push(name);
        }
    }

    /// Select ld.lld defaults and its -L directories collected before -T scripts.
    pub fn set_lld(&mut self, lld: bool, lib_dirs: Vec<PathBuf>) {
        self.common.lld = lld;
        self.input.lib_dirs = lib_dirs;
        self.elf_link.z.flags.symbols.start_stop_gc = lld;
        // ld.lld 16 and later default to --no-undefined-version.
        self.elf_dynamic.no_undefined_version = lld;
        // ld.lld reports ordering-file names it cannot place unless told not to.
        self.elf_layout.warn_symbol_ordering = lld;
        self.optimization.call_graph_profile_sort = if lld {
            bald_call_graph_types::CallGraphProfileSort::Cdsort
        } else {
            bald_call_graph_types::CallGraphProfileSort::Hfsort
        };
        // ld.lld uses -z execstack for stack permissions; its RWX warning defaults off.
        self.elf_link.z.execstack = lld.then_some(false);
        self.diagnostics.warn_execstack = true;
        self.diagnostics.warn_rwx_segments = !lld;
        // ld.lld relaxes to gp only under an explicit --relax-gp.
        self.optimization.relax_gp = !lld;
        self.optimization.arm.fix_arm1176 = !lld;
        self.optimization.arm.fix_cortex_a8 = lld.then_some(false);
        // ld never threads branches; ld.lld does from -O2 unless told not to.
        self.optimization.branch_to_branch = (!lld).then_some(false);
    }

    pub fn finish_options(&mut self) -> Result<(), &'static str> {
        self.macho.finish_syslibroots();
        if self.macho.ld64_syntax || self.common.macho_output_options {
            if self.elf_layout.pie && self.macho.no_pie {
                return Err("-pie and -no_pie may not be used together");
            }
            if self.elf_layout.pie && self.common.relocatable {
                return Err("-r and -pie may not be used together");
            }
        } else if self.common.lld && self.common.shared && self.elf_layout.pie {
            return Err("-shared and -pie may not be used together");
        }
        self.input.finish_default_dirlist();
        if self.common.relocatable {
            if self.common.lld {
                self.common.icf.check_partial(self.diagnostics.gdb_index)?;
                // LLD's checkOptions refuses -r with --export-dynamic too.
                if self.elf_link.export_dynamic && !self.macho.ld64_syntax {
                    return Err("-r and --export-dynamic may not be used together");
                }
                (self.common.strip_all, self.common.strip_debug) = (false, false);
            }
            self.diagnostics.gdb_index = false;
        }
        Ok(())
    }
}

impl ElfLayoutState {
    pub fn set_section_start(&mut self, request: (String, u64), short: bool, lld: bool) {
        if short && let Some(index) = [".text", ".data", ".bss"].iter().position(|&name| name == request.0) {
            self.control.short_segment_starts[index] = Some(request.1);
        }
        if lld && let Some(index) = [".text", ".data", ".bss"].iter().position(|&s| s == request.0) {
            if !short && self.section_start_short[index] {
                return;
            }
            self.section_start_short[index] |= short;
        }
        if let Some(existing) = self.section_start.iter_mut().find(|(name, _)| *name == request.0) {
            existing.1 = request.1;
        } else {
            self.section_start.push(request);
        }
    }
}

impl ElfDynamicState {
    /// `--filter`/`-F`: GNU ld keeps the last name, ld.lld every one.
    pub fn push_filter(&mut self, name: &str, lld: bool) {
        if !lld {
            self.filter.clear();
        }
        self.filter.push(name.to_string());
    }
}

pub struct ElfDynamicState {
    pub rpath_link: Vec<String>,
    pub legacy_rpath: bool,
    pub audit: Vec<String>,
    pub depaudit: Vec<String>,
    pub filter: Vec<String>,
    pub auxiliary: Vec<String>,
    pub version_script: Option<bald_version_script::VersionScript>,
    pub version_exports_section: Option<String>,
    pub version_text: Vec<Vec<u8>>,
    pub dynamic_list: Option<bald_version_script::DynamicList>,
    pub dynamic_list_symbolic: bool,
    pub dynamic_data: bool,
    pub dynamic_list_explicit: bool,
    pub no_undefined_version: bool,
    pub wrap: Vec<String>,
    pub defsyms: Vec<(String, u64)>,
    pub defsym_aliases: Vec<(String, String)>,
    pub extraction_definitions: Vec<(Vec<u8>, usize, bool, u32)>,
    /// `--defsym name=expr` with any other expression: (name, expr text),
    /// assignments the link's script evaluates.
    pub defsym_exprs: Vec<(String, String)>,
    /// Argument order across the three storage paths. Empty for the ordinary
    /// all-numeric case, whose injection loop already applies last-wins order.
    pub defsym_order: Vec<(DefsymKind, usize)>,
    pub cli_script_order: Option<Box<bald_input_script::CliScriptOrder>>,
    /// How many `defsyms`, `defsym_aliases` and `defsym_exprs` came before
    /// the last `-T` script: a script assignment beats those and loses to
    /// the rest, as GNU ld and lld assign them in command-line order.
    pub defsyms_before_script: Option<[usize; 3]>,
    pub bsymbolic: Bsymbolic,
    pub undefined: Vec<bald_script_name::Name>,
    pub wrap_script_reads: Vec<(bald_script_name::Name, Option<bald_script_name::Name>)>,
    pub require_defined: Vec<String>,
    pub exclude_libs: Vec<String>,
    pub undefined_glob: Vec<String>,
}

pub struct DiagnosticsState {
    pub warn_execstack: bool,
    pub warn_execstack_explicit: bool,
    pub error_execstack: bool,
    pub warn_textrel: Option<bool>,
    pub warn_common: bool,
    pub warn_rwx_segments: bool,
    pub warn_rwx_explicit: bool,
    pub error_rwx_segments: bool,
    pub print_archive_stats: Option<PathBuf>,
    pub why_extract: Option<PathBuf>,
    pub print_symbol_counts: Option<PathBuf>,
    pub gdb_index: bool,
    pub debug_names: bool,
    pub separate_debug_file: Option<PathBuf>,
    pub separate_debug_on: bool,
    pub print_map: bool,
    pub why_live: Vec<String>,
    pub error_limit: usize,
    pub save_temps: bool,
    pub print_symbol_order: Option<PathBuf>,
    pub trace_symbols: Vec<String>,
    pub cref: bool,
    pub print_dependencies: bool,
}

#[derive(Default)]
pub struct ScriptState {
    /// Replayed explicit scripts known not to open any INPUT/GROUP files.
    pub no_input_scripts: usize,
    pub file_remap: Option<bald_args_elf::InputRemap>,
    pub default_script: Option<String>,
    pub explicit_script: bool,
    pub script_sections: Option<bald_script_sections::Sections>,
    pub script_targets: Vec<String>,
    pub target_output: Option<(usize, bool)>,
    pub format_events: Vec<bald_script_types::OutputFormatEvent>,
    pub input_format_events: Vec<(usize, bool)>,
    pub script_output_arch: Option<String>,
    pub startup_file: Option<PathBuf>,
    pub output_from_script: Option<PathBuf>,
    pub script_entry: Option<bald_script_name::Name>,
    pub linker_version: bool,
    pub force_group_allocation: bool,
    pub literal_input_mode: Option<bald_args_common::NamedFilePosition>,
    pub script_position: Option<usize>,
    pub script_group: u32,
    /// `script_sections` holds only `--defsym` expressions, no `-T` script.
    pub defsyms_only: bool,
    /// INSERT source texts that a subsequent script reparses as its continuation.
    pub insert_text: bald_script_text::replay::InsertScripts,
    pub warnings: Vec<String>,
    /// Script SEARCH_DIRs and whether a script replaced the default directory set.
    pub search_dirs: (Vec<PathBuf>, bool),
}

impl ParseState<'_> {
    /// -e wins over script ENTRY; replacing GNU scripts otherwise prefer start.
    pub fn take_script_entry(&mut self) {
        if self.common.entry_explicit {
            return;
        }
        if let Some(entry) = self.script.script_entry.take() {
            match String::from_utf8(entry.into_bytes()) {
                Ok(text) => {
                    self.common.entry = text;
                    self.common.entry_native = None;
                }
                Err(error) => {
                    self.common.entry.clear();
                    self.common.entry_native = Some(error.into_bytes());
                }
            }
            self.common.entry_from_script = true;
        } else if !self.common.lld && (self.script.script_sections.as_ref()).is_some_and(|sc| sc.insert().is_none()) {
            self.common.entry = String::from("start");
        }
    }

    pub fn finish_output_format(&mut self) -> anyhow::Result<()> {
        use bald_args_elf_formats::RawFormat;
        let targets = &mut self.script.script_targets;
        let mut raw = targets.iter().find_map(|name| RawFormat::from_name(name));
        if !self.common.lld && self.script.target_output == Some((self.input.inputs.len(), true)) {
            raw = Some(RawFormat::Binary);
        }
        targets.retain(|name| RawFormat::from_name(name).is_none());
        // Both frontends take only the first raw/native script OUTPUT_FORMAT.
        let mut first = None;
        for event in &self.script.format_events {
            let keep = bald_script_clause_policy::Repeated::OutputFormat.keep(self.common.lld);
            let _discarded = keep.offer(&mut first, event);
        }
        if let Some(event) = first {
            let big = self.optimization.big_endian;
            let text = event.format.selected_text(big).map_err(|error| error.into_anyhow())?;
            raw = RawFormat::from_name(text);
            *targets = match raw {
                Some(_) => Vec::new(),
                None => vec![text.to_owned()],
            };
        }

        if self.common.lld && raw.is_some_and(|format| format != RawFormat::Binary) {
            anyhow::bail!("unknown output format");
        }
        // GNU --oformat replaces the script; LLD's ELF spelling leaves script binary active.
        if !self.optimization.oformat_explicit
            || self.common.lld && self.optimization.oformat.is_none() && raw.is_some()
        {
            self.optimization.oformat = raw;
        }
        if self.optimization.oformat.is_none() || self.common.lld {
            return Ok(());
        }
        for sections in self.script.script_sections.iter_mut() {
            sections.edit_commands(|commands| {
                for command in commands {
                    if let bald_script_sections::Command::Output(output) = command {
                        output.raw_contents = output.nonalloc && !output.noload;
                        output.nonalloc = output.noload;
                    }
                }
            });
        }
        Ok(())
    }
}

pub struct OptimizationState {
    pub unique_orphans: bool,
    pub relax: bool,
    pub relax_gp: bool,
    /// Explicit `--[no-]branch-to-branch`; unset follows lld: on at `-O2`.
    pub branch_to_branch: Option<bool>,
    pub opt_level: Option<u8>,
    pub merge_sections: bool,
    pub optimize_bb_jumps: bool,
    pub fix_cortex_a53_843419: bool,
    pub fix_cortex_a53_843419_adr: bool,
    pub arm: bald_args_elf::ArmOptions,
    pub fix_cortex_a53_835769: bool,
    /// `-EB` (true) / `-EL` (false): the byte order the command expects.
    pub big_endian: Option<bool>,
    /// `--be8` (true) / `--be32` (false): big-endian ARM's image form.
    pub arm_be8: Option<bool>,
    pub power10_stubs: Option<bool>,
    pub emulation: Option<bald_elf_types::Arch>,
    /// The executable name supplies a default, which OUTPUT_FORMAT can replace.
    pub emulation_default: bool,
    pub osabi: Option<u8>,
    pub emulation_error: Option<String>,
    pub remap_inputs: Vec<(Vec<u8>, PathBuf, usize)>,
    pub android_relr_tags: bool,
    pub memtag: Memtag,
    pub execute_only: bool,
    pub balanced_order: bald_balanced_order_types::BalancedOrder,
    pub call_graph_profile_sort: bald_call_graph_types::CallGraphProfileSort,
    pub call_graph_order: Vec<NamedCallGraphEdge>,
    pub call_graph_order_file: bool,
    pub oformat: Option<bald_args_elf_formats::RawFormat>,
    /// Explicit --oformat overrides the script, even when naming an ELF format.
    pub oformat_explicit: bool,
    pub print_memory_usage: bool,
    pub check_sections: bool,
    pub emit_relocs: bool,
}
impl Default for CommonState {
    fn default() -> Self {
        Self {
            output: PathBuf::from("a.out"),
            output_explicit: false,
            entry: String::from("_start"),
            strip_all: false,
            strip_debug: false,
            strip_debug_gdb: false,
            discard_locals: false,
            temporaries: bald_args_common::Temporaries::OutsideMerge,
            stats: false,
            cache: None,
            fork: true,
            quick_exit: true,
            threads: None,
            invalid_thread_jobs: None,
            icf: IcfArg::None,
            llvm_options: Vec::new(),
            fatal_warnings: false,
            dependency_file: None,
            no_warnings: false,
            shared: false,
            shared_seen: false,
            macho_output_options: false,
            soname: None,
            rpath: Vec::new(),
            aux_hash: 0,
            aux_files: Vec::new(),
            time_trace: None,
            time_trace_on: false,
            time_trace_granularity: 500,
            reproduce: None,
            repro: false,
            init: None,
            map_file: None,
            trace: 0,
            image_base: None,
            entry_explicit: false,
            thumb_entry: false,
            entry_from_script: false,
            entry_native: None,
            relocatable: false,
            chroot: None,
            print_version: false,
            deferred_print: None,
            lld: false,
            llvm_grammar: false,
            cross_driver_options: true,
            information: Default::default(),
        }
    }
}
impl Default for ElfLayoutState {
    fn default() -> Self {
        Self {
            xosegment: false,
            gc_sections: false,
            static_mode: false,
            dynamic_linker: String::from("/lib64/ld-linux-x86-64.so.2"),
            dynamic_linker_given: false,
            pie: false,
            build_id: None,
            build_id_ignored: false,
            build_id_error: None,
            package_metadata: None,
            magic: Magic::default(),
            lld_nmagic: false,
            unique: None,
            section_order: SectionOrder::Input,
            compress_rules: Vec::new(),
            symbol_order: Vec::new(),
            symbol_order_file: false,
            section_ordering: Vec::new(),
            section_ordering_script: None,
            warn_symbol_ordering: false,
            print_icf_sections: false,
            keep_unique: Vec::new(),
            ignore_data_address_equality: false,
            ignore_function_address_equality: false,
            spare_program_headers: None,
            rosegment: true,
            eh_frame_hdr: false,
            no_ld_generated_unwind_info: false,
            eh_frame_hdr_explicit: false,
            hash_style: HashStyle::Both,
            compress_debug: DebugCompress::None,
            section_start: Vec::new(),
            section_start_short: [false; 3],
            content: ContentOptions::default(),
            control: Default::default(),
        }
    }
}
impl Default for ElfLinkState {
    fn default() -> Self {
        Self {
            ignored_z: Vec::new(),
            retain_symbols: None,
            undef_action: UndefAction::default(),
            noinhibit_exec: false,
            allow_shlib_undefined: false,
            report_shlib_undefined: false,
            just_symbols: Vec::new(),
            just_symbol_positions: Vec::new(),
            z: ZOptions::default(),
            print_gc_sections: false,
            print_gc_sections_file: None,
            target_options: Vec::new(),
            orphan_handling: OrphanHandling::default(),
            verbose: false,
            gc_keep_exported: false,
            ignore_unresolved: Vec::new(),
            cmse_implib: false,
            in_implib: None,
            export_dynamic: false,
            sysroot: None,
            spare_dynamic_tags: None,
            unresolved: Unresolved::Default,
            fini: None,
            incremental: false,
            incremental_explicit: false,
            force_common: false,
            relocatable_constructors: false,
            fortran_common: None,
            sort_common: bald_args_elf::SortCommon::None,
            inhibit_common: false,
            default_symver: false,
            dependent_libraries: true,
            gnu_unique: true,
            no_cross_refs: Vec::new(),
            plugins: Vec::new(),
            plugin: None,
            plugin_opts: Vec::new(),
            fat_lto_objects: false,
        }
    }
}
impl Default for ElfDynamicState {
    fn default() -> Self {
        Self {
            rpath_link: Vec::new(),
            legacy_rpath: false,
            audit: Vec::new(),
            depaudit: Vec::new(),
            filter: Vec::new(),
            auxiliary: Vec::new(),
            version_script: None,
            version_exports_section: None,
            version_text: Vec::new(),
            dynamic_list: None,
            dynamic_list_symbolic: false,
            dynamic_data: false,
            dynamic_list_explicit: false,
            no_undefined_version: false,
            wrap: Vec::new(),
            defsyms: Vec::new(),
            defsym_aliases: Vec::new(),
            extraction_definitions: Vec::new(),
            defsym_exprs: Vec::new(),
            defsym_order: Vec::new(),
            cli_script_order: None,
            defsyms_before_script: None,
            bsymbolic: Bsymbolic::Off,
            undefined: Vec::new(),
            wrap_script_reads: Vec::new(),
            require_defined: Vec::new(),
            exclude_libs: Vec::new(),
            undefined_glob: Vec::new(),
        }
    }
}

impl Default for DiagnosticsState {
    fn default() -> Self {
        Self {
            warn_execstack: true,
            warn_execstack_explicit: false,
            error_execstack: false,
            warn_textrel: None,
            warn_common: false,
            warn_rwx_segments: true,
            warn_rwx_explicit: false,
            error_rwx_segments: false,
            print_archive_stats: None,
            why_extract: None,
            print_symbol_counts: None,
            gdb_index: false,
            debug_names: false,
            separate_debug_file: None,
            separate_debug_on: false,
            print_map: false,
            why_live: Vec::new(),
            error_limit: 20,
            save_temps: false,
            print_symbol_order: None,
            trace_symbols: Vec::new(),
            cref: false,
            print_dependencies: false,
        }
    }
}

impl Default for OptimizationState {
    fn default() -> Self {
        Self {
            unique_orphans: false,
            relax: true,
            relax_gp: true,
            branch_to_branch: None,
            opt_level: None,
            merge_sections: true,
            optimize_bb_jumps: false,
            fix_cortex_a53_843419: false,
            fix_cortex_a53_843419_adr: false,
            arm: bald_args_elf::ArmOptions { merge_exidx: true, fix_arm1176: true, ..Default::default() },
            fix_cortex_a53_835769: false,
            big_endian: None,
            arm_be8: None,
            power10_stubs: None,
            emulation: None,
            emulation_default: false,
            osabi: None,
            emulation_error: None,
            remap_inputs: Vec::new(),
            android_relr_tags: false,
            memtag: Memtag::default(),
            execute_only: false,
            balanced_order: Default::default(),
            call_graph_profile_sort: bald_call_graph_types::CallGraphProfileSort::Hfsort,
            call_graph_order: Vec::new(),
            call_graph_order_file: false,
            oformat: None,
            oformat_explicit: false,
            print_memory_usage: false,
            check_sections: true,
            emit_relocs: false,
        }
    }
}

pub struct ZOptions {
    pub execstack: Option<bool>,
    pub relro: bool,
    pub now: bool,
    pub pack_relative_relocs: bool,
    pub pack_dyn_relr: bool,
    pub android_packed_relocs: bool,
    /// -z mark-plt: PLT tags and JUMP_SLOT addends for glibc rewriting.
    pub mark_plt: bool,
    pub no_undefined: bool,
    pub allow_multiple_def: bool,
    pub max_page_size: Option<u64>,
    pub no_section_headers: bool,
    pub relro_explicit: bool,
    pub keep_text_section_prefix: bool,
    pub separate_code: Option<bald_layout_control::SeparateCode>,
    pub flags: ZFlags,
}

impl Default for ZOptions {
    fn default() -> Self {
        Self {
            execstack: None,
            relro: true,
            now: false,
            pack_relative_relocs: false,
            pack_dyn_relr: false,
            android_packed_relocs: false,
            mark_plt: false,
            no_undefined: false,
            allow_multiple_def: false,
            max_page_size: None,
            no_section_headers: false,
            relro_explicit: false,
            keep_text_section_prefix: false,
            separate_code: None,
            flags: ZFlags::default(),
        }
    }
}
