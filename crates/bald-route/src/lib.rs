//! Opt-in workload-shape capture for offline routing experiments.
//!
//! `BALD_ROUTE_DIR=/outside/git` writes one atomic, path-free JSON record for
//! each successful full ELF link. Collecting and serialising observations is
//! off unless the variable is set; it is deliberately an experiment, not
//! hidden hot-path telemetry. The normal automatic router shares the lifecycle
//! vocabulary below but never enables recording.

use bald_elf::{SHF_ALLOC, SHF_EXECINSTR, SHF_MERGE, SHT_NOBITS, SHT_RELA};
use bald_input_types::{FileRef, LoadedFile, RawInput};
use bald_timing::PhaseSample;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SCHEMA: &str = "bald.workload-shape";
const SCHEMA_VERSION: u32 = 7;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PoolLifecycle {
    Single,
    Fresh,
    Prewarmed,
    Precreated,
}

impl PoolLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Fresh => "fresh",
            Self::Prewarmed => "prewarmed",
            Self::Precreated => "precreated",
        }
    }
}

pub struct Config {
    environment: bald_env::RouteConfig,
}

#[derive(Clone, Copy)]
pub enum CommandInputKind {
    File,
    Library,
    Framework,
}

#[derive(Default)]
pub struct CommandShape {
    inputs: u64,
    direct_files: u64,
    libraries: u64,
    frameworks: u64,
    whole_archive_inputs: u64,
}

impl CommandShape {
    pub fn observe(&mut self, kind: CommandInputKind, whole_archive: bool) {
        self.inputs += 1;
        match kind {
            CommandInputKind::File => self.direct_files += 1,
            CommandInputKind::Library => self.libraries += 1,
            CommandInputKind::Framework => self.frameworks += 1,
        }
        self.whole_archive_inputs += u64::from(whole_archive);
    }
}

#[derive(Clone, Copy)]
pub enum IcfMode {
    None,
    Safe,
    All,
}

impl IcfMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Safe => "safe",
            Self::All => "all",
        }
    }
}

#[derive(Clone, Copy)]
pub enum DebugCompression {
    None,
    Zlib,
    Zstd,
}

impl DebugCompression {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Zlib => "zlib",
            Self::Zstd => "zstd",
        }
    }
}

#[derive(Clone, Copy)]
pub struct SemanticShape {
    pub gc_sections: bool,
    pub icf: IcfMode,
    pub static_mode: bool,
    pub pie: bool,
    pub shared: bool,
    pub relocatable: bool,
    pub incremental: bool,
    pub strip_all: bool,
    pub strip_debug: bool,
    pub compress_debug: DebugCompression,
    pub build_id: bool,
}

pub struct RecordOptions {
    pub requested_threads: Option<usize>,
    pub command: CommandShape,
    pub semantics: SemanticShape,
}

impl Config {
    pub fn new(environment: bald_env::RouteConfig) -> Self {
        Self { environment }
    }

    pub fn enabled(&self) -> bool {
        self.environment.directory().is_some()
    }

    /// Fixed first-stage width for opt-in workload-routing experiments.
    pub fn bootstrap_threads(&self) -> Option<usize> {
        self.environment.bootstrap_threads()
    }

    /// Post-expand pool lifecycle for the opt-in two-stage experiment.
    ///
    /// This variable has no effect unless workload capture and the fixed
    /// bootstrap control are both enabled. An invalid experimental control is
    /// a hard error instead of silently contaminating a labelled batch.
    pub fn pool_lifecycle(&self) -> anyhow::Result<PoolLifecycle> {
        match self.environment.pool_lifecycle() {
            None => Ok(PoolLifecycle::Fresh),
            Some(value) if value == "fresh" => Ok(PoolLifecycle::Fresh),
            Some(value) if value == "prewarmed" => Ok(PoolLifecycle::Prewarmed),
            Some(value) if value == "precreated" => Ok(PoolLifecycle::Precreated),
            Some(value) => anyhow::bail!(
                "BALD_ROUTE_POOL_LIFECYCLE must be 'fresh', 'prewarmed', or 'precreated', got {:?}",
                value
            ),
        }
    }
}

#[derive(Default)]
struct UnitCounts {
    units: u64,
    bytes: u64,
    objects: u64,
    object_bytes: u64,
    archive_members: u64,
    archive_member_bytes: u64,
    lto: u64,
    lto_bytes: u64,
    dsos: u64,
}

#[derive(Default)]
struct LiveShape {
    objects: u64,
    object_bytes: u64,
    dsos: u64,
    sections: u64,
    alloc_sections: u64,
    alloc_section_bytes: u64,
    executable_section_bytes: u64,
    merge_section_bytes: u64,
    debug_section_bytes: u64,
    unwind_section_bytes: u64,
    symbols: u64,
    global_symbols: u64,
    relocations: u64,
    alloc_relocations: u64,
    comdat_groups: u64,
}

pub struct WorkloadRecord {
    dir: PathBuf,
    workload_id: Option<String>,
    estimated_input_bytes: Option<u64>,
    pool_lifecycle: PoolLifecycle,
    intermediate_workers: Option<u64>,
    refinement_phase: Option<&'static str>,
    bootstrap_workers: u64,
    workers: u64,
    available_cpus: u64,
    logical_per_core: u64,
    performance_cores: Option<u64>,
    requested_threads: Option<u64>,
    thread_source: &'static str,
    command_inputs: u64,
    direct_files: u64,
    libraries: u64,
    frameworks: u64,
    whole_archive_inputs: u64,
    gc_sections: bool,
    icf: &'static str,
    static_mode: bool,
    pie: bool,
    shared: bool,
    relocatable: bool,
    incremental: bool,
    strip_all: bool,
    strip_debug: bool,
    compress_debug: &'static str,
    build_id: bool,
    expanded: UnitCounts,
    post_lto: UnitCounts,
    archive_members_selected: u64,
    archive_member_bytes_selected: u64,
    live: LiveShape,
}

impl WorkloadRecord {
    pub fn new(
        config: &Config,
        worker_environment: bald_env::WorkerConfig,
        options: RecordOptions,
        estimated_input_bytes: Option<u64>,
        pool_lifecycle: PoolLifecycle,
        bootstrap_workers: usize,
        workers: usize,
    ) -> Option<Self> {
        let dir = config.environment.directory()?.to_owned();
        let RecordOptions {
            requested_threads,
            command,
            semantics,
        } = options;
        let (thread_source, requested_threads) = if let Some(n) = requested_threads {
            ("argument", Some(n as u64))
        } else if let Some(n) = worker_environment.threads() {
            ("rayon_env", Some(n as u64))
        } else {
            ("automatic", None)
        };
        let (logical_per_core, performance_cores) = bald_pool_topology::topology();
        Some(Self {
            dir,
            workload_id: config.environment.workload_id().map(str::to_owned),
            estimated_input_bytes,
            pool_lifecycle,
            intermediate_workers: None,
            refinement_phase: None,
            bootstrap_workers: bootstrap_workers as u64,
            workers: workers as u64,
            available_cpus: std::thread::available_parallelism().map_or(1, |n| n.get()) as u64,
            logical_per_core: logical_per_core as u64,
            performance_cores: performance_cores.map(|n| n as u64),
            requested_threads,
            thread_source,
            command_inputs: command.inputs,
            direct_files: command.direct_files,
            libraries: command.libraries,
            frameworks: command.frameworks,
            whole_archive_inputs: command.whole_archive_inputs,
            gc_sections: semantics.gc_sections,
            icf: semantics.icf.as_str(),
            static_mode: semantics.static_mode,
            pie: semantics.pie,
            shared: semantics.shared,
            relocatable: semantics.relocatable,
            incremental: semantics.incremental,
            strip_all: semantics.strip_all,
            strip_debug: semantics.strip_debug,
            compress_debug: semantics.compress_debug.as_str(),
            build_id: semantics.build_id,
            expanded: UnitCounts::default(),
            post_lto: UnitCounts::default(),
            archive_members_selected: 0,
            archive_member_bytes_selected: 0,
            live: LiveShape::default(),
        })
    }

    pub fn observe_expanded(&mut self, raw: &[RawInput]) {
        self.expanded = count_raw(raw);
    }

    pub fn observe_post_lto(&mut self, raw: &[RawInput]) {
        self.post_lto = count_raw(raw);
    }

    pub fn observe_extraction(&mut self, loaded: &[LoadedFile], live: &[bool]) {
        for (file, selected) in loaded.iter().zip(live) {
            if !selected {
                continue;
            }
            if let LoadedFile::Lazy { data, .. } = file {
                self.archive_members_selected += 1;
                self.archive_member_bytes_selected = self
                    .archive_member_bytes_selected
                    .saturating_add(data.len() as u64);
            }
        }
    }

    pub fn observe_raw_extraction(&mut self, raw: &[RawInput], live: &[bool]) {
        for (unit, selected) in raw.iter().zip(live) {
            if !selected {
                continue;
            }
            if let RawInput::Member(member) = unit {
                self.archive_members_selected += 1;
                self.archive_member_bytes_selected = self
                    .archive_member_bytes_selected
                    .saturating_add(member.data.len() as u64);
            }
        }
    }

    pub fn observe_live(&mut self, files: &[FileRef], dsos: &[bald_dynamic::SharedObject]) {
        self.live.objects = files.len() as u64;
        self.live.dsos = dsos.len() as u64;
        for file in files {
            self.live.object_bytes = self
                .live
                .object_bytes
                .saturating_add(file.data.len() as u64);
            self.live.sections = self
                .live
                .sections
                .saturating_add(file.sections.len() as u64);
            self.live.symbols = self.live.symbols.saturating_add(file.symbols.len() as u64);
            self.live.global_symbols = self
                .live
                .global_symbols
                .saturating_add(file.symbols.len().saturating_sub(file.first_global) as u64);
            self.live.alloc_relocations = self
                .live
                .alloc_relocations
                .saturating_add(file.alloc_rela_count as u64);
            self.live.comdat_groups = self
                .live
                .comdat_groups
                .saturating_add(file.comdat_groups.len() as u64);
            for section in file.sections {
                let size = section.sh_size;
                if section.sh_type == SHT_RELA {
                    self.live.relocations = self
                        .live
                        .relocations
                        .saturating_add(size / std::mem::size_of::<bald_elf_abi::Rela>() as u64);
                }
                if section.sh_flags & SHF_ALLOC != 0 {
                    self.live.alloc_sections += 1;
                    if section.sh_type != SHT_NOBITS {
                        self.live.alloc_section_bytes =
                            self.live.alloc_section_bytes.saturating_add(size);
                    }
                }
                if section.sh_flags & SHF_EXECINSTR != 0 {
                    self.live.executable_section_bytes =
                        self.live.executable_section_bytes.saturating_add(size);
                }
                if section.sh_flags & SHF_MERGE != 0 {
                    self.live.merge_section_bytes =
                        self.live.merge_section_bytes.saturating_add(size);
                }
                let name = file.section_name(section);
                if name.starts_with(b".debug_") || name.starts_with(b".zdebug_") {
                    self.live.debug_section_bytes =
                        self.live.debug_section_bytes.saturating_add(size);
                }
                if matches!(name, b".eh_frame" | b".eh_frame_hdr") {
                    self.live.unwind_section_bytes =
                        self.live.unwind_section_bytes.saturating_add(size);
                }
            }
        }
    }

    pub fn observe_pool_refinement(
        &mut self,
        phase: &'static str,
        intermediate_workers: Option<usize>,
    ) {
        self.refinement_phase = Some(phase);
        self.intermediate_workers = intermediate_workers.map(|workers| workers as u64);
    }

    /// A recording failure never fails a link. The opt-in collector reports
    /// it loudly, while the output that was already produced stays usable.
    pub fn write(&self, output: &Path, phases: &[PhaseSample]) {
        if let Err(error) = self.write_inner(output, phases) {
            eprintln!("bald: cannot write workload-shape record: {error}");
        }
    }

    fn write_inner(&self, output: &Path, phases: &[PhaseSample]) -> io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let recorded_unix_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| {
                io::Error::other(format!("system clock precedes Unix epoch: {error}"))
            })?
            .as_nanos();
        let pid = std::process::id();
        let output_bytes = output
            .metadata()
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("cannot inspect output {}: {error}", output.display()),
                )
            })?
            .len();
        let body = self.to_json(recorded_unix_ns, pid, output_bytes, phases);
        for sequence in 0..100u32 {
            let stem = format!("route-{recorded_unix_ns}-{pid}-{sequence}");
            let temporary = self.dir.join(format!(".{stem}.tmp"));
            let final_path = self.dir.join(format!("{stem}.json"));
            match create_new(&temporary) {
                Ok(mut file) => {
                    let result = file.write_all(body.as_bytes());
                    drop(file);
                    let result = result.and_then(|()| std::fs::rename(&temporary, &final_path));
                    if let Err(error) = result {
                        return Err(error_with_cleanup(error, &temporary));
                    }
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique record filename",
        ))
    }

    fn to_json(
        &self,
        recorded_unix_ns: u128,
        pid: u32,
        output_bytes: u64,
        phases: &[PhaseSample],
    ) -> String {
        let mut out = String::with_capacity(3072);
        write!(
            out,
            "{{\"schema\":\"{SCHEMA}\",\"version\":{SCHEMA_VERSION},\"recorded_unix_ns\":{recorded_unix_ns},\"pid\":{pid},\"platform\":{{\"os\":\"{}\",\"arch\":\"{}\",\"available_cpus\":{},\"logical_per_core\":{},\"performance_cores\":{}}},",
            std::env::consts::OS,
            std::env::consts::ARCH,
            self.available_cpus,
            self.logical_per_core,
            optional_number(self.performance_cores),
        )
        .unwrap();
        out.push_str("\"workload_id\":");
        push_optional_json_string(&mut out, self.workload_id.as_deref());
        out.push_str(
            ",\"measurement\":{\"wall_scope\":\"main-entry-through-output-completion-and-plugin-cleanup\",\"cpu_scope\":\"link-process-and-reaped-descendants-plus-prefork-coordinator-through-prefork-snapshot\",\"minor_fault_scope\":\"link-process-and-reaped-descendants-plus-prefork-coordinator-through-prefork-snapshot\",\"excluded_work\":[\"route-observation-probes\",\"route-record-serialization\",\"success-notification\",\"post-notify-teardown\"],\"excluded_resources\":[\"fork-coordinator-after-prefork-snapshot\",\"unreaped-descendants\"]}",
        );
        write!(
            out,
            ",\"route\":{{\"thread_source\":\"{}\",\"requested_threads\":{},\"pool_lifecycle\":\"{}\",\"bootstrap_workers\":{},\"intermediate_workers\":{},\"workers\":{},\"refinement_phase\":",
            self.thread_source,
            optional_number(self.requested_threads),
            self.pool_lifecycle.as_str(),
            self.bootstrap_workers,
            optional_number(self.intermediate_workers),
            self.workers,
        )
        .unwrap();
        push_optional_json_string(&mut out, self.refinement_phase);
        out.push('}');
        write!(
            out,
            ",\"semantics\":{{\"gc_sections\":{},\"icf\":\"{}\",\"static\":{},\"pie\":{},\"shared\":{},\"relocatable\":{},\"incremental\":{},\"strip_all\":{},\"strip_debug\":{},\"compress_debug\":\"{}\",\"build_id\":{}}}",
            self.gc_sections,
            self.icf,
            self.static_mode,
            self.pie,
            self.shared,
            self.relocatable,
            self.incremental,
            self.strip_all,
            self.strip_debug,
            self.compress_debug,
            self.build_id,
        )
        .unwrap();
        write!(
            out,
            ",\"command\":{{\"inputs\":{},\"direct_files\":{},\"libraries\":{},\"frameworks\":{},\"whole_archive_inputs\":{},\"estimated_input_bytes\":{}}}",
            self.command_inputs,
            self.direct_files,
            self.libraries,
            self.frameworks,
            self.whole_archive_inputs,
            optional_number(self.estimated_input_bytes),
        )
        .unwrap();
        push_unit_counts(&mut out, "expanded", &self.expanded);
        push_unit_counts(&mut out, "post_lto", &self.post_lto);
        write!(
            out,
            ",\"extraction\":{{\"archive_members_selected\":{},\"archive_member_bytes_selected\":{}}}",
            self.archive_members_selected, self.archive_member_bytes_selected,
        )
        .unwrap();
        let live = &self.live;
        write!(
            out,
            ",\"live\":{{\"objects\":{},\"object_bytes\":{},\"dsos\":{},\"sections\":{},\"alloc_sections\":{},\"alloc_section_bytes\":{},\"executable_section_bytes\":{},\"merge_section_bytes\":{},\"debug_section_bytes\":{},\"unwind_section_bytes\":{},\"symbols\":{},\"global_symbols\":{},\"relocations\":{},\"alloc_relocations\":{},\"comdat_groups\":{}}}",
            live.objects,
            live.object_bytes,
            live.dsos,
            live.sections,
            live.alloc_sections,
            live.alloc_section_bytes,
            live.executable_section_bytes,
            live.merge_section_bytes,
            live.debug_section_bytes,
            live.unwind_section_bytes,
            live.symbols,
            live.global_symbols,
            live.relocations,
            live.alloc_relocations,
            live.comdat_groups,
        )
        .unwrap();
        write!(
            out,
            ",\"result\":{{\"output_bytes\":{output_bytes}}},\"phases\":["
        )
        .unwrap();
        for (index, phase) in phases.iter().enumerate() {
            if index != 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_optional_json_string(&mut out, Some(&phase.name));
            write!(
                out,
                ",\"wall_ns\":{},\"cpu_ns\":{},\"child_cpu_ns\":{},\"minor_faults\":{},\"child_minor_faults\":{},\"arena_bytes\":{},\"total_wall_ns\":{}}}",
                phase.wall_ns,
                phase.cpu_ns,
                phase.child_cpu_ns,
                phase.minor_faults,
                phase.child_minor_faults,
                phase.arena_bytes,
                phase.total_wall_ns,
            )
            .unwrap();
        }
        out.push_str("]}\n");
        out
    }
}

fn count_raw(raw: &[RawInput]) -> UnitCounts {
    let mut counts = UnitCounts {
        units: raw.len() as u64,
        ..UnitCounts::default()
    };
    for unit in raw {
        match unit {
            RawInput::Object(object) => {
                counts.objects += 1;
                counts.object_bytes = counts.object_bytes.saturating_add(object.data.len() as u64);
            }
            RawInput::Member(member) => {
                counts.archive_members += 1;
                counts.archive_member_bytes = counts
                    .archive_member_bytes
                    .saturating_add(member.data.len() as u64);
            }
            RawInput::Lto(unit) => {
                counts.lto += 1;
                counts.lto_bytes = counts.lto_bytes.saturating_add(unit.data.len() as u64);
            }
            RawInput::Dso(_) => counts.dsos += 1,
        }
    }
    counts.bytes = counts
        .object_bytes
        .saturating_add(counts.archive_member_bytes)
        .saturating_add(counts.lto_bytes);
    counts
}

fn create_new(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn error_with_cleanup(error: io::Error, temporary: &Path) -> io::Error {
    match std::fs::remove_file(temporary) {
        Ok(()) => error,
        Err(cleanup) if cleanup.kind() == io::ErrorKind::NotFound => error,
        Err(cleanup) => io::Error::new(
            error.kind(),
            format!(
                "{error}; additionally failed to remove {}: {cleanup}",
                temporary.display()
            ),
        ),
    }
}

fn optional_number(value: Option<u64>) -> String {
    value.map_or_else(|| "null".to_string(), |n| n.to_string())
}

fn push_unit_counts(out: &mut String, name: &str, counts: &UnitCounts) {
    write!(
        out,
        ",\"{name}\":{{\"units\":{},\"bytes\":{},\"objects\":{},\"object_bytes\":{},\"archive_members\":{},\"archive_member_bytes\":{},\"lto\":{},\"lto_bytes\":{},\"dsos\":{}}}",
        counts.units,
        counts.bytes,
        counts.objects,
        counts.object_bytes,
        counts.archive_members,
        counts.archive_member_bytes,
        counts.lto,
        counts.lto_bytes,
        counts.dsos,
    )
    .unwrap();
}

fn push_optional_json_string(out: &mut String, value: Option<&str>) {
    let Some(value) = value else {
        out.push_str("null");
        return;
    };
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c <= '\u{1f}' => write!(out, "\\u{:04x}", c as u32).unwrap(),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_string_escaping() {
        let mut out = String::new();
        push_optional_json_string(&mut out, Some("a\"b\\c\n\u{1f}"));
        assert_eq!(out, "\"a\\\"b\\\\c\\n\\u001f\"");
    }
}
