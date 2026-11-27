//! The differential driver. A session builds a generated program, links it
//! through the relink cache into `live/` and with `BALD_CACHE=0` into
//! `scratch/`, and after every edit links both again: whatever the cached
//! link did (null link, patch, full link), its outputs must equal the
//! scratch link's, byte for byte or, where the format documents that a patch
//! matches only in behaviour, under the format's own comparison and in what
//! the program prints.

use bald_test_support_verdict::Verdict;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use bald_test_support_base::fs::make_file_link;

use bald_test_support_relink_program::edits::{Edit, apply};
use bald_test_support_relink_program::program::{Dialect, Program, Unit};
use bald_test_support_relink_program::rng::Rng;

/// The link-side state edits change.
#[derive(Clone, Debug, Default)]
pub struct LinkConfig {
    /// One entry per [`Format::link_flags`] catalog entry.
    flags: Vec<bool>,
    /// A seed for the symbol ordering file's shuffle; `None` for no file.
    pub order: Option<u64>,
    /// Linker script variant (0 is the format's baseline).
    pub script: u32,
    /// Version script variant (0 for none).
    pub version: u32,
}

/// What a format's link sees.
pub struct Spec<'a> {
    pub program: &'a Program,
    pub config: &'a LinkConfig,
    pub hub: &'a Path,
    /// Loose unit objects, in command-line order.
    pub objects: &'a [PathBuf],
    pub archive: Option<&'a Path>,
    /// A second archive, of other copies of some of the first's members.
    pub duplicates: Option<&'a Path>,
    /// Where [`Format::write_aux`] writes ordering files and scripts.
    pub aux: &'a Path,
}

impl Spec<'_> {
    pub fn flags<'c>(&self, catalog: &[&'c str]) -> Vec<&'c str> {
        catalog.iter().zip(&self.config.flags).filter(|(_, on)| **on).map(|(flag, _)| *flag).collect()
    }

    /// Function names in the ordering file's order.
    pub fn ordered_functions(&self) -> Option<Vec<String>> {
        let seed = self.config.order?;
        let mut names = self.program.func_names();
        Rng::new(seed).shuffle(&mut names);
        Some(names)
    }
}

/// One link (possibly several linker runs) into a directory.
#[derive(Debug, Default)]
pub struct LinkRun {
    ok: bool,
    /// Commands and diagnostics, for the repro notes.
    pub(crate) log: String,
    /// One verdict per linker run.
    pub(crate) verdicts: Vec<Verdict>,
    /// Outputs to compare, as file names inside the output directory.
    pub outputs: Vec<String>,
    /// Wall time of the linker runs, driver included.
    pub(crate) wall_ms: f64,
    /// Bald's own `--stats` totals, summed over the linker runs.
    pub(crate) stats_ms: f64,
}

impl LinkRun {
    /// Run one linker command (unless an earlier one failed) and record it.
    pub fn run(&mut self, command: &mut std::process::Command) {
        if !self.ok && !self.log.is_empty() {
            return;
        }
        let start = Instant::now();
        let result = crate::exec::output(command, 300);
        self.wall_ms += start.elapsed().as_secs_f64() * 1e3;
        match result {
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                self.stats_ms += crate::timing::stats_total(&stderr);
                self.log.push_str(&format!("$ {command:?}\n{stderr}"));
                self.ok = output.status.success();
                self.verdicts.push(verdict(&stderr));
            }
            Err(e) => {
                self.log.push_str(&format!("$ {command:?}\n{e}\n"));
                self.ok = false;
            }
        }
    }
}

/// The relink path a `--stats` diagnostic reports.
fn verdict(stderr: &str) -> Verdict {
    // ELF's re-placing patch reports its own phase.
    if stderr.contains("replace-link") {
        return Verdict::Replace;
    }
    if stderr.contains("patch-link") {
        // PE's re-placing patch reports its own phase when it succeeds.
        if stderr.contains(" pe-replace:") { Verdict::Replace } else { Verdict::Patch }
    } else if stderr.contains("null-link") {
        Verdict::Null
    } else {
        Verdict::Full
    }
}

/// The result of comparing one pair of outputs. A format's `compare` is
/// told the outputs diverged while an earlier behaviour-only match stands.
pub enum Same {
    Bytes,
    /// Equal under the format's documented normalisation only: the
    /// programs must also print the same.
    Behaviour,
}

/// A target: how to compile, archive, link, compare and run.
pub trait Format: Sync {
    fn name(&self) -> String;
    fn dialect(&self) -> &Dialect;
    fn compile(&self, source: &Path, object: &Path, flags: &[&str]) -> Result<(), String>;
    fn archive(&self, archive: &Path, members: &[PathBuf]) -> Result<(), String>;
    fn link(&self, spec: &Spec, out: &Path, cache: bool) -> LinkRun;
    fn object_suffix(&self) -> &'static str {
        "o"
    }
    fn archive_name(&self) -> &'static str {
        "libfuzz.a"
    }
    /// The name of a second archive holding copies of every other archived
    /// unit, compiled with `-DFUZZ_DUP` to tell themselves from the first's:
    /// which copy a link takes follows from the command line's order.
    fn duplicates(&self) -> Option<&'static str> {
        None
    }
    /// Link flags edits may toggle; [`Spec::flags`] reads them back.
    fn link_flags(&self) -> &[&'static str] {
        &[]
    }
    fn has_order(&self) -> bool {
        false
    }
    fn script_variants(&self) -> u32 {
        0
    }
    fn version_variants(&self) -> u32 {
        0
    }
    /// Write ordering files and scripts for this step.
    fn write_aux(&self, _spec: &Spec) -> Result<(), String> {
        Ok(())
    }
    /// Files the format needs before the first link (start files, import
    /// libraries), written into `dir`.
    fn setup(&self, _dir: &Path) -> Result<(), String> {
        Ok(())
    }
    fn compare(
        &self,
        live: &Path,
        scratch: &Path,
        _verdicts: &[Verdict],
        _diverged: bool,
        _spec: &Spec,
    ) -> Result<Same, String> {
        bytes_equal(live, scratch).map(|()| Same::Bytes)
    }
    /// Run the program linked into `out`: its output, or why it failed.
    /// `None` when this host cannot run it.
    fn run(&self, _out: &Path) -> Option<Result<String, String>> {
        None
    }
}

pub fn bytes_equal(live: &Path, scratch: &Path) -> Result<(), String> {
    let read = |path: &Path| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
    let (a, b) = (read(live)?, read(scratch)?);
    if a == b {
        return Ok(());
    }
    let at = a.iter().zip(&b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()));
    Err(format!(
        "{} differs from the scratch link: {} vs {} bytes, first difference at {at:#x}",
        live.display(),
        a.len(),
        b.len()
    ))
}

#[derive(Clone)]
struct Version {
    unit: Unit,
    source: String,
    flags: Vec<String>,
    path: PathBuf,
}

/// Verdict counts across steps.
/// What each checked link did, or that the generator made an invalid program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tallied {
    Verdict(Verdict),
    Invalid,
}

pub type Tally = BTreeMap<Tallied, usize>;

struct Session<'f> {
    format: &'f dyn Format,
    dir: tempfile::TempDir,
    seed: u64,
    rng: Rng,
    program: Program,
    config: LinkConfig,
    hub_source: String,
    versions: BTreeMap<u32, Vec<Version>>,
    archive_members: Vec<PathBuf>,
    /// The source and flags of each unit's copy in the second archive.
    duplicates: BTreeMap<u32, (String, Vec<String>)>,
    compiles: u32,
    /// The live output matches the scratch one in behaviour only.
    diverged: bool,
    log: Vec<String>,
    /// The latest links' commands and diagnostics.
    last_notes: String,
    tally: Tally,
}

impl<'f> Session<'f> {
    fn new(format: &'f dyn Format, seed: u64) -> Result<Self, String> {
        let dir = tempfile::Builder::new().prefix("bald-relink-fuzz-").tempdir().map_err(|e| e.to_string())?;
        for sub in ["src", "obj", "in", "aux", "live", "scratch"] {
            std::fs::create_dir_all(dir.path().join(sub)).map_err(|e| e.to_string())?;
        }
        format.setup(dir.path())?;
        let mut rng = Rng::new(seed);
        let program = Program::generate(&mut rng, format.dialect());
        let config = LinkConfig {
            flags: format.link_flags().iter().map(|f| rng.chance(25) && allowed(f)).collect(),
            order: (format.has_order() && rng.chance(25)).then(|| rng.next_u64()),
            script: 0,
            version: 0,
        };
        Ok(Session {
            format,
            dir,
            seed,
            rng,
            program,
            config,
            hub_source: String::new(),
            versions: BTreeMap::new(),
            archive_members: Vec::new(),
            duplicates: BTreeMap::new(),
            compiles: 0,
            diverged: false,
            log: Vec::new(),
            last_notes: String::new(),
            tally: Tally::new(),
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn compile(&self, name: &str, source: &str, flags: &[String], object: &Path) -> Result<(), String> {
        let path = self.path(&format!("src/{name}.c"));
        std::fs::write(&path, source).map_err(|e| e.to_string())?;
        let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        self.format.compile(&path, object, &flags)
    }

    /// The path the command line names for a unit.
    fn input(&self, unit: &Unit) -> PathBuf {
        if unit.symlinked {
            self.path(&format!("in/u{}.{}", unit.id, self.format.object_suffix()))
        } else {
            self.versions[&unit.id].last().unwrap().path.clone()
        }
    }

    /// Bring every object, symlink and the archive up to date with the
    /// model; returns the files written.
    fn sync(&mut self) -> Result<Vec<PathBuf>, String> {
        let dialect = self.format.dialect();
        let suffix = self.format.object_suffix();
        let mut written = Vec::new();
        let mut retargeted = Vec::new();
        let hub = self.program.hub_source(dialect);
        if hub != self.hub_source {
            let object = self.path(&format!("obj/hub.{suffix}"));
            self.compile("hub", &hub, &["-O1".to_owned()], &object)?;
            self.hub_source = hub;
            written.push(object);
        }
        for index in 0..self.program.units.len() {
            let unit = self.program.units[index].clone();
            let source = self.program.unit_source(&unit, dialect);
            let mut flags = vec![dialect.opt_levels[unit.opt].to_owned()];
            if unit.sections {
                flags.extend(["-ffunction-sections".to_owned(), "-fdata-sections".to_owned()]);
            }
            let in_place = self.path(&format!("obj/u{}.{suffix}", unit.id));
            let versions = self.versions.entry(unit.id).or_default();
            let current = versions.last().is_some_and(|v| v.source == source && v.flags == flags);
            if !current {
                // Objects compiled in place have been overwritten since.
                let reuse = versions
                    .iter()
                    .rposition(|v| v.source == source && v.flags == flags && unit.symlinked && v.path != in_place);
                if let Some(at) = reuse {
                    // Point the symlink back at an object built before.
                    let version = versions.remove(at);
                    versions.push(version);
                } else {
                    self.compiles += 1;
                    let path = if unit.symlinked {
                        let name = format!("obj/u{}.v{}.{suffix}", unit.id, self.compiles);
                        self.dir.path().join(name)
                    } else {
                        in_place
                    };
                    self.compile(&format!("u{}", unit.id), &source, &flags, &path)?;
                    written.push(path.clone());
                    let versions = self.versions.get_mut(&unit.id).unwrap();
                    versions.push(Version { unit: unit.clone(), source, flags, path });
                    if versions.len() > 6 {
                        versions.remove(0);
                    }
                }
            }
            let versions = &self.versions[&unit.id];
            if unit.symlinked {
                let link = self.input(&unit);
                let target = &versions.last().unwrap().path;
                if std::fs::read_link(&link).ok().as_ref() != Some(target) {
                    let _ = std::fs::remove_file(&link);
                    make_file_link(target, &link).map_err(|e| e.to_string())?;
                    // Pointing back at an earlier object writes nothing, but
                    // an archive holding a copy of the link is stale.
                    retargeted.push(link);
                }
            }
        }
        let members: Vec<PathBuf> = self.program.units.iter().filter(|u| u.archived).map(|u| self.input(u)).collect();
        let archive = self.path(&format!("obj/{}", self.format.archive_name()));
        let real = |p: &PathBuf| std::fs::canonicalize(p).ok();
        let stale = members != self.archive_members
            || (written.iter().chain(&retargeted)).any(|w| members.iter().any(|m| real(m) == real(w)));
        if stale || (!members.is_empty() && !archive.exists()) {
            let _ = std::fs::remove_file(&archive);
            if !members.is_empty() {
                self.format.archive(&archive, &members)?;
                written.push(archive);
            }
            self.archive_members = members;
        }
        if let Some(name) = self.format.duplicates() {
            self.sync_duplicates(name, &mut written)?;
        }
        Ok(written)
    }

    /// Bring the second archive up to date with the archived units it
    /// holds copies of.
    fn sync_duplicates(&mut self, name: &str, written: &mut Vec<PathBuf>) -> Result<(), String> {
        let dialect = self.format.dialect();
        let copy = |id: u32| self.path(&format!("obj/dup{id}.{}", self.format.object_suffix()));
        let mut held = BTreeMap::new();
        let mut stale = false;
        for unit in self.program.units.iter().filter(|unit| unit.archived && unit.id % 2 == 1) {
            let source = self.program.unit_source(unit, dialect);
            let mut flags = vec![dialect.opt_levels[unit.opt].to_owned(), "-DFUZZ_DUP".to_owned()];
            if unit.sections {
                flags.extend(["-ffunction-sections".to_owned(), "-fdata-sections".to_owned()]);
            }
            let now = (source, flags);
            if self.duplicates.get(&unit.id) != Some(&now) {
                self.compile(&format!("u{}", unit.id), &now.0, &now.1, &copy(unit.id))?;
                stale = true;
            }
            held.insert(unit.id, now);
        }
        let archive = self.path(&format!("obj/{name}"));
        if stale || held.len() != self.duplicates.len() {
            let _ = std::fs::remove_file(&archive);
            if !held.is_empty() {
                self.format.archive(&archive, &held.keys().map(|id| copy(*id)).collect::<Vec<_>>())?;
                written.push(archive);
            }
        }
        self.duplicates = held;
        Ok(())
    }

    fn inputs(&self) -> Vec<PathBuf> {
        let mut files = vec![self.path(&format!("obj/hub.{}", self.format.object_suffix()))];
        for unit in &self.program.units {
            files.push(std::fs::canonicalize(self.input(unit)).unwrap_or_default());
        }
        if !self.archive_members.is_empty() {
            files.push(self.path(&format!("obj/{}", self.format.archive_name())));
        }
        files.extend(
            self.format
                .duplicates()
                .filter(|_| !self.duplicates.is_empty())
                .map(|name| self.path(&format!("obj/{name}"))),
        );
        files
    }

    #[expect(clippy::wildcard_enum_match_arm)]
    fn edit(&mut self, edit: Edit) -> Result<String, String> {
        let dialect = self.format.dialect().clone();
        if let Some(text) = apply(&mut self.program, edit, &mut self.rng, &dialect) {
            if let Edit::Racy(..) = edit {
                let before: Vec<(PathBuf, SystemTime)> = self
                    .inputs()
                    .into_iter()
                    .filter_map(|p| Some((p.clone(), std::fs::metadata(&p).ok()?.modified().ok()?)))
                    .collect();
                for written in self.sync()? {
                    let written = std::fs::canonicalize(&written).map_err(|e| e.to_string())?;
                    if let Some((_, mtime)) = before.iter().find(|(p, _)| *p == written) {
                        let file = std::fs::File::options().write(true).open(&written);
                        file.and_then(|f| f.set_modified(*mtime)).map_err(|e| e.to_string())?;
                    }
                }
                return Ok(format!("{text}, keeping the old mtime"));
            }
            self.sync()?;
            return Ok(text);
        }
        let text = match edit {
            Edit::Revert(u) => {
                let unit = &self.program.units[u % self.program.units.len()];
                let versions = &self.versions[&unit.id];
                if versions.len() < 2 {
                    return Ok("no earlier version".into());
                }
                let mut old = versions[versions.len() - 2].unit.clone();
                old.symlinked = unit.symlinked;
                old.archived = unit.archived;
                let index = u % self.program.units.len();
                self.program.units[index] = old;
                self.program.prune();
                self.sync()?;
                format!("revert unit {}", self.program.units[index].id)
            }
            Edit::Touch(i) => {
                let files = self.inputs();
                let file = &files[i % files.len()];
                let bytes = std::fs::read(file).map_err(|e| e.to_string())?;
                std::thread::sleep(Duration::from_millis(5));
                std::fs::write(file, bytes).map_err(|e| e.to_string())?;
                format!("touch {}", file.display())
            }
            Edit::LinkFlag(i) => {
                let catalog = self.format.link_flags();
                if catalog.is_empty() {
                    return Ok("no link flags".into());
                }
                let at = i % catalog.len();
                self.config.flags[at] = !self.config.flags[at] && allowed(catalog[at]);
                format!("{} {}", catalog[at], self.config.flags[at])
            }
            Edit::Order => {
                self.config.order = (self.format.has_order() && self.rng.chance(75)).then(|| self.rng.next_u64());
                format!("order {:?}", self.config.order)
            }
            Edit::Script => {
                let variants = self.format.script_variants();
                self.config.script = if variants > 0 { self.rng.range(0, variants) } else { 0 };
                format!("script {}", self.config.script)
            }
            Edit::VersionScript => {
                let variants = self.format.version_variants();
                self.config.version = if variants > 0 { self.rng.range(0, variants) } else { 0 };
                format!("version script {}", self.config.version)
            }
            _ => unreachable!("model edits apply above"),
        };
        Ok(text)
    }

    /// Link live and scratch, and check them against each other.
    fn check(&mut self) -> Result<Option<String>, String> {
        let objects: Vec<PathBuf> = self.program.units.iter().filter(|u| !u.archived).map(|u| self.input(u)).collect();
        let archive = self.path(&format!("obj/{}", self.format.archive_name()));
        let hub = self.path(&format!("obj/hub.{}", self.format.object_suffix()));
        let aux = self.path("aux");
        let duplicates = self.format.duplicates().filter(|_| !self.duplicates.is_empty());
        let duplicates = duplicates.map(|name| self.path(&format!("obj/{name}")));
        let spec = Spec {
            program: &self.program,
            config: &self.config,
            hub: &hub,
            objects: &objects,
            archive: (!self.archive_members.is_empty()).then_some(archive.as_path()),
            duplicates: duplicates.as_deref(),
            aux: &aux,
        };
        self.format.write_aux(&spec)?;
        let (live_dir, scratch_dir) = (self.path("live"), self.path("scratch"));
        let live = self.format.link(&spec, &live_dir, true);
        let scratch = self.format.link(&spec, &scratch_dir, false);
        let notes = format!("live:\n{}\nscratch:\n{}", live.log, scratch.log);
        self.last_notes.clone_from(&notes);
        if live.ok != scratch.ok {
            return Err(format!("live link ok={} but scratch ok={}\n{notes}", live.ok, scratch.ok));
        }
        if !live.ok {
            return Ok(Some(notes));
        }
        for verdict in &live.verdicts {
            *self.tally.entry(Tallied::Verdict(*verdict)).or_default() += 1;
        }
        let step = self.log.iter().rev().find(|l| l.starts_with("step"));
        crate::timing::record(&self.format.name(), self.seed, step, &live, &scratch);
        // Why each cached link fell back, for the edit log.
        let reasons: Vec<&str> = live.log.lines().filter_map(|line| line.split("declined: ").nth(1)).collect();
        self.log.push(format!("  live {:?} {reasons:?}", live.verdicts));
        // After a patch that matched only in behaviour, the live output
        // keeps differing in bytes until a full link replaces it.
        if live.verdicts.iter().all(|v| *v == Verdict::Full) {
            self.diverged = false;
        }
        // A link that rests (`BALD_INTERNAL_REPLACE_SPACING=eager`) is made as one no
        // patch is asked of: its bytes are not an `--incremental` link's.
        let diverged = self.diverged || live.log.contains("incremental link resting");
        let mut behaviour = false;
        for name in &live.outputs {
            let same = self
                .format
                .compare(&live_dir.join(name), &scratch_dir.join(name), &live.verdicts, diverged, &spec)
                .map_err(|e| format!("{e}\nverdicts {:?}\n{notes}", live.verdicts))?;
            behaviour |= matches!(same, Same::Behaviour);
        }
        self.diverged |= behaviour;
        match self.format.run(&live_dir) {
            Some(Err(e)) => return Err(format!("the live program failed: {e}\n{notes}")),
            Some(Ok(out)) if behaviour => match self.format.run(&scratch_dir) {
                Some(Ok(want)) if want == out => {}
                other => {
                    return Err(format!("the live program printed {out:?}, the scratch one {other:?}\n{notes}"));
                }
            },
            _ => {}
        }
        Ok(None)
    }

    /// Link, then apply `edits` one at a time and check after each.
    fn drive(&mut self, edits: impl IntoIterator<Item = Edit>) -> Result<(), String> {
        self.sync()?;
        self.log.push(format!("seed {} initial: {:#?}", self.seed, self.program));
        if let Some(notes) = self.check()? {
            return Err(format!("the initial program does not link\n{notes}"));
        }
        for (step, edit) in edits.into_iter().enumerate() {
            let snapshot = (self.program.clone(), self.config.clone());
            let text = self.edit(edit)?;
            self.log.push(format!("step {step}: {edit:?}: {text}"));
            if self.check()?.is_some() {
                // Both links refused the edit: the generator made an
                // invalid program. Undo it and carry on.
                *self.tally.entry(Tallied::Invalid).or_default() += 1;
                self.log.push(format!("step {step}: invalid, undone"));
                (self.program, self.config) = snapshot;
                self.sync()?;
            }
        }
        Ok(())
    }

    fn fuzz(&mut self, steps: usize) -> Result<(), String> {
        let link_edits =
            !self.format.link_flags().is_empty() || self.format.has_order() || self.format.script_variants() > 0;
        let mut rng = Rng::new(self.seed.wrapping_mul(31).wrapping_add(7));
        let skip = skipped();
        let edits: Vec<Edit> = (0..steps)
            .map(|_| {
                loop {
                    let edit = Edit::random(&mut rng, link_edits);
                    let name = format!("{edit:?}");
                    if !skip.iter().any(|s| name.split('(').next() == Some(s.as_str())) {
                        break edit;
                    }
                }
            })
            .collect();
        self.drive(edits)
    }

    /// Keep the directory and write the edit log into it; returns a report.
    fn preserve(self, failure: &str) -> String {
        let dir = self.dir.keep();
        let notes = format!(
            "format {}\nseed {}\n{}\n\nFAILURE:\n{failure}\n\nLAST LINKS:\n{}",
            self.format.name(),
            self.seed,
            self.log.join("\n"),
            self.last_notes
        );
        let _ = std::fs::write(dir.join("REPRO.txt"), &notes);
        let last = self.log.iter().rev().find(|l| l.starts_with("step"));
        let last = last.cloned().unwrap_or_default();
        format!(
            "{} seed {}: {}\n  last edit: {last}\n  kept in {}",
            self.format.name(),
            self.seed,
            failure.lines().next().unwrap_or(""),
            dir.display()
        )
    }
}

/// Edit kinds (`Revert`) and link flags (`--emit-relocs`) listed in
/// `BALD_RELINK_FUZZ_SKIP`, comma-separated: a long run can steer around a
/// bug it already found.
fn skipped() -> Vec<String> {
    std::env::var("BALD_RELINK_FUZZ_SKIP")
        .map(|v| v.split(',').map(|s| s.trim().to_owned()).collect())
        .unwrap_or_default()
}

fn allowed(flag: &str) -> bool {
    !skipped().iter().any(|s| s == flag)
}

fn env_number(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

/// Run `format` over seeds. The default run is short; the environment
/// lengthens it:
///
/// * `BALD_RELINK_FUZZ_STEPS`: edits per seed (long mode).
/// * `BALD_RELINK_FUZZ_SEEDS`: how many seeds (default 1000 in long mode).
/// * `BALD_RELINK_FUZZ_SEED`: the first seed (default 1).
/// * `BALD_RELINK_FUZZ_SECONDS`: start no new seed after this long.
/// * `BALD_RELINK_FUZZ_JOBS`: seeds run at once (default 1).
/// * `BALD_RELINK_FUZZ_KEEP`: keep every session's directory, to replay a
///   seed up to the step before a failure.
/// * `BALD_RELINK_FUZZ_SKIP`: edit kinds and link flags never to use.
///
/// Panics listing every failing seed, each with a kept directory holding
/// `REPRO.txt`.
pub fn fuzz(format: &dyn Format, default_seeds: u64, default_steps: usize) {
    let long = env_number("BALD_RELINK_FUZZ_STEPS");
    let steps = long.map_or(default_steps, |s| s as usize);
    let seeds = env_number("BALD_RELINK_FUZZ_SEEDS").unwrap_or(if long.is_some() { 1000 } else { default_seeds });
    let first = env_number("BALD_RELINK_FUZZ_SEED").unwrap_or(1);
    let deadline = env_number("BALD_RELINK_FUZZ_SECONDS").map(|s| Instant::now() + Duration::from_secs(s));
    let jobs = env_number("BALD_RELINK_FUZZ_JOBS").unwrap_or(1).max(1);
    let keep = std::env::var_os("BALD_RELINK_FUZZ_KEEP").is_some();
    let next = std::sync::atomic::AtomicU64::new(first);
    let results = std::sync::Mutex::new((Tally::new(), Vec::new(), 0u64));
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if seed >= first + seeds || deadline.is_some_and(|d| Instant::now() > d) {
                        break;
                    }
                    let outcome = Session::new(format, seed).and_then(|mut session| match session.fuzz(steps) {
                        Ok(()) if keep => {
                            let tally = session.tally.clone();
                            eprintln!("{}", session.preserve("none (BALD_RELINK_FUZZ_KEEP)"));
                            Ok(tally)
                        }
                        Ok(()) => Ok(session.tally),
                        Err(e) => Err(session.preserve(&e)),
                    });
                    let mut results = results.lock().unwrap();
                    results.2 += 1;
                    match outcome {
                        Ok(tally) => {
                            for (verdict, count) in tally {
                                *results.0.entry(verdict).or_default() += count;
                            }
                        }
                        Err(report) => {
                            eprintln!("FINDING {report}");
                            results.1.push(report);
                        }
                    }
                }
            });
        }
    });
    let (tally, findings, ran) = results.into_inner().unwrap();
    eprintln!("{}: {ran} seeds x {steps} steps: {tally:?}", format.name());
    assert!(findings.is_empty(), "{} relink findings:\n{}", findings.len(), findings.join("\n"));
}

/// Run one fixed edit sequence on `seed`'s program.
pub fn scenario(format: &dyn Format, seed: u64, edits: &[Edit]) -> Tally {
    let mut session = Session::new(format, seed).unwrap();
    // Scenarios turn link flags on themselves.
    session.config.flags.fill(false);
    session.config.order = None;
    match session.drive(edits.iter().copied()) {
        Ok(()) => session.tally,
        Err(e) => panic!("{}", session.preserve(&e)),
    }
}
