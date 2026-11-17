#![cfg(not(windows))]

//! ELF relink differential fuzzing: generated C programs linked with glibc
//! through a GCC driver, edited step by step, and linked through the relink
//! cache and from scratch after every edit; outputs must match byte for
//! byte and the program must run. x86-64 runs natively; AArch64 and riscv64
//! run under qemu-user when their cross toolchains are installed. See
//! `bald-test-support-relink` and the long mode in `scripts/README.md`.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_base::elf_libc::glibc_static_available;
use bald_test_support_base::fs::make_file_link;
use bald_test_support_relink::exec::{available, checked};
use bald_test_support_relink::session::{Format, LinkRun, Same, Spec, bytes_equal, fuzz, scenario};
use bald_test_support_relink_program::edits::{ELF_VISIBILITIES, Edit};
use bald_test_support_relink_program::program::Dialect;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Static,
    Pie,
    /// The program's units in `libfuzz.so`, and a main program using it.
    Shared,
}

struct Elf {
    /// The cross prefix (`aarch64-linux-gnu-`), empty for the host.
    prefix: &'static str,
    /// qemu-user and the sysroot, for a foreign architecture.
    qemu: Option<(&'static str, &'static str)>,
    shape: Shape,
    dialect: Dialect,
    flags: &'static [&'static str],
    /// Whose behaviour the links take: GNU ld's or LLD's (`BALD_PERSONALITY`).
    lld: bool,
    /// Whether every link is `--incremental`.
    incremental: bool,
}

const MAIN: &str = "#include <stdio.h>\nunsigned fuzz_check(void);\n\
    int main(void) { printf(\"%08x\\n\", fuzz_check()); return 0; }\n";

const COMMON_FLAGS: &[&str] = &[
    "--incremental",
    "--gc-sections",
    "--icf=all",
    "-znow",
    "--emit-relocs",
    "--hash-style=both",
    "--build-id=sha1",
    "--sort-section=name",
    "--shuffle-sections=3",
    "--export-dynamic",
    "-znoseparate-code",
    "-zpack-relative-relocs",
    "--compress-debug-sections=zlib",
    "--no-relax",
    "-zstart-stop-gc",
];

/// The catalog as LLD spells it: a link run as `ld` takes LLD's behaviour
/// unless told otherwise, so most links of real projects do.
const LLD_FLAGS: &[&str] = &[
    "--incremental",
    "--gc-sections",
    "--icf=all",
    "-znow",
    "--emit-relocs",
    "--hash-style=both",
    "--build-id=sha1",
    "--sort-section=name",
    "--shuffle-sections=*=3",
    "--export-dynamic",
    "-znoseparate-code",
    "-zpack-relative-relocs",
    "--compress-debug-sections=zlib",
    "--no-relax",
    "-zstart-stop-gc",
];

/// Linker script variants; 0 is none.
const SCRIPTS: &[&str] = &[
    "",
    "fuzz_script_mark = 0x1234;\n",
    "SECTIONS { .fuzz_tail : { KEEP(*(.fuzz_tail)) BYTE(1) } } INSERT AFTER .data;\n",
    "SECTIONS { .text.fuzz : { *(.text.fuzz_f*) } } INSERT BEFORE .text;\n",
];

const VERSION_SCRIPTS: &[&str] = &[
    "",
    "{ global: *; };\n",
    "FUZZ_1 { global: fuzz_check; fuzz_f*; local: *; };\n",
    "{ global: fuzz_check; local: *; };\n",
];

impl Elf {
    fn new(prefix: &'static str, qemu: Option<(&'static str, &'static str)>, shape: Shape) -> Self {
        let tail = if shape == Shape::Shared { "" } else { MAIN };
        Elf {
            prefix,
            qemu,
            shape,
            dialect: Dialect {
                tls: true,
                weak: true,
                visibilities: ELF_VISIBILITIES,
                opt_levels: &["-O1", "-O2", "-Os", "-g"],
                hub_tail: tail,
                call_hook: None,
                table: Some("fuzz_table"),
                imports: &[
                    "getpid",
                    "getppid",
                    "getpgrp",
                    "rand",
                    "getuid",
                    "geteuid",
                    "getgid",
                    "getegid",
                    "getpagesize",
                    "getdtablesize",
                ],
                elf: true,
            },
            flags: COMMON_FLAGS,
            lld: false,
            incremental: false,
        }
    }

    /// Every link `--incremental`, whatever the catalog's flag says: one
    /// session in four has it otherwise, and the others never reach a
    /// patch that moves anything.
    fn incremental(self) -> Self {
        Elf { incremental: true, ..self }
    }

    fn lld(self) -> Self {
        Elf { flags: LLD_FLAGS, lld: true, ..self }
    }

    fn gcc(&self) -> Command {
        Command::new(format!("{}gcc", self.prefix))
    }

    fn pic(&self) -> &'static str {
        match self.shape {
            Shape::Static => "-fno-pic",
            Shape::Pie => "-fPIE",
            Shape::Shared => "-fPIC",
        }
    }

    /// The GCC driver, linking with bald (the `ld` in `aux/`).
    fn driver(&self, spec: &Spec, cache: bool) -> Command {
        let mut command = self.gcc();
        command.arg(format!("-B{}/", spec.aux.display()));
        command.env("BALD_PERSONALITY", if self.lld { "lld" } else { "gnu" });
        command.args(["-Wl,--no-fork", "-Wl,--stats"]);
        // Not the option no link is re-placed with, where every link is to
        // be one that may be: the other sessions have it.
        let unplaced = |flag: &&str| self.incremental && *flag == "--emit-relocs";
        let mut flags = spec.flags(self.flags);
        flags.retain(|flag| !unplaced(flag));
        if self.incremental && !flags.contains(&"--incremental") {
            flags.push("--incremental");
        }
        for flag in flags {
            command.arg(format!("-Wl,{flag}"));
        }
        if spec.config.order.is_some() {
            command.arg(format!("-Wl,--symbol-ordering-file={}/order.txt", spec.aux.display()));
        }
        if spec.config.script > 0 {
            command.arg(spec.aux.join("fuzz.ld"));
        }
        if cache {
            command.env_remove("BALD_CACHE");
        } else {
            command.env("BALD_CACHE", "0");
        }
        command
    }
}

impl Format for Elf {
    fn name(&self) -> String {
        let (lld, incremental) =
            (if self.lld { " as LLD" } else { "" }, if self.incremental { ", incremental" } else { "" });
        format!("elf {}gcc {:?}{lld}{incremental}", self.prefix, self.shape)
    }

    fn dialect(&self) -> &Dialect {
        &self.dialect
    }

    fn setup(&self, dir: &Path) -> Result<(), String> {
        make_file_link(bald_executable(), dir.join("aux/ld")).map_err(|e| e.to_string())?;
        if self.shape == Shape::Shared {
            std::fs::write(dir.join("aux/main.c"), MAIN).map_err(|e| e.to_string())?;
            self.compile(&dir.join("aux/main.c"), &dir.join("aux/main.o"), &["-O1"])?;
        }
        Ok(())
    }

    fn compile(&self, source: &Path, object: &Path, flags: &[&str]) -> Result<(), String> {
        checked(self.gcc().args(["-c", self.pic()]).args(flags).arg(source).arg("-o").arg(object), 120).map(drop)
    }

    fn archive(&self, archive: &Path, members: &[PathBuf]) -> Result<(), String> {
        // `BALD_RELINK_FUZZ_SAME_NAMES`: every member is `m.o`, as objects
        // of one name from several directories are, told apart only by
        // their order; a unit that comes or goes renumbers the rest.
        if std::env::var_os("BALD_RELINK_FUZZ_SAME_NAMES").is_some() {
            let directory = archive.with_extension("same");
            let _ = std::fs::remove_dir_all(&directory);
            let _ = std::fs::remove_file(archive);
            let mut same = Vec::new();
            for (at, member) in members.iter().enumerate() {
                let to = directory.join(at.to_string());
                std::fs::create_dir_all(&to).map_err(|e| e.to_string())?;
                std::fs::copy(member, to.join("m.o")).map_err(|e| e.to_string())?;
                same.push(to.join("m.o"));
            }
            return checked(Command::new("ar").arg("qcs").arg(archive).args(same), 60).map(drop);
        }
        checked(Command::new("ar").arg("rcs").arg(archive).args(members), 60).map(drop)
    }

    fn duplicates(&self) -> Option<&'static str> {
        Some("libdup.a")
    }

    fn link_flags(&self) -> &[&'static str] {
        self.flags
    }

    fn has_order(&self) -> bool {
        true
    }

    fn script_variants(&self) -> u32 {
        SCRIPTS.len() as u32
    }

    fn version_variants(&self) -> u32 {
        if self.shape == Shape::Static { 0 } else { VERSION_SCRIPTS.len() as u32 }
    }

    fn write_aux(&self, spec: &Spec) -> Result<(), String> {
        let write = |name: &str, text: &str| {
            let path = spec.aux.join(name);
            // Rewrite only on change, as a build system would.
            if std::fs::read_to_string(&path).ok().as_deref() != Some(text) {
                std::fs::write(&path, text).map_err(|e| e.to_string())?;
            }
            Ok::<(), String>(())
        };
        if let Some(names) = spec.ordered_functions() {
            write("order.txt", &(names.join("\n") + "\n"))?;
        }
        write("fuzz.ld", SCRIPTS[spec.config.script as usize])?;
        write("version.map", VERSION_SCRIPTS[spec.config.version as usize])
    }

    fn link(&self, spec: &Spec, out: &Path, cache: bool) -> LinkRun {
        let mut run = LinkRun::default();
        let mut command = self.driver(spec, cache);
        if spec.config.version > 0 {
            command.arg(format!("-Wl,--version-script={}/version.map", spec.aux.display()));
        }
        // The second archive before what asks for its names, after the
        // first, or between: GNU ld takes a name from the first archive
        // after the request, LLD from the first archive.
        let place = spec.program.units.first().map_or(0, |unit| unit.id % 3);
        command.args(spec.duplicates.filter(|_| place == 0)).arg(spec.hub).args(spec.objects);
        command.args(spec.duplicates.filter(|_| place == 1)).args(spec.archive);
        command.args(spec.duplicates.filter(|_| place == 2));
        // LLD names an image's base version after the output as the command
        // spells it: the live and the scratch link spell it alike.
        let output = |command: &mut Command, name: &str| {
            if self.lld {
                command.current_dir(out).arg(name);
            } else {
                command.arg(out.join(name));
            }
        };
        match self.shape {
            Shape::Static => {
                output(command.arg("-static").arg("-o"), "prog");
                run.run(&mut command);
                run.outputs.push("prog".into());
            }
            Shape::Pie => {
                output(command.arg("-pie").arg("-o"), "prog");
                run.run(&mut command);
                run.outputs.push("prog".into());
            }
            Shape::Shared => {
                output(command.args(["-shared", "-Wl,-soname,libfuzz.so", "-o"]), "libfuzz.so");
                run.run(&mut command);
                let mut main = self.driver(spec, cache);
                main.arg(spec.aux.join("main.o")).arg(out.join("libfuzz.so")).arg("-Wl,-rpath,$ORIGIN");
                output(main.arg("-o"), "prog");
                run.run(&mut main);
                run.outputs.extend(["libfuzz.so".into(), "prog".into()]);
            }
        }
        run
    }

    /// A re-placing patch's output matches a full link in behaviour, not
    /// in bytes, until a full link lays the image out afresh.
    fn compare(&self, live: &Path, scratch: &Path, verdicts: &[&str], spec: &Spec) -> Result<Same, String> {
        let bytes = bytes_equal(live, scratch);
        if bytes.is_ok() || !verdicts.iter().any(|v| *v == "replace" || *v == "diverged") {
            return bytes.map(|()| Same::Bytes);
        }
        // Its layout is its own; what the loader sees of it is not.
        let folds = spec.flags(self.flags).contains(&"--icf=all");
        let compare = if folds {
            bald_test_support_incremental::loader_view::loads_like_folded
        } else {
            bald_test_support_incremental::loader_view::loads_like
        };
        compare(live, scratch)
            .map_err(|difference| format!("{} loads unlike a full link's: {difference}", live.display()))?;
        Ok(Same::Behaviour)
    }

    fn run(&self, out: &Path) -> Option<Result<String, String>> {
        let program = out.join("prog");
        let mut command = match self.qemu {
            None => Command::new(&program),
            Some((qemu, sysroot)) => {
                let mut command = Command::new(qemu);
                command.arg("-L").arg(sysroot).arg(&program);
                command
            }
        };
        Some(checked(&mut command, 60))
    }
}

fn host(shape: Shape) -> Option<Elf> {
    if !elf_x86_64_host() || !available("gcc") || (shape == Shape::Static && !glibc_static_available()) {
        eprintln!("skipping: needs an x86-64 host with gcc and glibc");
        return None;
    }
    Some(Elf::new("", None, shape))
}

fn cross(prefix: &'static str, qemu: &'static str, shape: Shape) -> Option<Elf> {
    let sysroot: &'static str = match prefix {
        "aarch64-linux-gnu-" => "/usr/aarch64-linux-gnu",
        _ => "/usr/riscv64-linux-gnu",
    };
    if !available(&format!("{prefix}gcc"))
        || !Path::new(sysroot).join("lib/libc.a").exists()
        || Command::new(qemu).arg("--version").output().is_err()
    {
        eprintln!("skipping: needs {prefix}gcc, its glibc and {qemu}");
        return None;
    }
    Some(Elf::new(prefix, Some((qemu, sysroot)), shape))
}

#[test]
fn x86_64_static_relinks_match_scratch_links() {
    if let Some(elf) = host(Shape::Static) {
        fuzz(&elf, 2, 12);
    }
}

#[test]
fn x86_64_pie_relinks_match_scratch_links() {
    if let Some(elf) = host(Shape::Pie) {
        fuzz(&elf, 2, 12);
    }
}

#[test]
fn x86_64_shared_relinks_match_scratch_links() {
    if let Some(elf) = host(Shape::Shared) {
        fuzz(&elf, 2, 10);
    }
}

#[test]
fn x86_64_relinks_as_lld_match_scratch_links() {
    for shape in [Shape::Static, Shape::Pie, Shape::Shared] {
        if let Some(elf) = host(shape) {
            fuzz(&elf.lld(), 1, 8);
        }
    }
}

#[test]
fn aarch64_relinks_match_scratch_links() {
    for shape in [Shape::Static, Shape::Pie, Shape::Shared] {
        if let Some(elf) = cross("aarch64-linux-gnu-", "qemu-aarch64-static", shape) {
            fuzz(&elf, 1, 8);
        }
    }
}

#[test]
fn riscv64_relinks_match_scratch_links() {
    for shape in [Shape::Static, Shape::Pie, Shape::Shared] {
        if let Some(elf) = cross("riscv64-linux-gnu-", "qemu-riscv64-static", shape) {
            fuzz(&elf, 1, 8);
        }
    }
}

/// A link run as `ld` takes LLD's behaviour unless told otherwise, on every
/// machine.
#[test]
fn aarch64_relinks_as_lld_match_scratch_links() {
    for shape in [Shape::Static, Shape::Pie, Shape::Shared] {
        if let Some(elf) = cross("aarch64-linux-gnu-", "qemu-aarch64-static", shape) {
            fuzz(&elf.lld(), 1, 8);
        }
    }
}

#[test]
fn riscv64_relinks_as_lld_match_scratch_links() {
    for shape in [Shape::Static, Shape::Pie, Shape::Shared] {
        if let Some(elf) = cross("riscv64-linux-gnu-", "qemu-riscv64-static", shape) {
            fuzz(&elf.lld(), 1, 8);
        }
    }
}

/// Sessions whose every link may move what it patches, under each
/// behaviour.
#[test]
fn x86_64_incremental_relinks_match_scratch_links() {
    for shape in [Shape::Static, Shape::Pie, Shape::Shared] {
        if let Some(elf) = host(shape) {
            fuzz(&elf.incremental(), 1, 8);
        }
        if let Some(elf) = host(shape) {
            fuzz(&elf.lld().incremental(), 1, 8);
        }
    }
}

#[test]
fn aarch64_incremental_relinks_match_scratch_links() {
    for shape in [Shape::Static, Shape::Pie, Shape::Shared] {
        if let Some(elf) = cross("aarch64-linux-gnu-", "qemu-aarch64-static", shape) {
            fuzz(&elf.lld().incremental(), 1, 8);
        }
    }
}

#[test]
fn riscv64_incremental_relinks_match_scratch_links() {
    for shape in [Shape::Static, Shape::Pie, Shape::Shared] {
        if let Some(elf) = cross("riscv64-linux-gnu-", "qemu-riscv64-static", shape) {
            fuzz(&elf.lld().incremental(), 1, 8);
        }
    }
}

/// Every kind of edit at least once, in an order the audits found bugs
/// with: plain edits, then the same under `--incremental`, then with
/// reordering flags on top.
const SCENARIO: &[Edit] = &[
    Edit::BodyConstant(0, 0),
    Edit::BodyResize(0, 0),
    Edit::DataValues(0, 0),
    Edit::DataValues(1, 0),
    Edit::GlobalResize(1, 0),
    Edit::GlobalKind(0, 0),
    Edit::AddFunc(1),
    Edit::RemoveFunc(0, 1),
    Edit::AddGlobal(0),
    Edit::RemoveGlobal(1, 0),
    Edit::ToggleWeak(0, 0),
    Edit::AddOverride(1),
    Edit::ToggleWeak(1, 1),
    Edit::Visibility(0, 0),
    Edit::Visibility(1, 1),
    Edit::Rewire(0, 0),
    Edit::AddUnit,
    Edit::ReorderUnits,
    Edit::RemoveUnit(1),
    Edit::ToggleArchive(0),
    Edit::BodyConstant(0, 0),
    Edit::ToggleArchive(0),
    Edit::Touch(0),
    Edit::Touch(1),
    Edit::Racy(0, 0),
    Edit::Racy(1, 1),
    Edit::ToggleSymlink(0),
    Edit::BodyConstant(0, 0),
    Edit::Revert(0),
    Edit::CompileFlags(1),
    Edit::LinkFlag(1),
    Edit::Script,
    Edit::VersionScript,
    Edit::Order,
    // --incremental, then body edits that grow and shrink in their slots.
    Edit::LinkFlag(0),
    Edit::BodyResize(0, 0),
    Edit::BodyResize(1, 0),
    Edit::BodyConstant(0, 1),
    Edit::DataValues(0, 0),
    // Reordering flags under --incremental.
    Edit::Order,
    Edit::BodyResize(0, 0),
    Edit::LinkFlag(7),
    Edit::BodyResize(1, 1),
    Edit::LinkFlag(8),
    Edit::BodyResize(0, 1),
    Edit::Racy(0, 0),
];

#[test]
fn x86_64_scenarios_match_scratch_links() {
    for shape in [Shape::Static, Shape::Pie, Shape::Shared] {
        if let Some(elf) = host(shape) {
            for seed in [101, 102] {
                eprintln!("{:?}", scenario(&elf, seed, SCENARIO));
            }
        }
    }
}
