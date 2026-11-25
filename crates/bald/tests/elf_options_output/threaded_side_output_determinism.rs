//! Round-12 audit of output determinism: side outputs that record the link's
//! inputs must not depend on how worker threads happened to schedule the
//! reads (reproducible builds compare them byte for byte).
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has};
use std::path::{Path, PathBuf};
use std::process::Command;

const OBJECTS: usize = 24;
const RUNS: usize = 6;

fn tools(extra: &[&str]) -> bool {
    for tool in ["clang", "tar"].iter().chain(extra) {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn run(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// bald run under `name` (a symlink in the test directory), with a fixed
/// four-worker pool so the inputs are read in parallel.
fn bald_as(t: &P, name: &str) -> Command {
    let link = t.path(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0").env("RAYON_NUM_THREADS", "4").current_dir(t.dir.path());
    command
}

/// `start` calling `f0`..`f23`, each in its own object, compiled for
/// `target` with suffix `ext`: the shape of any multi-file program.
fn objects(t: &P, target: &str, ext: &str) -> Vec<String> {
    let mut names = vec![format!("start.{ext}")];
    let mut start = String::new();
    for i in 0..OBJECTS {
        start.push_str(&format!("int f{i}(void);\n"));
    }
    start.push_str("int start(void) { return 0");
    for i in 0..OBJECTS {
        start.push_str(&format!(" + f{i}()"));
    }
    start.push_str("; }\n");
    std::fs::write(t.path("start.c"), start).unwrap();
    for i in 0..OBJECTS {
        std::fs::write(t.path(&format!("f{i}.c")), format!("int f{i}(void) {{ return {i}; }}\n")).unwrap();
        names.push(format!("f{i}.{ext}"));
    }
    for name in &names {
        let stem = name.strip_suffix(&format!(".{ext}")).unwrap();
        run(Command::new("clang").current_dir(t.dir.path()).args([
            &format!("--target={target}"),
            "-O1",
            "-c",
            &format!("{stem}.c"),
            "-o",
            name,
        ]));
    }
    names
}

/// The base names of the input files a `--reproduce` tarball stores, in
/// archive order (the replay's `response.txt` and `version.txt` left out).
fn tar_inputs(tar: &Path) -> Vec<String> {
    let output = Command::new("tar").arg("tf").arg(tar).output().unwrap();
    assert!(output.status.success(), "tar tf {}", tar.display());
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| line.rsplit('/').next().unwrap().to_owned())
        .filter(|name| name != "response.txt" && name != "version.txt")
        .collect()
}

/// The prerequisites of a make-style dependency file, in file order.
fn depfile_inputs(path: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(path).unwrap();
    let rule = text.split("\n\n").next().unwrap();
    let (_, prerequisites) = rule.split_once(':').unwrap();
    prerequisites
        .split_whitespace()
        .filter(|word| *word != "\\")
        .map(|word| word.rsplit('/').next().unwrap().to_owned())
        .collect()
}

/// Links `RUNS` times, each run writing its side output to a fresh
/// subdirectory under the same file name, and returns each run's list.
fn runs(
    t: &P,
    output_name: &str,
    link: impl Fn(&Path) -> Command,
    read: impl Fn(&Path) -> Vec<String>,
) -> Vec<(Vec<String>, Vec<u8>)> {
    (0..RUNS)
        .map(|run_index| {
            let dir: PathBuf = t.path(&format!("run{run_index}"));
            std::fs::create_dir_all(&dir).unwrap();
            let side = dir.join(output_name);
            run(&mut link(&side));
            (read(&side), std::fs::read(&side).unwrap())
        })
        .collect()
}

fn assert_stable(what: &str, expected: &[String], results: &[(Vec<String>, Vec<u8>)]) {
    for (index, (names, bytes)) in results.iter().enumerate() {
        assert_eq!(
            names, expected,
            "{what}, run {index}: inputs must be recorded in command-line order (the reference's order) on every run, \
             whatever order the worker threads read them in"
        );
        assert!(bytes == &results[0].1, "{what}, run {index}: the side output differs byte for byte from run 0");
    }
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// Rule: lld-link writes `/reproduce:` tarballs with the inputs in the order
/// its driver reads them, which is command-line order on every run, and GNU
/// ld 2.44 (`x86_64-w64-mingw32-ld --dependency-file`) lists prerequisites
/// in input order: both side outputs are reproducible. bald's PE loader reads
/// the inputs on the worker pool (`bald-pe-driver-load`), and the dependency
/// ledger (`bald-input-cache-notes` `Ledger::snapshot`) keeps non-ELF formats
/// in "serial open order", which for PE is the threads' completion order.
/// Two identical links of 25 objects therefore write differently ordered
/// tarballs and depfiles (seen with any default-width pool, e.g. a
/// 40-object lld-link /debug link of a generated C project). Consequence:
/// the reproduction tarball and the build system's depfile change from run
/// to run, defeating byte-for-byte comparison of build artifacts (Debian
/// reproducible-builds, Bazel/Nix output hashing).
#[test]
fn pe_inputs_are_recorded_in_command_line_order() {
    if !tools(&[]) {
        return;
    }
    let msvc = P::new();
    let names = objects(&msvc, "x86_64-pc-windows-msvc", "obj");
    let lld_link = |side: &Path| {
        let mut command = bald_as(&msvc, "lld-link");
        command
            .args(["/entry:start", "/subsystem:console", "/nodefaultlib", "/out:x.exe"])
            .args(&names)
            .arg(format!("/reproduce:{}", side.display()));
        command
    };
    let reference = reference_lld_path(Flavor::LldLink);
    if reference.exists() {
        let side = msvc.path("reference.tar");
        run(Command::new(&reference)
            .current_dir(msvc.dir.path())
            .args(["/entry:start", "/subsystem:console", "/nodefaultlib", "/out:r.exe"])
            .args(&names)
            .arg(format!("/reproduce:{}", side.display())));
        assert_eq!(tar_inputs(&side), names, "reference lld-link stores the inputs in command-line order");
    }
    let results = runs(&msvc, "repro.tar", lld_link, tar_inputs);
    assert_stable("lld-link /reproduce: tarball", &names, &results);

    let mingw = P::new();
    let names = objects(&mingw, "x86_64-w64-mingw32", "o");
    let gnu_pe = |side: &Path| {
        let mut command = bald_as(&mingw, "x86_64-w64-mingw32-ld");
        command.args(["-e", "start", "-o", "x.exe"]).args(&names).arg(format!("--dependency-file={}", side.display()));
        command
    };
    let gnu = std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map_or_else(
        || PathBuf::from("/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"),
        PathBuf::from,
    );
    if gnu.exists() {
        let side = mingw.path("reference.d");
        run(Command::new(gnu)
            .current_dir(mingw.dir.path())
            .args(["-e", "start", "-o", "g.exe"])
            .args(&names)
            .arg(format!("--dependency-file={}", side.display())));
        assert_eq!(depfile_inputs(&side), names, "GNU ld lists the prerequisites in input order");
    }
    let results = runs(&mingw, "x.d", gnu_pe, depfile_inputs);
    assert_stable("GNU-style PE --dependency-file", &names, &results);
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// Rule: ld64.lld 23 stores `--reproduce` inputs in the order its driver
/// loads them (command-line order) on every run. bald's Mach-O loader
/// (`bald-macho-driver-load`, a `par_iter` over the input paths) opens them
/// on the worker pool, and the dependency ledger keeps non-ELF formats in
/// open order, so the tarball's members come out in the threads' completion
/// order and two identical links of 25 objects write different tarballs.
/// This is a separate loader from the PE one (ELF's loader numbers its
/// inputs and stays ordered). Consequence: the reproduction archive of an
/// Xcode-style multi-object link is not reproducible.
#[test]
fn macho_reproduce_tarball_keeps_command_line_order() {
    if !tools(&[]) {
        return;
    }
    let t = P::new();
    let names = objects(&t, "arm64-apple-macos12", "o");
    let base =
        ["-arch", "arm64", "-platform_version", "macos", "12.0", "12.0", "-dylib", "-undefined", "dynamic_lookup"];
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if reference.exists() {
        let side = t.path("reference.tar");
        run(Command::new(&reference)
            .current_dir(t.dir.path())
            .args(base)
            .args(["-o", "r.dylib"])
            .args(&names)
            .arg(format!("--reproduce={}", side.display())));
        assert_eq!(tar_inputs(&side), names, "reference ld64.lld stores the inputs in command-line order");
    }
    let link = |side: &Path| {
        let mut command = bald_as(&t, "ld64.lld");
        command.args(base).args(["-o", "x.dylib"]).args(&names).arg(format!("--reproduce={}", side.display()));
        command
    };
    let results = runs(&t, "repro.tar", link, tar_inputs);
    assert_stable("ld64.lld --reproduce tarball", &names, &results);
}
