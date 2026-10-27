//! Native filename bytes keep their identity in reports, dependency output
//! and retained relink probes. Each case pairs an invalid-UTF-8 name with a
//! distinct U+FFFD decoy whose lossy spelling is identical.
#![cfg(target_os = "linux")]
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::{Flavor, reference_lld};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Output};

const DECOY: &[u8] = "\u{fffd}".as_bytes();

fn native(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

fn assemble(dir: &Path, name: &[u8], source: &str) {
    let source_path = dir.join("input.s");
    std::fs::write(&source_path, source).unwrap();
    let output = Command::new("clang")
        .args(["-target", "x86_64-linux-gnu", "-c"])
        .arg(&source_path)
        .arg("-o")
        .arg(dir.join(native(name)))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn archive(dir: &Path, name: &[u8], members: &[&[u8]]) {
    let output = Command::new("ar")
        .current_dir(dir)
        .arg("rcs")
        .arg(native(name))
        .args(members.iter().map(|member| native(member)))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn run(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn bald(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    command.current_dir(dir).env("BALD_CACHE", "0");
    command
}

fn exit_code(path: &Path) -> i32 {
    Command::new(path).status().unwrap().code().unwrap()
}

/// A SEARCH_DIR the first link probed without finding the library must
/// invalidate a cached relink once the library appears there; the recorded
/// negative probe is the native path, not its lossy spelling.
#[test]
fn relink_rechecks_native_negative_library_probes() {
    for search in [b"raw\xff".as_slice(), b"raw"] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir(dir.join("good")).unwrap();
        std::fs::create_dir(dir.join(native(search))).unwrap();
        let decoy = [b"raw".as_slice(), DECOY].concat();
        if search != b"raw" {
            std::fs::create_dir(dir.join(native(&decoy))).unwrap();
        }
        let start = ".globl _start\n_start: call lib\n mov $60, %eax\n mov %ebx, %edi\n syscall\n";
        assemble(dir, b"main.o", start);
        let library = |value: u8| format!(".globl lib\nlib: mov ${value}, %ebx\n ret\n");
        assemble(dir, b"good/l.o", &library(1));
        archive(dir, b"good/libfoo.a", &[b"good/l.o"]);
        let script = [
            b"SEARCH_DIR(\"".as_slice(),
            search,
            b"\") SEARCH_DIR(\"good\")\n",
        ]
        .concat();
        std::fs::write(dir.join("search.ld"), script).unwrap();
        let args = ["-static", "-T", "search.ld", "main.o", "-lfoo", "-o"];
        let cache = dir.join("cache");
        let link = |out: &str, cached: bool| {
            let mut command = bald(dir);
            if cached {
                command.env("BALD_CACHE", &cache);
            }
            run(command.args(args).arg(out));
            exit_code(&dir.join(out))
        };
        assert_eq!(link("cached", true), 1);
        let member = [search, b"/l.o"].concat();
        assemble(dir, &member, &library(2));
        archive(dir, &[search, b"/libfoo.a"].concat(), &[&member]);
        assert_eq!(link("cached", true), 2, "{search:?}");
        assert_eq!(link("fresh", false), 2, "{search:?}");
        assert_eq!(
            std::fs::read(dir.join("cached")).unwrap(),
            std::fs::read(dir.join("fresh")).unwrap()
        );
        // The decoy is a different directory that no SEARCH_DIR names.
        if search != b"raw" {
            let decoy_member = [decoy.as_slice(), b"/l.o"].concat();
            assemble(dir, &decoy_member, &library(3));
            let decoy_archive = [decoy.as_slice(), b"/libfoo.a"].concat();
            archive(dir, &decoy_archive, &[&decoy_member]);
            assert_eq!(link("cached", true), 2);
            assert_eq!(link("fresh", false), 2);
        }
        if let Some(ld) = system_ld() {
            run(Command::new(ld).current_dir(dir).args(args).arg("gnu"));
            assert_eq!(exit_code(&dir.join("gnu")), 2);
        }
    }
}

fn needed(dir: &Path, image: &str) -> Vec<Vec<u8>> {
    let output = run(Command::new("readelf")
        .current_dir(dir)
        .args(["-dW", image]));
    (output.stdout.split(|&b| b == b'\n'))
        .filter(|line| count(line, b"(NEEDED)") == 1)
        .filter_map(|line| {
            let start = line.iter().position(|&b| b == b'[')? + 1;
            Some(line[start..line.len() - 1].to_vec())
        })
        .collect()
}

/// The DT_NEEDED search looks for the entry's native bytes. A lossy search
/// opens the U+FFFD decoy, which --copy-dt-needed-entries then names in the
/// output (a library without DT_SONAME is needed by its file name).
#[test]
fn copied_needed_entries_name_native_libraries_by_their_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    assemble(dir, b"b.o", ".globl bfn\n.type bfn,@function\nbfn: ret\n");
    assemble(dir, b"a.o", ".globl afn\n.type afn,@function\nafn: ret\n");
    let decoy = [b"b".as_slice(), DECOY, b".so"].concat();
    for name in [b"b\xff.so".as_slice(), &decoy] {
        // Native option operands are unsupported; rename the output instead.
        run(bald(dir).args(["-shared", "b.o", "-o", "b.so"]));
        std::fs::rename(dir.join("b.so"), dir.join(native(name))).unwrap();
    }
    run(bald(dir)
        .args(["-shared", "-soname", "liba.so", "a.o", "-o", "liba.so"])
        .arg(native(b"b\xff.so")));
    let start = ".globl _start\n_start: call afn@PLT\n call bfn@PLT\n mov $60, %eax\n syscall\n";
    assemble(dir, b"main.o", start);
    let args = [
        "main.o",
        "-rpath-link=.",
        "--copy-dt-needed-entries",
        "liba.so",
        "-o",
    ];
    run(bald(dir).args(args).arg("bald"));
    let expected = [b"liba.so".to_vec(), b"b\xff.so".to_vec()];
    assert_eq!(needed(dir, "bald"), expected);
    if let Some(ld) = system_ld() {
        run(Command::new(ld).current_dir(dir).args(args).arg("gnu"));
        assert_eq!(needed(dir, "gnu"), expected);
    }
}

fn count(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|w| *w == needle)
        .count()
}

fn report_inputs(dir: &Path) {
    let start = ".globl _start\n_start: call f\n call g\n mov $60, %eax\n mov $7, %edi\n syscall\n";
    assemble(dir, b"main.o", start);
    // An object whose name ends in `)` is not an archive member.
    assemble(dir, b"x(y)", ".globl f\n.section .text.f,\"ax\"\nf: ret\n");
    std::fs::create_dir(dir.join("m")).unwrap();
    assemble(
        dir,
        b"m/a(b).o",
        ".globl g\n.section .text.g,\"ax\"\ng: ret\n",
    );
    assemble(
        dir,
        b"m/c\xff.o",
        ".globl h\n.section .text.h,\"ax\"\nh: ret\n",
    );
    let decoy = [b"m/c".as_slice(), DECOY, b".o"].concat();
    assemble(dir, &decoy, ".globl k\n.section .text.k,\"ax\"\nk: ret\n");
    assemble(dir, b"m/unused.o", ".globl u\nu: ret\n");
    archive(
        dir,
        b"lib.a",
        &[b"m/a(b).o", b"m/c\xff.o", &decoy, b"m/unused.o"],
    );
}

const REPORT_ARGS: [&str; 9] = ["-t", "-t", "main.o", "x(y)", "lib.a", "-u", "h", "-u", "k"];

/// `-t`, `--why-extract`, `--print-archive-stats` and the map take members
/// from input provenance, not from parentheses in a display name, and print
/// native member bytes rather than the link-internal encoding.
#[test]
fn trace_and_archive_reports_split_members_by_provenance() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    report_inputs(dir);
    let gnu_trace = b"main.o\nx(y)\nlib.a\n(lib.a)a(b).o\n(lib.a)c\xff.o\n(lib.a)c\xef\xbf\xbd.o\n";
    let out = run(bald(dir)
        .args(REPORT_ARGS)
        .args(["-o", "gnu", "-Map", "gnu.map"]));
    assert_eq!(out.stdout, gnu_trace, "{}", out.stdout.escape_ascii());
    if let Some(ld) = system_ld() {
        let reference = run(Command::new(ld)
            .current_dir(dir)
            .args(REPORT_ARGS)
            .args(["-o", "ref"]));
        assert_eq!(out.stdout, reference.stdout);
    }
    let map = std::fs::read(dir.join("gnu.map")).unwrap();
    assert!(!map.contains(&0), "{}", map.escape_ascii());
    assert!(count(&map, b"lib.a(c\xff.o)") > 1);
    assert!(count(&map, b"lib.a(c\xef\xbf\xbd.o)") > 1);

    let lld = dir.join("ld.lld");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_bald"), &lld).unwrap();
    let reports = |tool: &str| {
        [
            format!("--why-extract={tool}.why"),
            format!("--print-archive-stats={tool}.stats"),
        ]
    };
    let mut command = Command::new(&lld);
    command.current_dir(dir).env("BALD_CACHE", "0");
    let out = run(command
        .args(REPORT_ARGS)
        .args(reports("bald"))
        .args(["-o", "lld"]));
    let lld_trace = b"main.o\nx(y)\nlib.a(a(b).o)\nlib.a(c\xff.o)\nlib.a(c\xef\xbf\xbd.o)\n";
    assert_eq!(out.stdout, lld_trace, "{}", out.stdout.escape_ascii());
    let stats = std::fs::read(dir.join("bald.stats")).unwrap();
    assert_eq!(stats, b"members\textracted\tarchive\n4\t3\tlib.a\n");
    let why = std::fs::read(dir.join("bald.why")).unwrap();
    let expected_why = b"reference\textracted\tsymbol\nmain.o\tlib.a(a(b).o)\tg\n\
        <internal>\tlib.a(c\xff.o)\th\n<internal>\tlib.a(c\xef\xbf\xbd.o)\tk\n";
    assert_eq!(why, expected_why, "{}", why.escape_ascii());
    let reference = run(reference_lld(Flavor::LdLld)
        .current_dir(dir)
        .args(REPORT_ARGS)
        .args(reports("ref"))
        .args(["-o", "ref"]));
    assert_eq!(out.stdout, reference.stdout);
    assert_eq!(stats, std::fs::read(dir.join("ref.stats")).unwrap());
    assert_eq!(why, std::fs::read(dir.join("ref.why")).unwrap());
}

/// `--dependency-file` names each native input by its bytes, as GNU ld and
/// lld do, so distinct inputs never share one lossy make target.
#[test]
fn dependency_file_names_native_inputs_beside_lossy_decoys() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let start = ".globl _start\n_start: call f\n call g\n mov $60, %eax\n mov $7, %edi\n syscall\n";
    assemble(dir, b"main.o", start);
    assemble(dir, b"a\xff.o", ".globl f\nf: ret\n");
    let decoy = [b"a".as_slice(), DECOY, b".o"].concat();
    assemble(dir, &decoy, ".globl g\ng: ret\n");
    let inputs = [native(b"main.o"), native(b"a\xff.o"), native(&decoy)];
    let link = |command: &mut Command, tool: &str| {
        run(command.current_dir(dir).args(inputs).args([
            "-o",
            tool,
            "--dependency-file",
            &format!("{tool}.d"),
        ]));
        std::fs::read(dir.join(format!("{tool}.d"))).unwrap()
    };
    let mut references = vec![link(&mut reference_lld(Flavor::LdLld), "lld")];
    if let Some(ld) = system_ld() {
        references.push(link(&mut Command::new(ld), "gnu"));
    }
    let deps = link(&mut bald(dir), "bald");
    for reference in references.iter().chain([&deps]) {
        assert_eq!(
            count(reference, b"a\xff.o"),
            2,
            "{}",
            reference.escape_ascii()
        );
        assert_eq!(count(reference, &decoy), 2, "{}", reference.escape_ascii());
        assert!(!reference.contains(&0));
    }
}

/// Diagnostics print native input names as GNU ld and LLD do, never the
/// link-internal encoding, and keep the U+FFFD decoy distinct.
#[test]
fn diagnostics_name_native_inputs_beside_lossy_decoys() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    assemble(dir, b"main.o", ".globl _start\n_start: call f\n ret\n");
    assemble(dir, b"a\xff.o", ".globl f\nf: ret\n");
    let decoy = [b"a".as_slice(), DECOY, b".o"].concat();
    assemble(dir, &decoy, ".globl f\nf: ret\n");
    let output = bald(dir)
        .args([native(b"main.o"), native(b"a\xff.o"), native(&decoy)])
        .args(["-o", "out"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = output.stderr;
    assert!(!stderr.contains(&0), "{}", stderr.escape_ascii());
    assert_eq!(count(&stderr, b"a\xff.o"), 1, "{}", stderr.escape_ascii());
    assert_eq!(count(&stderr, &decoy), 1, "{}", stderr.escape_ascii());
}
