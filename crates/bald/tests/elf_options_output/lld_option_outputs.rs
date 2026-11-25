#![cfg(target_os = "linux")]
//! Round-7 audit of bald's `ld.lld` personality options on x86-64 ELF
//! against the pinned LLD 23: what an option does to the output and to the
//! side reports a build reads.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Work {
    dir: tempfile::TempDir,
}

#[derive(Clone, Copy, Debug)]
enum Linker {
    Reference,
    Bald,
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

impl Work {
    /// A scratch directory, or `None` (after explaining) when a tool is missing.
    fn new(tools: &[&str]) -> Option<Work> {
        for tool in tools {
            if !have(tool) {
                eprintln!("skipping: {tool} not found");
                return None;
            }
        }
        if !reference_lld_path(Flavor::LdLld).is_file() {
            eprintln!("skipping: no reference ld.lld");
            return None;
        }
        Some(Work { dir: tempfile::tempdir().expect("create temp dir") })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).expect("write input");
    }

    fn run(&self, program: &Path, args: &[&str]) -> Output {
        Command::new(program)
            .args(args)
            .current_dir(self.dir.path())
            .env("BALD_CACHE", "0")
            .output()
            .unwrap_or_else(|err| panic!("run {}: {err}", program.display()))
    }

    fn ok(&self, program: &str, args: &[&str]) -> Output {
        let out = self.run(Path::new(program), args);
        assert!(out.status.success(), "{program} {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        out
    }

    /// Assembles `source` for x86-64 Linux into `name`.
    fn asm(&self, name: &str, source: &str) {
        let src = format!("{name}.s");
        self.write(&src, source);
        self.ok("llvm-mc", &["-triple=x86_64-linux-gnu", "-filetype=obj", &src, "-o", name]);
    }

    fn ld_path(&self, linker: Linker) -> PathBuf {
        match linker {
            Linker::Reference => reference_lld_path(Flavor::LdLld),
            Linker::Bald => {
                let dir = self.path("bald-bin");
                let lld = dir.join("ld.lld");
                if !lld.exists() {
                    std::fs::create_dir_all(&dir).expect("create bald dir");
                    std::os::unix::fs::symlink(bald_executable(), &lld).expect("symlink bald as ld.lld");
                }
                lld
            }
        }
    }

    /// Links with `ld.lld` (LLD 23 or bald under that name); must succeed.
    fn ld_ok(&self, linker: Linker, args: &[&str]) -> Output {
        let out = self.run(&self.ld_path(linker), args);
        assert!(out.status.success(), "{linker:?} ld.lld {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        out
    }

    fn needed(&self, file: &str) -> Vec<String> {
        let out = self.ok("llvm-readelf", &["-d", file]);
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| line.contains("(NEEDED)"))
            .filter_map(|line| Some(line.split('[').nth(1)?.trim_end_matches(']').to_owned()))
            .collect()
    }
}

/// Severity: wrong-output. Input: real-script:glibc `libc.so` (the
/// `OUTPUT_FORMAT(elf64-x86-64) GROUP ( … )` script `-lc` opens on every
/// glibc system).
///
/// LLD 23 takes the target, and with it EI_OSABI, from the first input only
/// while nothing has fixed the target yet (`inferMachineType` returns early
/// once `ekind` is set). A linker script's `OUTPUT_FORMAT` sets it, and
/// glibc's `libc.so` script carries one, so a direct `ld.lld … -lc` link (no
/// `-m`) writes EI_OSABI = 0 (`UNIX - System V`) even though `libc.so.6` is
/// ELFOSABI_GNU; only naming `libc.so.6` directly makes LLD copy its GNU
/// OSABI. bald's F1216 repair takes the first non-zero OSABI of any object
/// or shared library and ignores that the script already fixed the target,
/// so every such link comes out `UNIX - GNU` (`file` reports `GNU/Linux`
/// instead of `SYSV`, and the image differs from LLD's byte for byte). The
/// script below is glibc's `libc.so` minus its comments, pointing at the
/// system `libc.so.6`.
#[test]
fn lld_output_format_script_keeps_system_v_osabi() {
    let libc = Path::new("/lib/x86_64-linux-gnu/libc.so.6");
    if !libc.is_file() {
        eprintln!("skipping: no {}", libc.display());
        return;
    }
    let Some(w) = Work::new(&["llvm-mc"]) else {
        return;
    };
    w.asm("start.o", ".globl _start\n_start:\n  call puts@PLT\n  ret\n");
    w.write("libc.so", &format!("OUTPUT_FORMAT(elf64-x86-64)\nGROUP ( {} )\n", libc.display()));
    let osabi = |linker: Linker, out: &str| {
        w.ld_ok(linker, &["-pie", "--dynamic-linker", "/lib64/ld-linux-x86-64.so.2", "start.o", "libc.so", "-o", out]);
        std::fs::read(w.path(out)).expect("read output")[7]
    };
    let reference = osabi(Linker::Reference, "ref");
    assert_eq!(reference, 0, "LLD 23 writes ELFOSABI_NONE once OUTPUT_FORMAT fixed the target");
    assert_eq!(osabi(Linker::Bald, "bald"), reference, "EI_OSABI differs from LLD 23");
    w.write("format.ld", "OUTPUT_FORMAT(elf64-x86-64)\n");
    for inputs in [
        vec![libc.to_str().unwrap()],
        vec!["format.ld", libc.to_str().unwrap()],
        vec![libc.to_str().unwrap(), "format.ld"],
    ] {
        let value = |linker, out| {
            let mut args = vec!["-shared", "start.o"];
            args.extend_from_slice(&inputs);
            args.extend_from_slice(&["-o", out]);
            w.ld_ok(linker, &args);
            std::fs::read(w.path(out)).unwrap()[7]
        };
        assert_eq!(value(Linker::Bald, "bald-order"), value(Linker::Reference, "ref-order"), "{inputs:?}");
    }
}

/// Severity: wrong-output. Input: compiler-generated (`#pragma comment(lib,
/// "m")` under clang writes this `.deplibs` section; the link is the
/// `--as-needed` one distribution compiler drivers pass by default).
///
/// LLD 23 adds each `.deplibs` library with `addFile(…, withLOption=true)`
/// while parsing the object, after the command line has been read, so the
/// library gets the `--as-needed` state in force at the end of the command
/// line: with `--as-needed` in effect a dependent library nothing references
/// is not recorded as DT_NEEDED. bald appends dependent libraries with
/// `as_needed: false` (`dependent_library_inputs` in bald-elf-driver-inputs)
/// and so always records them: the program gains a DT_NEEDED on a library it
/// does not use (loaded at start-up, and a package dependency for
/// dpkg-shlibdeps/rpm's dependency generators), unlike LLD's output.
#[test]
fn lld_dependent_library_follows_as_needed() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-readelf"]) else {
        return;
    };
    w.asm("helper.o", ".globl helper\nhelper:\n  ret\n");
    w.ld_ok(Linker::Reference, &["-shared", "helper.o", "-soname", "libhelper.so", "-o", "libhelper.so"]);
    w.asm(
        "main.o",
        ".globl _start\n_start:\n  ret\n\
         .section .deplibs,\"MS\",@llvm_dependent_libraries,1\n  .asciz \"helper\"\n",
    );
    let needed = |linker: Linker, out: &str| {
        w.ld_ok(linker, &["-pie", "--as-needed", "main.o", "-L.", "-o", out]);
        w.needed(out)
    };
    let reference = needed(Linker::Reference, "ref");
    assert!(reference.is_empty(), "LLD 23 drops the unused dependent library: {reference:?}");
    assert_eq!(needed(Linker::Bald, "bald"), reference, "DT_NEEDED differs from LLD 23");
    for flags in [
        vec!["--no-as-needed", "--as-needed"],
        vec!["--as-needed", "--no-as-needed"],
        vec!["--as-needed", "-u", "helper"],
    ] {
        let libraries = |linker, out| {
            let mut args = vec!["-pie", "main.o", "-L."];
            args.extend_from_slice(&flags);
            args.extend_from_slice(&["-o", out]);
            w.ld_ok(linker, &args);
            w.needed(out)
        };
        assert_eq!(libraries(Linker::Bald, "bald-state"), libraries(Linker::Reference, "ref-state"), "{flags:?}");
    }
}

/// Severity: wrong-output. Input: compiler-generated (`gcc -O2
/// -ffunction-sections -fdata-sections` puts a dead function's string
/// literal in `.rodata.<fn>.str1.1` and its constant in `.rodata.cst8`).
///
/// `--print-gc-sections` lists every input section garbage collection
/// removes, mergeable ones included: LLD 23 prints `removing unused section
/// a.o:(.rodata.dead.str1.1)` and `…:(.rodata.cst8)` (GNU ld 2.44 lists
/// them too, and so do crt1's `.rodata.cst4` in every gcc link). bald drops
/// the strings and constants from the output but never reports SHF_MERGE
/// sections, so the report under-states what was removed and tools that
/// diff GC reports between builds (dead-code audits, size bots) miss them.
#[test]
fn lld_print_gc_sections_reports_mergeable_sections() {
    let Some(w) = Work::new(&["llvm-mc"]) else {
        return;
    };
    w.asm(
        "a.o",
        ".section .text._start,\"ax\",@progbits\n.globl _start\n_start:\n  ret\n\
         .section .text.dead,\"ax\",@progbits\n.globl dead\ndead:\n  leaq .Lstr(%rip), %rdi\n  movsd .Lk(%rip), %xmm0\n  ret\n\
         .section .rodata.dead.str1.1,\"aMS\",@progbits,1\n.Lstr:\n  .asciz \"DEAD_STRING\"\n\
         .section .rodata.cst8,\"aM\",@progbits,8\n.Lk:\n  .quad 0x400a000000000000\n",
    );
    let report = |linker: Linker, out: &str| {
        let result = w.ld_ok(linker, &["--gc-sections", "--print-gc-sections", "a.o", "-o", out]);
        String::from_utf8_lossy(&result.stdout).into_owned() + &String::from_utf8_lossy(&result.stderr)
    };
    let reference = report(Linker::Reference, "ref");
    for section in [".rodata.dead.str1.1", ".rodata.cst8"] {
        assert!(reference.contains(section), "LLD 23 reports {section}:\n{reference}");
    }
    let bald = report(Linker::Bald, "bald");
    for section in [".text.dead", ".rodata.dead.str1.1", ".rodata.cst8"] {
        assert!(bald.contains(section), "bald does not report removing {section}:\n{bald}");
    }
}

/// Severity: wrong-output. Input: real-project:Fedora redhat-rpm-config
/// (`%_package_note_flags` passes `-Wl,--package-metadata={"type":"rpm",…}`
/// to clang/lld links as well as to GNU ld ones).
///
/// LLD 23's `PackageMetadataNote` writes `n_descsz = strlen(json) + 1` (the
/// JSON and its NUL) and pads the descriptor to 4 bytes after that count;
/// GNU ld 2.44 instead counts the padding (`n_descsz` rounded up to 4). bald
/// writes GNU's padded size in the ld.lld personality too, so a 25-byte
/// JSON gets `n_descsz` 0x1c with two trailing NULs inside the descriptor
/// where LLD writes 0x1a: `readelf -n` shows a different data size and note
/// readers that take the descriptor as `n_descsz` bytes of JSON see extra
/// NULs after the terminator.
#[test]
fn lld_package_metadata_note_counts_only_the_json_and_its_nul() {
    let Some(w) = Work::new(&["llvm-mc"]) else {
        return;
    };
    w.asm("a.o", ".globl _start\n_start:\n  ret\n");
    let json = r#"{"type":"rpm","name":"x"}"#;
    assert_eq!(json.len() % 4, 1, "the JSON plus its NUL must need padding");
    let descsz = |linker: Linker, out: &str| {
        w.ld_ok(linker, &["-shared", &format!("--package-metadata={json}"), "a.o", "-o", out]);
        let out = w.ok("llvm-readelf", &["-n", out]);
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find(|line| line.trim_start().starts_with("FDO"))
            .and_then(|line| line.split_whitespace().nth(1).map(str::to_owned))
            .unwrap_or_else(|| panic!("no FDO note in {out:?}"))
    };
    let reference = descsz(Linker::Reference, "ref.so");
    assert_eq!(reference, format!("{:#010x}", json.len() + 1), "LLD 23 counts the JSON and its NUL");
    assert_eq!(descsz(Linker::Bald, "bald.so"), reference, ".note.package n_descsz differs from LLD 23");
}

/// Severity: rejection. Input: compiler-generated (`clang -g` without
/// `-ggnu-pubnames`, linked with the `-Wl,--gdb-index -Wl,--fatal-warnings`
/// pair Chromium-style builds pass).
///
/// LLD 23 builds `.gdb_index` from `.debug_gnu_pubnames`/`pubtypes`; with
/// none in the inputs it silently writes an index with an empty symbol table
/// and the link succeeds, `--fatal-warnings` or not. bald reports "the
/// inputs have no .debug_gnu_pubnames … the index has no symbol table" as a
/// warning, so `--fatal-warnings` turns every such debug link into a failure
/// that LLD links.
#[test]
fn lld_gdb_index_without_pubnames_links_under_fatal_warnings() {
    let Some(w) = Work::new(&["clang"]) else {
        return;
    };
    w.write("a.c", "int helper(int x) { return x + 1; }\nvoid _start(void) { helper(1); }\n");
    w.ok("clang", &["--target=x86_64-linux-gnu", "-g", "-O0", "-fPIC", "-c", "a.c", "-o", "a.o"]);
    let args = ["-shared", "--gdb-index", "--fatal-warnings", "a.o", "-o"];
    w.ld_ok(Linker::Reference, &[&args[..], &["ref.so"]].concat());
    let out = w.run(&w.ld_path(Linker::Bald), &[&args[..], &["bald.so"]].concat());
    assert!(out.status.success(), "bald refuses the link LLD 23 accepts:\n{}", String::from_utf8_lossy(&out.stderr));
}
