#![cfg(target_os = "linux")]
//! Round-5 audit of bald's GNU-ld personality on ELF (x86-64), driven the way
//! gcc drives it (`gcc -B<dir with an ld symlink>`) with linker scripts that
//! real builds use: GNU ld 2.44's own default script and the script
//! `ld --verbose` prints. Expected behaviour is GNU ld 2.44's.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn x86_64_tools() -> bool {
    let ok = cfg!(target_arch = "x86_64") && ["gcc", "readelf"].iter().all(|t| have(t));
    if !ok {
        eprintln!("skipping: needs an x86-64 host with gcc and readelf");
    }
    ok
}

/// A directory holding bald as `ld`, for `gcc -B`.
fn driver_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bald-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).expect("symlink bald");
    }
    dir
}

fn gcc(t: &TestDir, args: &[&str]) -> Output {
    Command::new("gcc")
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .arg(format!("-B{}/", driver_dir(t).display()))
        .args(args)
        .output()
        .expect("run gcc")
}

fn gcc_ok(t: &TestDir, args: &[&str]) {
    let out = gcc(t, args);
    assert!(out.status.success(), "gcc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(args: &[&str], image: &Path) -> (String, String) {
    let out = Command::new("readelf").args(args).arg(image).output().expect("run readelf");
    (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

/// `[start, end)` of the PT_GNU_RELRO segment.
fn relro(image: &Path) -> (u64, u64) {
    let (out, _) = readelf(&["-lW"], image);
    let line = out.lines().find(|l| l.trim_start().starts_with("GNU_RELRO")).expect("no PT_GNU_RELRO");
    let f: Vec<&str> = line.split_whitespace().collect();
    (hex(f[2]), hex(f[2]) + hex(f[5]))
}

fn section_addr(image: &Path, name: &str) -> u64 {
    let (out, _) = readelf(&["-SW"], image);
    out.lines()
        .find_map(|l| {
            let rest = l.trim_start().strip_prefix('[')?;
            let f: Vec<&str> = rest.split_once(']')?.1.split_whitespace().collect();
            (f.first() == Some(&name)).then(|| hex(f[2]))
        })
        .unwrap_or_else(|| panic!("no section {name} in {}", image.display()))
}

/// The script between the `=====` rules of `ld --verbose` output, extracted
/// as build systems do (`sed -e '/^=========/,/^=========/!d;/^=========/d'`).
fn verbose_script(t: &TestDir, args: &[&str]) -> String {
    let out = Command::new(driver_dir(t).join("ld"))
        .env("BALD_CACHE", "0")
        .args(args)
        .arg("--verbose")
        .output()
        .expect("run bald --verbose");
    let text = String::from_utf8_lossy(&out.stdout);
    let mut inside = false;
    let mut script = String::new();
    for line in text.lines() {
        if line.starts_with("==========") {
            inside = !inside;
            continue;
        }
        if inside {
            script.push_str(line);
            script.push('\n');
        }
    }
    assert!(script.contains("SECTIONS"), "no script in --verbose output:\n{text}");
    script
}

/// Severity: wrong-output. Input: real-project:`ld --verbose | sed` script
/// generation (glibc's historical `ld.so.lds` rule, custom-layout projects
/// that start from the default script), compiler-generated objects.
///
/// GNU ld's `--verbose` prints the default script it links with, and a link
/// that passes that script back with `-T` gets the default layout: its notes
/// stay in separately named output sections (`.note.gnu.property`,
/// `.note.gnu.build-id`, `.note.ABI-tag`), so each 8-byte-aligned
/// property note and 4-byte-aligned note gets a PT_NOTE of matching
/// alignment, and `.note.gnu.property` gets PT_GNU_PROPERTY. bald prints
/// "Bald's default section collection, expressed as an editable GNU script"
/// (docs: programs linked with that script run), but its script has
/// `.note : { *(.note.*) }`, which under GNU script semantics, applied by
/// bald itself, folds every note into one 8-aligned `.note` section: the
/// build-id note that follows the property note is unreadable (`readelf -n`:
/// "note with invalid namesz and/or descsz", no Build ID shown), and the
/// image loses PT_GNU_PROPERTY, so the CET (IBT/SHSTK) marking the default
/// link carries is gone. The same script also merges `.plt.*` into `.plt`,
/// which GNU ld 2.44 itself refuses (".eh_frame_hdr refers to overlapping
/// FDEs").
#[test]
fn gnu_verbose_script_keeps_the_default_note_layout() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("verbose.lds"), verbose_script(&t, &[])).unwrap();
    std::fs::write(t.path("p.c"), "#include <stdio.h>\nint main(void) { puts(\"ok\"); return 0; }\n").unwrap();
    gcc_ok(&t, &["-O2", "-no-pie", "p.c", "-Wl,--build-id", "-o", "default"]);
    gcc_ok(&t, &["-O2", "-no-pie", "p.c", "-Wl,--build-id", "-Wl,-T,verbose.lds", "-o", "scripted"]);

    let run = Command::new(t.path("scripted")).output().expect("run scripted program");
    assert_eq!(String::from_utf8_lossy(&run.stdout), "ok\n");

    let (default_phdrs, _) = readelf(&["-lW"], &t.path("default"));
    let (scripted_phdrs, _) = readelf(&["-lW"], &t.path("scripted"));
    let (notes, warnings) = readelf(&["-nW"], &t.path("scripted"));
    assert!(
        notes.contains("Build ID") && !warnings.contains("Warning"),
        "build-id note unreadable in the --verbose-script link:\n{notes}{warnings}"
    );
    assert_eq!(
        default_phdrs.contains("GNU_PROPERTY"),
        scripted_phdrs.contains("GNU_PROPERTY"),
        "PT_GNU_PROPERTY differs between the default link and its --verbose script:\n{default_phdrs}\n{scripted_phdrs}"
    );
}

/// A GNU ld default-script excerpt of the kind projects keep as their own
/// `-T` script: `.data.rel.ro` before `.dynamic`/`.got` and
/// `DATA_SEGMENT_RELRO_END`, as in `ld --verbose`.
const RELRO_SCRIPT: &str = r#"SECTIONS
{
  PROVIDE (__executable_start = SEGMENT_START("text-segment", 0x400000)); . = SEGMENT_START("text-segment", 0x400000) + SIZEOF_HEADERS;
  .interp : { *(.interp) }
  .gnu.hash : { *(.gnu.hash) }
  .dynsym : { *(.dynsym) }
  .dynstr : { *(.dynstr) }
  .gnu.version : { *(.gnu.version) }
  .gnu.version_r : { *(.gnu.version_r) }
  .rela.dyn : { *(.rela.init) *(.rela.text .rela.text.*) *(.rela.data .rela.data.*) *(.rela.bss .rela.bss.*) *(.rela.got) }
  .rela.plt : { *(.rela.plt) }
  . = ALIGN(CONSTANT (MAXPAGESIZE));
  .init : { KEEP (*(SORT_NONE(.init))) }
  .plt : { *(.plt) }
  .plt.sec : { *(.plt.sec) }
  .text : { *(.text .text.*) }
  .fini : { KEEP (*(SORT_NONE(.fini))) }
  . = ALIGN(CONSTANT (MAXPAGESIZE));
  .rodata : { *(.rodata .rodata.*) }
  .eh_frame : ONLY_IF_RO { KEEP (*(.eh_frame)) }
  . = DATA_SEGMENT_ALIGN (CONSTANT (MAXPAGESIZE), CONSTANT (COMMONPAGESIZE));
  .init_array : { KEEP (*(SORT_BY_INIT_PRIORITY(.init_array.*))) KEEP (*(.init_array)) }
  .fini_array : { KEEP (*(SORT_BY_INIT_PRIORITY(.fini_array.*))) KEEP (*(.fini_array)) }
  .data.rel.ro : { *(.data.rel.ro.local*) *(.data.rel.ro .data.rel.ro.*) }
  .dynamic : { *(.dynamic) }
  .got : { *(.got) *(.igot) }
  . = DATA_SEGMENT_RELRO_END (SIZEOF (.got.plt) >= 24 ? 24 : 0, .);
  .got.plt : { *(.got.plt) *(.igot.plt) }
  .data : { *(.data .data.*) }
  _edata = .;
  __bss_start = .;
  .bss : { *(.dynbss) *(.bss .bss.*) *(COMMON) }
  _end = .;
  . = DATA_SEGMENT_END (.);
  /DISCARD/ : { *(.note.GNU-stack) }
}
"#;

/// Severity: wrong-output. Input: compiler-generated (non-PIE C program
/// reading a library's `const` table; the same happens to C++ `typeinfo`
/// copied for a non-PIE `catch`) with a GNU default-script `-T` script.
///
/// GNU ld 2.44 gives a copy relocation of a read-only library object space
/// in its `.data.rel.ro` (dynrelro) input section, which a script's
/// `.data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) }` statement places, so
/// the copied object sits inside PT_GNU_RELRO and is write-protected once
/// relocated (bald does this too without a script). With the script, when
/// no object file contributes `.data.rel.ro` input (ordinary non-PIC code),
/// bald drops the statement and appends the copy space as an orphan
/// `.data.rel.ro` after `.data`, outside PT_GNU_RELRO: the library's
/// `const` table stays writable for the program's lifetime, unlike in GNU
/// ld's output (and GNU's `ld --verbose` script reproduces the same).
#[test]
fn gnu_script_keeps_read_only_copy_relocations_in_relro() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("lib.c"), "const int table[4] = {1, 2, 3, 4};\nint counter = 7;\n").unwrap();
    std::fs::write(
        t.path("main.c"),
        "#include <stdio.h>\nextern const int table[4];\nextern int counter;\n\
         int main(void) { printf(\"%d %d\\n\", table[2], counter); return 0; }\n",
    )
    .unwrap();
    std::fs::write(t.path("relro.lds"), RELRO_SCRIPT).unwrap();
    gcc_ok(&t, &["-shared", "-fPIC", "lib.c", "-o", "libt.so"]);
    let rpath = format!("-Wl,-rpath,{}", t.path("").display());
    gcc_ok(&t, &["-O2", "-no-pie", "-fno-pic", "main.c", "-L.", "-lt", &rpath, "-Wl,-T,relro.lds", "-o", "main"]);

    let image = t.path("main");
    let run = Command::new(&image).output().expect("run program");
    assert_eq!(String::from_utf8_lossy(&run.stdout), "3 7\n");

    let (relocs, _) = readelf(&["-rW"], &image);
    let copy = relocs
        .lines()
        .find(|l| l.contains("R_X86_64_COPY") && l.contains("table"))
        .unwrap_or_else(|| panic!("no COPY relocation for table:\n{relocs}"));
    let copy_at = hex(copy.split_whitespace().next().unwrap());
    let (start, end) = relro(&image);
    let section = section_addr(&image, ".data.rel.ro");
    assert!(
        (start..end).contains(&copy_at),
        "read-only copy of `table` at {copy_at:#x} (.data.rel.ro at {section:#x}) is outside \
         PT_GNU_RELRO [{start:#x}, {end:#x}); GNU ld 2.44 places it inside"
    );
}

/// Generated read-only storage must share a selector with ordinary inputs,
/// including when the script gives their output a different name. Its COPY
/// address must follow the generated block's actual position, not the host's
/// start or the default orphan address.
#[test]
fn gnu_script_places_read_only_copies_with_regular_inputs_and_renamed_hosts() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("lib.c"), "const int table[4] = {1, 2, 3, 4};\n").unwrap();
    std::fs::write(
        t.path("main.c"),
        "#include <stdio.h>\nextern const int table[4];\n\
         int anchor __attribute__((section(\".data.rel.ro\"))) = 42;\n\
         int main(void) { printf(\"%d %d\\n\", table[2], anchor); return 0; }\n",
    )
    .unwrap();
    gcc_ok(&t, &["-shared", "-fPIC", "lib.c", "-o", "libt.so"]);
    let rpath = format!("-Wl,-rpath,{}", t.path("").display());
    for host in [".data.rel.ro", ".copied", "orphan"] {
        let mut script = RELRO_SCRIPT.replace(
            ".data.rel.ro : { *(.data.rel.ro.local*) *(.data.rel.ro .data.rel.ro.*) }",
            &format!("{host} : {{ LONG(0x12345678) *(.data.rel.ro.local*) *(.data.rel.ro .data.rel.ro.*) }}"),
        );
        if host == "orphan" {
            script = script
                .replace("orphan : { LONG(0x12345678) *(.data.rel.ro.local*) *(.data.rel.ro .data.rel.ro.*) }", "")
                .replace(".data : { *(.data .data.*) }", ".data : { *(.data) }");
        }
        std::fs::write(t.path("relro.lds"), script).unwrap();
        gcc_ok(&t, &["-O2", "-no-pie", "-fno-pic", "main.c", "-L.", "-lt", &rpath, "-Wl,-T,relro.lds", "-o", "main"]);
        let reference = Command::new("gcc")
            .current_dir(t.path(""))
            .args(["-O2", "-no-pie", "-fno-pic", "main.c", "-L.", "-lt", &rpath, "-Wl,-T,relro.lds", "-o", "reference"])
            .output()
            .expect("run GNU reference gcc");
        assert!(reference.status.success(), "{}", String::from_utf8_lossy(&reference.stderr));
        let reference_run = Command::new(t.path("reference")).output().expect("run reference program");
        assert_eq!(String::from_utf8_lossy(&reference_run.stdout), "3 42\n");
        let image = t.path("main");
        let run = Command::new(&image).output().expect("run program");
        assert_eq!(String::from_utf8_lossy(&run.stdout), "3 42\n", "{host}: {:?}", run.status);
        if host == "orphan" {
            continue;
        }
        let (relocs, _) = readelf(&["-rW"], &image);
        let copy = relocs.lines().find(|line| line.contains("R_X86_64_COPY") && line.contains("table")).unwrap();
        let copy_at = hex(copy.split_whitespace().next().unwrap());
        let (start, end) = relro(&image);
        assert!((start..end).contains(&copy_at), "{host}: COPY {copy_at:#x} outside RELRO {start:#x}..{end:#x}");
        assert!(copy_at >= section_addr(&image, host) + 4, "COPY overlaps the scripted LONG");
        let (reference_relocs, _) = readelf(&["-rW"], &t.path("reference"));
        let reference_copy =
            reference_relocs.lines().find(|line| line.contains("R_X86_64_COPY") && line.contains("table")).unwrap();
        let reference_at = hex(reference_copy.split_whitespace().next().unwrap());
        let (reference_start, reference_end) = relro(&t.path("reference"));
        assert!((reference_start..reference_end).contains(&reference_at));
    }
}
