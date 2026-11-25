#![cfg(target_os = "linux")]
//! Relocatable (`-r`) links where bald's GNU or ld.lld personality diverges
//! from GNU ld 2.44 or LLD 23 (round 7): partial links of the kind kernel
//! modules, firmware images and libraries are built from.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::path::PathBuf;
use std::process::{Command, Output};

/// Run bald under `personality` (`ld`, `ld.lld`, ...) in the test directory.
fn bald(t: &TestDir, personality: &str, args: &[&str]) -> Output {
    let linker = t.path(personality);
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    }
    Command::new(&linker).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().expect("run bald")
}

/// Run bald and require success.
fn bald_ok(t: &TestDir, personality: &str, args: &[&str]) {
    let output = bald(t, personality, args);
    assert!(output.status.success(), "{personality} {args:?} failed:\n{}", String::from_utf8_lossy(&output.stderr));
}

/// Write `source` as `name` and compile it with `compiler` and `flags`.
fn compile(t: &TestDir, compiler: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = t.path(name);
    std::fs::write(&src, source).unwrap();
    let obj = src.with_extension("o");
    output_ok(Command::new(compiler).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj), compiler);
    obj
}

/// `readelf <args> <file>` stdout.
fn readelf(t: &TestDir, args: &[&str], file: &str) -> String {
    let output = output_ok(Command::new("readelf").args(args).arg(t.path(file)), "readelf");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Section names of `file`, in header order.
fn section_names(t: &TestDir, file: &str) -> Vec<String> {
    readelf(t, &["-SW"], file)
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?;
            let (index, rest) = rest.split_once(']')?;
            index.trim().parse::<usize>().ok()?;
            rest.split_whitespace().next().map(str::to_string)
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (C++ inline functions,
/// i.e. COMDAT groups) with a realistic `-r` script that gathers code.
/// GNU ld 2.44 applies `FORCE_GROUP_ALLOCATION` (and
/// `--force-group-allocation`) by placing the surviving group members as
/// ordinary input sections: the script's `*(.text .text.*)` collects
/// `.text._Z5twicei` into `.text`, and no group remains. bald drops the
/// groups but still leaves every member in an output section of its own
/// (`.text._Z5twicei` next to `.text`), as if the script could not match
/// them. ld.lld mode (`--force-group-allocation`) does merge them, so this
/// is the GNU path. Consequence: the partially linked object keeps a section
/// per inline function where GNU ld writes one `.text`, which is what a
/// loader or post-processing tool that expects the script's sections reads.
#[test]
fn force_group_allocation_places_members_by_script() {
    if !available("g++") || !available("readelf") {
        eprintln!("skipping: g++ and readelf required");
        return;
    }
    let t = TestDir::new();
    compile(
        &t,
        "g++",
        "fg.cc",
        "__attribute__((noinline)) inline int twice(int x) { return 2 * x; }\n\
         int use(int x) { return twice(x) + 1; }\n",
        &["-O1"],
    );
    std::fs::write(t.path("fg.lds"), "FORCE_GROUP_ALLOCATION\nSECTIONS { .text : { *(.text .text.*) } }\n").unwrap();
    bald_ok(&t, "ld", &["-r", "-T", "fg.lds", "fg.o", "-o", "out.o"]);
    let names = section_names(&t, "out.o");
    assert!(
        !names.iter().any(|name| name == ".group" || name.starts_with(".text.")),
        "GNU ld 2.44 places the group member in the script's .text and leaves no group; bald: {names:?}"
    );
    let symbols = readelf(&t, &["-sW"], "out.o");
    let twice = symbols.lines().find(|line| line.ends_with(" _Z5twicei")).expect("_Z5twicei in the output");
    let index: usize = twice.split_whitespace().nth(6).unwrap().parse().unwrap();
    assert_eq!(names.get(index).map(String::as_str), Some(".text"), "_Z5twicei should be in .text: {twice}");
}

/// Severity: wrong-output. Input: compiler-generated (`-ffunction-sections`
/// C) with an lld `OVERWRITE_SECTIONS` script that gathers function sections
/// in a partial link. LLD 23 applies an overwrite description in a `-r` link
/// as in a final one: `OVERWRITE_SECTIONS { .text : { *(.text .text.*) } }`
/// collects `.text.fx` and `.text.dead` into one `.text`. Run as ld.lld,
/// bald honours overwrite descriptions under `-r` only when they name a new
/// output section (`.foo : { *(.foo.*) }` works); one that names `.text` is
/// ignored and every `.text.*` input stays its own output section (the same
/// script in a final link merges correctly). Consequence: the object keeps
/// per-function sections the script asked to merge.
#[test]
fn lld_relocatable_overwrite_sections_gathers_inputs() {
    if !available("cc") || !available("readelf") {
        eprintln!("skipping: cc and readelf required");
        return;
    }
    let t = TestDir::new();
    compile(
        &t,
        "cc",
        "y.c",
        "static int dead(void) { return 4; }\nint (*keep)(void) = dead;\nint fx(void) { return keep() + 1; }\n",
        &["-O1", "-ffunction-sections", "-fdata-sections"],
    );
    std::fs::write(t.path("o.lds"), "OVERWRITE_SECTIONS { .text : { *(.text .text.*) } }\n").unwrap();
    bald_ok(&t, "ld.lld", &["-r", "-T", "o.lds", "y.o", "-o", "out.o"]);
    let names = section_names(&t, "out.o");
    assert!(
        !names.iter().any(|name| name.starts_with(".text.")),
        "LLD 23 gathers .text.* into the overwrite's .text under -r; bald: {names:?}"
    );
}
