#![cfg(target_os = "linux")]
//! Round-34 RELOCATABLERUN (round 18, strict criteria): partial links (`-r`,
//! nested `-r` of `-r` outputs, `--gc-sections`, `--unique`, `-T`, `-x`)
//! by bald in both personalities, final-linked by bald, GNU ld 2.42 and
//! LLD 23, run natively or under qemu-user and compared value by value
//! against a direct final link of the original objects.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-relocatablerun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tools: &[&str]) -> bool {
    tools.iter().all(|tool| Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success()))
}

/// `ld` (GNU personality) naming bald.
fn gnu_driver(dir: &Path) -> PathBuf {
    let link = dir.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn run(dir: &Path, program: &Path, args: &[&str]) -> String {
    let out = Command::new(program).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{} {}: {}",
        program.display(),
        args.join(" "),
        String::from_utf8_lossy(&out.stderr).lines().take(6).collect::<Vec<_>>().join("\n")
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `llvm-readelf -u` entries of an executable's `.ARM.exidx`: (function
/// address, entry text).
fn exidx_entries(dir: &Path, exe: &str) -> Vec<(u64, String)> {
    let text = run(dir, Path::new("llvm-readelf"), &["-u", exe]);
    let mut entries = Vec::new();
    for block in text.split("Entry {").skip(1) {
        let address = block
            .lines()
            .find_map(|line| line.trim().strip_prefix("FunctionAddress: 0x"))
            .map(|hex| u64::from_str_radix(hex.trim(), 16).unwrap())
            .unwrap_or_else(|| panic!("entry without an address:\n{block}"));
        entries.push((address, block.to_string()));
    }
    entries
}

fn symbol_value(dir: &Path, exe: &str, name: &str) -> u64 {
    let nm = run(dir, Path::new("llvm-nm"), &[exe]);
    nm.lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() == 3 && fields[2] == name).then(|| u64::from_str_radix(fields[0], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("{name} missing from {exe}:\n{nm}"))
}

/// Severity: wrong-output (category C: a second link of the `-r` output by
/// LLD produces a program whose C++ exceptions terminate).
/// Reference: GNU ld 2.42 (`arm-linux-gnueabihf-ld -r --unique`): the ARM
/// relocatable script names `.ARM.extab` and `.ARM.exidx`
/// (`.ARM.exidx 0 : { *(.ARM.exidx) }`), so they are not orphans and
/// `--unique` leaves them merged: one `.ARM.exidx` describing the one merged
/// `.text`. LLD 18/23 (and GNU) then give every function its own index entry.
/// Repro: `fa` (`.cantunwind`) and `fb` (`.save {r4, lr}`) in the `.text` of
/// two objects; bald `ld -r --unique a.o b.o` merges `.text` (named by the
/// script) but keeps one `.ARM.exidx` output section per input, all
/// `SHF_LINK_ORDER` to the same `.text`. LLD keeps only one index table per
/// executable section, so `fb` has no entry of its own: the unwinder's
/// lookup lands on `fa`'s CANTUNWIND entry, and any exception propagating
/// through `fb`'s frames calls `std::terminate`. Seen end to end in random
/// C++ programs under qemu-arm (`terminate called after throwing an instance
/// of 'std::runtime_error'` with LLD 18 and 23 final links of bald's
/// `-r --unique` output; the same program from GNU's `-r --unique` output
/// catches it).
/// Offending function: `crates/bald-layout-bin-core/src/serial.rs`
/// (`orphan` closure: for `-r` it consults only
/// `bald_layout_default_names::named_by_relocatable_script`, which has no
/// target-specific names such as ARM's `.ARM.exidx`/`.ARM.extab`).
#[test]
fn gnu_arm_partial_unique_keeps_one_exception_index_per_text_section() {
    if !have(&["clang", "llvm-readelf", "llvm-nm"]) {
        println!("skipping: clang, llvm-readelf or llvm-nm missing");
        return;
    }
    let dir = scratch("arm-unique-exidx");
    std::fs::write(
        dir.join("a.s"),
        ".syntax unified\n.text\n.globl fa\n.type fa,%function\nfa:\n.fnstart\n.cantunwind\nbx lr\n.fnend\n\
         .size fa, .-fa\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("b.s"),
        ".syntax unified\n.text\n.globl fb\n.type fb,%function\nfb:\n.fnstart\n.save {r4, lr}\n\
         push {r4, lr}\nnop\npop {r4, pc}\n.fnend\n.size fb, .-fb\n",
    )
    .unwrap();
    for name in ["a", "b"] {
        run(
            &dir,
            Path::new("clang"),
            &["--target=armv7a-linux-gnueabihf", "-c", &format!("{name}.s"), "-o", &format!("{name}.o")],
        );
    }
    let ld = gnu_driver(&dir);
    run(&dir, &ld, &["-m", "armelf_linux_eabi", "-r", "--unique", "a.o", "b.o", "-o", "r.o"]);
    run(&dir, &reference_lld_path(Flavor::LdLld), &["r.o", "-e", "fa", "-o", "a.out"]);
    let fb = symbol_value(&dir, "a.out", "fb");
    let entries = exidx_entries(&dir, "a.out");
    // The unwinder's lookup: the last entry whose function address is <= pc.
    let covering = entries
        .iter()
        .filter(|(address, _)| *address <= fb)
        .max_by_key(|(address, _)| *address)
        .unwrap_or_else(|| panic!("no index entry covers fb at {fb:#x}: {entries:?}"));
    assert!(
        covering.0 == fb && covering.1.contains("pop {r4, lr}"),
        "fb at {fb:#x} unwinds with another function's index entry (exceptions through it terminate):\n{}",
        covering.1
    );
}

/// Severity: wrong-output (category A: constructors of different objects
/// run in a different order than the reference's `-r` output gives).
/// Reference: GNU ld 2.42 (`ld -r --unique`): its relocatable script names
/// neither `.ctors` nor `.init_array`, so under `--unique` every input's
/// `.ctors` and `.init_array` stays a separate output section. A final GNU
/// link then places them in input order inside `.init_array` (reversing
/// each `.ctors` section on its own), so the program runs `ctors_a
/// init_array_a ctors_b init_array_b`, exactly as the direct link of
/// `a.o b.o` does.
/// Repro: `a.c` and `b.c` each register one function in `.ctors` and one
/// in `.init_array`. bald `ld -r --unique a.o b.o` merges the two `.ctors`
/// into one section and the two `.init_array` into another; the final link
/// (bald or GNU ld) reverses the merged `.ctors` as a whole and puts it
/// first: `ctors_b ctors_a init_array_a init_array_b`. Seen in random C/C++
/// programs on i386, x86-64 and ppc64le (a constructor from one object runs
/// after another object's initializers).
/// Offending function: `crates/bald-layout-default-names/src/lib.rs`
/// `named_by_relocatable_script` (`EXACT` lists `.ctors`, `.dtors`,
/// `.init_array`, `.fini_array`, which the GNU `-r` scripts do not name), as
/// used by the `orphan` closure in `crates/bald-layout-bin-core/src/serial.rs`.
#[test]
fn gnu_partial_unique_keeps_each_objects_constructor_sections_separate() {
    if !have(&["gcc"]) {
        println!("skipping: gcc missing");
        return;
    }
    let dir = scratch("unique-ctors");
    for name in ["a", "b"] {
        std::fs::write(
            dir.join(format!("{name}.c")),
            format!(
                "#include <stdio.h>\n\
                 static void i{name}(void) {{ printf(\"init_array_{name} \"); }}\n\
                 static void c{name}(void) {{ printf(\"ctors_{name} \"); }}\n\
                 __attribute__((section(\".init_array\"), used)) static void (*pi{name})(void) = i{name};\n\
                 __attribute__((section(\".ctors\"), used)) static void (*pc{name})(void) = c{name};\n"
            ),
        )
        .unwrap();
        run(&dir, Path::new("gcc"), &["-O1", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")]);
    }
    std::fs::write(dir.join("m.c"), "int main(void) { return 0; }\n").unwrap();
    run(&dir, Path::new("gcc"), &["-O1", "-c", "m.c", "-o", "m.o"]);
    let ld = gnu_driver(&dir);
    run(&dir, &ld, &["-r", "--unique", "a.o", "b.o", "-o", "r.o"]);
    let prefix = format!("-B{}/", dir.display());
    run(&dir, Path::new("gcc"), &[&prefix, "r.o", "m.o", "-o", "a.out"]);
    let order = run(&dir, &dir.join("a.out"), &[]);
    assert_eq!(
        order.trim(),
        "ctors_a init_array_a ctors_b init_array_b",
        "bald's -r --unique output runs the objects' constructors out of order"
    );
}
