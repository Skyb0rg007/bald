#![cfg(target_os = "linux")]
//! Round-8 sweep of GNU ld 2.44's x86-64 ELF `--help` options: options a
//! real build passes, compared with `/opt/bald-test/binutils-2.44/bin/ld`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;

fn have(tool: &str, probe: &str) -> bool {
    Command::new(tool).arg(probe).output().is_ok_and(|o| o.status.success())
}

/// bald run as GNU ld (an `ld` symlink in `dir`).
fn gnu_ld(dir: &Path) -> PathBuf {
    let link = dir.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn run(cmd: &mut Command) -> Output {
    cmd.env("BALD_CACHE", "0").output().expect("spawn")
}

fn show(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

fn ok(cmd: &mut Command, what: &str) -> Output {
    let out = run(cmd);
    assert!(out.status.success(), "{what} failed:\n{}", show(&out));
    out
}

/// Addresses of the named symbols in `exe`, in the order given.
fn addresses(exe: &Path, names: &[&str]) -> Vec<u64> {
    let out = ok(Command::new("nm").arg(exe), "nm");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    names
        .iter()
        .map(|name| {
            text.lines()
                .find_map(|line| {
                    let mut fields = line.split_whitespace();
                    let (addr, _, sym) = (fields.next()?, fields.next()?, fields.next()?);
                    (sym == *name).then(|| u64::from_str_radix(addr, 16).unwrap())
                })
                .unwrap_or_else(|| panic!("{name} not in {}:\n{text}", exe.display()))
        })
        .collect()
}

/// Severity: wrong-output. Input: realistic-asm (a `-ffunction-sections`
/// C file and a GNU ld 2.44 `--section-ordering-file`, the hot/cold code
/// layout file binutils 2.44 introduced for bfd).
/// GNU ld 2.44 reads `--section-ordering-file` as a linker-script fragment
/// (`.text : { *(.text.c_fn) *(.text.a_fn) }`) that it places ahead of the
/// default script's own input-section statements, so `c_fn` and `a_fn` go
/// first in `.text`, in that order (it refuses gold's one-name-per-line
/// format with "syntax error in section-ordering-file script"). bald run as
/// `ld` reads the file in gold's format only: the GNU-format lines match no
/// section, nothing is reordered and no diagnostic is printed, so the code
/// layout the build asked for (hot functions packed together) silently
/// does not happen.
#[test]
fn gnu_section_ordering_file_is_a_script_fragment() {
    if !have("gcc", "--version") || !have("nm", "--version") {
        eprintln!("skipping: gcc/nm not available");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    std::fs::write(
        d.join("fo.c"),
        "int a_fn(int x){return x+1;}\nint b_fn(int x){return x*3;}\nint c_fn(int x){return x-7;}\n\
         void _start(void){ for(;;){ a_fn(b_fn(c_fn(1))); } }\n",
    )
    .unwrap();
    ok(
        Command::new("gcc").args(["-O1", "-ffunction-sections", "-fno-pic", "-c", "fo.c", "-o", "fo.o"]).current_dir(d),
        "gcc",
    );
    std::fs::write(d.join("order.t"), ".text : {\n  *(.text.c_fn)\n  *(.text.a_fn)\n}\n").unwrap();
    let ld = gnu_ld(d);
    ok(Command::new(&ld).args(["fo.o", "--section-ordering-file", "order.t", "-o", "fo"]).current_dir(d), "bald link");
    let at = addresses(&d.join("fo"), &["c_fn", "a_fn", "b_fn", "_start"]);
    assert!(
        at[0] < at[1] && at[1] < at[2] && at[1] < at[3],
        "GNU ld 2.44 places c_fn, then a_fn, ahead of the rest of .text \
         (c_fn 0x401000, a_fn 0x401008, b_fn 0x401010); bald gives c_fn {:#x}, a_fn {:#x}, b_fn {:#x}, _start {:#x}",
        at[0],
        at[1],
        at[2],
        at[3]
    );
}

/// Severity: wrong-output. Input: compiler-generated (`gcc -gctf -c` of
/// two C files that share a struct).
/// GNU ld 2.44 (built with libctf, as binutils is by default) merges the
/// inputs' `.ctf` sections into one deduplicated CTF dictionary, so
/// `objdump --ctf` (libctf) of the executable lists the types of every
/// translation unit: `struct s` once, and `struct t` from the second
/// file. bald concatenates the input sections byte for byte; libctf reads
/// the first dictionary only, so every type, variable and function of the
/// second translation unit is missing for CTF consumers (DTrace, libctf
/// users, `objdump --ctf`).
#[test]
fn ctf_sections_are_merged_into_one_dictionary() {
    if !have("gcc", "--version") || !have("objdump", "--version") {
        eprintln!("skipping: gcc/objdump not available");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    std::fs::write(d.join("c1.c"), "struct s { int a; };\nstruct s g1;\nint f(void) { return g1.a; }\n").unwrap();
    std::fs::write(
        d.join("c2.c"),
        "struct s { int a; };\nstruct t { long b; };\nstruct t g2;\nstruct s g3;\nint main(void) { return 0; }\n",
    )
    .unwrap();
    for name in ["c1", "c2"] {
        let out = run(Command::new("gcc")
            .args(["-gctf", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
            .current_dir(d));
        if !out.status.success() {
            eprintln!("skipping: gcc -gctf unsupported:\n{}", show(&out));
            return;
        }
    }
    let probe = run(Command::new("objdump").args(["--ctf=.ctf", "c2.o"]).current_dir(d));
    if !String::from_utf8_lossy(&probe.stdout).contains("struct t") {
        eprintln!("skipping: objdump cannot read CTF:\n{}", show(&probe));
        return;
    }
    let ld = gnu_ld(d);
    ok(Command::new(&ld).args(["-r", "c1.o", "c2.o", "-o", "both.o"]).current_dir(d), "bald -r link");
    let out = ok(Command::new("objdump").args(["--ctf=.ctf", "both.o"]).current_dir(d), "objdump --ctf");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("struct t") && text.contains("struct s"),
        "GNU ld 2.44 writes one CTF dictionary holding both files' types (`struct s`, `struct t`); \
         libctf reads bald's .ctf as:\n{text}"
    );
}
