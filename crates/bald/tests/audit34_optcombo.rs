#![cfg(target_os = "linux")]
//! Round-34 audit of option interactions (OPTCOMBO): a pairwise matrix of
//! output kinds and linker options over a C/C++ corpus, run on x86-64 and
//! AArch64 and compared with GNU ld 2.44 and LLD 23. Each test below is the
//! smallest input and option set that reproduces one bald-only divergence.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-optcombo-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// bald under `name` (`ld.lld` or `ld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "x86_64-linux-gnu"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, personality: &str, args: &[&str]) -> String {
    let out = link(dir, personality, args);
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Severity: wrong-output (diagnostics; acceptance under `--fatal-warnings`).
///
/// Reference: LLD 23 (`Writer.cpp` `buildSectionOrder`) classifies each
/// `--symbol-ordering-file` name it cannot place: `<file>: unable to order
/// discarded symbol: X` (its section was removed by `--gc-sections` or a
/// COMDAT/ICF decision), `unable to order absolute symbol`, `<dso>: unable to
/// order shared symbol`, `unable to order undefined symbol`, and
/// `symbol ordering file: no such symbol: X` only for names nothing mentions.
/// A gc-discarded name therefore warns (and `--fatal-warnings` fails the link).
///
/// bald's ld.lld personality never warns about the gc-discarded `gone` (its
/// `Definition::Section` counts as found before `--gc-sections` drops it), and
/// prints one generic "symbol ordering file: no section defines `X`" for the
/// absolute, shared, undefined and unknown names.
///
/// Repro: `a.o` defines `_start` (calls `keep` and `shfn@PLT`), `keep`,
/// `gone` (own section, unreferenced), `absy = 0x1234`, weak `undefw`; order
/// file `keep gone absy shfn undefw nosuch`;
/// `ld.lld a.o libs.so --gc-sections --symbol-ordering-file=ord.txt`.
///
/// Offending code: crates/bald-layout-bin-ordering/src/lib.rs
/// `symbol_order_sections` (the `found` bookkeeping and its single warning).
#[test]
fn lld_symbol_ordering_warnings_classify_discarded_absolute_shared_and_undefined_names() {
    let dir = scratch("ordering-warnings");
    let main = assemble(
        &dir,
        "a",
        ".globl _start, keep, gone, absy\n.set absy, 0x1234\n\
         .section .text._start,\"ax\"\n_start: call keep\n call shfn@PLT\n ret\n\
         .section .text.keep,\"ax\"\nkeep: ret\n\
         .section .text.gone,\"ax\"\ngone: ret\n\
         .weak undefw\n.data\n.quad undefw\n",
    );
    let shared = assemble(&dir, "s", ".globl shfn\n.text\nshfn: ret\n");
    linked(&dir, "ld.lld", &["-shared", shared.to_str().unwrap(), "-o", "libs.so"]);
    std::fs::write(dir.join("ord.txt"), "keep\ngone\nabsy\nshfn\nundefw\nnosuch\n").unwrap();
    let stderr = linked(
        &dir,
        "ld.lld",
        &[main.to_str().unwrap(), "libs.so", "--gc-sections", "--symbol-ordering-file=ord.txt", "-o", "out"],
    );
    for expected in [
        "unable to order discarded symbol: gone",
        "unable to order absolute symbol: absy",
        "libs.so: unable to order shared symbol: shfn",
        "unable to order undefined symbol: undefw",
        "symbol ordering file: no such symbol: nosuch",
    ] {
        assert!(stderr.contains(expected), "LLD 23 warns `{expected}`; bald printed:\n{stderr}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn entry_point(image: &Path) -> String {
    let out = Command::new("readelf").arg("-h").arg(image).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.lines().find_map(|line| line.trim().strip_prefix("Entry point address:")).unwrap_or("").trim().to_owned()
}

/// Severity: wrong-output (low; ET_REL header and diagnostics).
///
/// Reference: GNU ld 2.44 and LLD 23 both honour an explicit entry (`-e` or
/// a script `ENTRY`) in a relocatable link: `ld -r b.o -e f` writes
/// `e_entry` = `f`'s offset (0x2 here, after two `nop`s) and
/// `ld -r b.o -e nosuch` warns "cannot find entry symbol nosuch; not
/// setting start address" (GNU and ld.lld alike).
///
/// bald, in both personalities, ignores the entry under `-r`: `e_entry` is
/// 0 and the missing entry is not reported.
///
/// Repro: `b.s` = `.text; nop; nop; .globl f; f: ret`;
/// `ld -r b.o -e f -o r.o` (`readelf -h`: GNU/LLD 0x2, bald 0x0);
/// `ld -r b.o -e nosuch -o r.o` (GNU/LLD warn, bald silent).
///
/// Offending code: the relocatable output path never evaluates the entry
/// (`missing_entry` / `entry_warning` in
/// crates/bald-layout-assign-finish/src/lib.rs and
/// crates/bald-elf-link-options/src/lib.rs are final-link only).
#[test]
fn relocatable_link_honours_an_explicit_entry() {
    let dir = scratch("reloc-entry");
    let obj = assemble(&dir, "b", ".text\nnop\nnop\n.globl f\nf: ret\n");
    let obj = obj.to_str().unwrap();
    std::fs::write(dir.join("en.ld"), "ENTRY(f)\n").unwrap();
    for personality in ["ld", "ld.lld"] {
        linked(&dir, personality, &["-r", obj, "-e", "f", "-o", "r.o"]);
        assert_eq!(entry_point(&dir.join("r.o")), "0x2", "{personality} -r -e f: e_entry is f (GNU ld 2.44, LLD 23)");
        linked(&dir, personality, &["-r", obj, "-T", "en.ld", "-o", "r2.o"]);
        assert_eq!(entry_point(&dir.join("r2.o")), "0x2", "{personality} -r with ENTRY(f): e_entry is f");
        let stderr = linked(&dir, personality, &["-r", obj, "-e", "nosuch", "-o", "r3.o"]);
        assert!(
            stderr.contains("cannot find entry symbol nosuch; not setting start address"),
            "{personality} -r -e nosuch: GNU ld 2.44 and LLD 23 warn; bald printed: {stderr}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: wrong-output (diagnostics; acceptance under `--fatal-warnings`).
///
/// Reference: LLD 23 warns "cannot find entry symbol _start; not setting
/// start address" whenever an entry was named explicitly, and a linker
/// script's `ENTRY(_start)` names it, so `ld.lld -shared a.o e.ld` (with
/// `e.ld` = `ENTRY(_start)`, no `_start` defined) warns, as does the same
/// link with a full `-T` script containing `ENTRY(_start)`. (GNU ld 2.44 is
/// silent there; bald's GNU personality matches GNU.)
///
/// bald's ld.lld personality applies GNU's rule ("requested entries and
/// the unreplaced default ENTRY", shared outputs only for `-e`) and is
/// silent, so `--fatal-warnings` links that LLD fails succeed.
///
/// Repro: `a.s` = `.text; .globl f; f: ret`; `ld.lld -shared a.o e.ld -o out`.
///
/// Offending code: crates/bald-elf-link-options/src/lib.rs (`entry_warning`
/// excludes shared outputs unless `-e` was given, in both personalities).
#[test]
fn lld_shared_link_warns_about_a_missing_script_entry() {
    let dir = scratch("shared-script-entry");
    let obj = assemble(&dir, "a", ".text\n.globl f\nf: ret\n");
    std::fs::write(dir.join("e.ld"), "ENTRY(_start)\n").unwrap();
    std::fs::write(dir.join("f.ld"), "ENTRY(_start)\nSECTIONS { .text : { *(.text) } }\n").unwrap();
    for script in [&["e.ld"][..], &["-T", "f.ld"]] {
        let mut args = vec!["-shared", obj.to_str().unwrap()];
        args.extend_from_slice(script);
        args.extend_from_slice(&["-o", "out.so"]);
        let stderr = linked(&dir, "ld.lld", &args);
        assert!(
            stderr.contains("cannot find entry symbol _start; not setting start address"),
            "LLD 23 warns for {script:?}; bald printed: {stderr}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: wrong-output (low; `.symtab` of the `-r` output, and `.dynsym`
/// of a shared library linked from it).
///
/// Reference: GNU ld 2.44 (`plugin.c` `get_symbols`: `is_visible_from_outside`
/// is true for `bfd_link_relocatable`, so an IR definition no native input
/// references gets `LDPR_PREVAILING_DEF_IRONLY_EXP`) lets LLVMgold drop an
/// omittable `linkonce_odr` copy from a partial link's symbol table: for
/// `inline __attribute__((noinline)) int ilf(int)` used by `keep()`,
/// `clang++ -flto -r t.o` with GNU ld 2.44 writes `_Z3ilfi` LOCAL (`t`;
/// LLVMgold's resolution file shows `-r=t.o,_Z3ilfi,p`) and `_Z4keepi`
/// GLOBAL.
///
/// bald's GNU personality answers `LDPR_PREVAILING_DEF` for every prevailing
/// IR definition of a relocatable link (`preserve_all`), as ld.lld does
/// (`px`), so `_Z3ilfi` stays a WEAK global. In the option matrix
/// (`-r` then `-shared` with clang ThinLTO) this exports libstdc++'s
/// `std::operator+<char>` instantiation from the final library, where GNU ld
/// 2.44 exports none.
///
/// Repro: `clang++ -O2 -fPIC -flto -c t.cc`; `clang++ -flto -r -nostdlib t.o
/// -o tr.o --ld-path=<ld>`; `nm tr.o`.
///
/// Offending code: crates/bald-lto-resolution/src/lib.rs `resolve_one`
/// (`options.preserve_all` gives `LDPR_PREVAILING_DEF` in GNU mode too;
/// set from crates/bald-link-lto/src/lib.rs `preserve_all:
/// options.plugin.kind.is_relocatable()`).
#[test]
fn gnu_partial_lto_link_lets_llvm_localize_an_omittable_inline_copy() {
    let dir = scratch("partial-lto-inline");
    std::fs::write(
        dir.join("t.cc"),
        "inline __attribute__((noinline)) int ilf(int x) { return x * 3 + 1; }\nint keep(int x) { return ilf(x); }\n",
    )
    .unwrap();
    let compiled = Command::new("clang++")
        .args(["-O2", "-fPIC", "-flto", "-c", "t.cc", "-o", "t.o"])
        .current_dir(&dir)
        .status()
        .is_ok_and(|status| status.success());
    if !compiled {
        eprintln!("skipping: clang -flto / LLVMgold unavailable");
        return;
    }
    let ld = driver(&dir, "ld");
    let out = Command::new("clang++")
        .args(["-flto", "-r", "-nostdlib", "t.o", "-o", "tr.o"])
        .arg(format!("--ld-path={}", ld.display()))
        .env("BALD_CACHE", "0")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "bald -r: {}", String::from_utf8_lossy(&out.stderr));
    let nm = Command::new("nm").arg("tr.o").current_dir(&dir).output().unwrap();
    let nm = String::from_utf8_lossy(&nm.stdout).into_owned();
    let binding =
        |name: &str| nm.lines().find(|line| line.ends_with(name)).and_then(|line| line.split_whitespace().nth(1));
    assert_eq!(binding(" _Z4keepi"), Some("T"), "{nm}");
    assert_eq!(binding(" _Z3ilfi"), Some("t"), "GNU ld 2.44 lets LLVMgold localize the inline copy:\n{nm}");
    let _ = std::fs::remove_dir_all(&dir);
}
