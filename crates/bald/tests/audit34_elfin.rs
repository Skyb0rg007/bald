#![cfg(target_os = "linux")]
//! Round-34 audit of special ELF input symbol and section kinds (ELFIN):
//! `.deplibs`, `.gnu.warning.SYM`, `.gnu.linkonce.*`, STT_COMMON, hidden
//! and internal definitions, retained sections and TLS input types, against
//! GNU ld 2.44 (x86-64 cross build; 2.42 agrees on every case here) and LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-elfin-{name}-{}", std::process::id()));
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

/// GNU as (`--32` etc. in `extra`), so GNU-only directives are available.
fn gas(dir: &Path, extra: &[&str], name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").args(extra).arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn llvm_mc(dir: &Path, name: &str, source: &str) -> PathBuf {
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

fn archive(dir: &Path, name: &str, members: &[&Path]) -> PathBuf {
    let path = dir.join(name);
    let out = Command::new("ar").arg("rc").arg(&path).args(members).output().unwrap();
    assert!(out.status.success(), "ar: {}", String::from_utf8_lossy(&out.stderr));
    path
}

fn link(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, personality: &str, args: &[&str]) {
    let out = link(dir, personality, args);
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("readelf").args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "readelf: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// `(type, bind, vis)` of the `.symtab` (or `.dynsym`, `dynamic`) entry named `name`.
fn symbol(image: &Path, dynamic: bool, name: &str) -> Option<(String, String, String)> {
    let table = if dynamic { "--dyn-syms" } else { "-s" };
    let text = readelf(&["-W", table], image);
    let mut in_table = false;
    for line in text.lines() {
        if line.starts_with("Symbol table") {
            in_table = dynamic == line.contains(".dynsym");
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if in_table && fields.len() >= 8 && fields[7] == name {
            return Some((fields[3].to_string(), fields[4].to_string(), fields[5].to_string()));
        }
    }
    None
}

/// Section names in section-header order.
fn section_names(image: &Path) -> Vec<String> {
    readelf(&["-S", "-W"], image)
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?;
            let rest = rest.split_once(']')?.1;
            Some(rest.split_whitespace().next()?.to_string())
        })
        .collect()
}

/// `sh_flags` of the section named `name` (from `readelf -t`).
fn section_flags(image: &Path, name: &str) -> u64 {
    let text = readelf(&["-t", "-W"], image);
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.trim_start().strip_prefix('[').and_then(|rest| rest.split_once(']')).map(|(_, n)| n.trim())
            == Some(name)
        {
            for flags in lines.by_ref() {
                if let Some(hex) = flags.trim_start().strip_prefix('[') {
                    return u64::from_str_radix(hex.split(']').next().unwrap(), 16).unwrap();
                }
            }
        }
    }
    panic!("no section {name}:\n{text}");
}

const START: &str = ".text\n.globl _start\n_start: ret\n";

/// Severity: wrong-output (wrong library linked, or a link that fails).
/// Reference: LLD 23's `addDependentLibrary` tries a `.deplibs` specifier
/// first as `-lNAME` on the search path (`searchLibraryBaseName`), then as an
/// exact file name in a `-L` directory, and only then as a path. LLD 18 and
/// 23 both pick `L/libfoo.a` over `L/foo` (and over `./foo`).
/// Repro: `.deplibs` holds `foo`; `L/libfoo.a` defines the referenced `fa`,
/// `L/foo` (another archive) does not; `ld.lld -LL m.o`. LLD links; bald
/// takes `-l:foo` and fails with `undefined symbol: fa`.
/// Offending function: crates/bald-elf-driver-inputs/src/lib.rs
/// `dependent_library_kind` (tries path, then `:name`, then `-lname`).
#[test]
fn a34_elfin_01_lld_deplibs_search_library_name_before_exact_file() {
    let t = scratch("01");
    std::fs::create_dir_all(t.join("L")).unwrap();
    let fa = gas(&t, &[], "fa", ".text\n.globl fa\nfa: ret\n");
    let fb = gas(&t, &[], "fb", ".text\n.globl fb\nfb: ret\n");
    archive(&t, "L/libfoo.a", &[&fa]);
    archive(&t, "L/foo", &[&fb]);
    llvm_mc(
        &t,
        "m",
        ".section \".deplibs\",\"MS\",@llvm_dependent_libraries,1\n.asciz \"foo\"\n\
         .text\n.globl _start\n_start: call fa\nret\n",
    );
    linked(&t, "ld.lld", &["-LL", "m.o", "-o", "m.out"]);
}

/// Severity: wrong-output (low; a non-allocated section missing).
/// Reference: LLD 23 has no `.gnu.warning.SYM` semantics: the section is an
/// ordinary non-allocated input and is copied to the output (here
/// `.gnu.warning.wf` beside `.gnu.warning`), as it is in `-r`.
/// Repro: `w.o` has `.gnu.warning.wf` ("" flags, PROGBITS) and defines `wf`;
/// `ld.lld wm.o w.o`. LLD keeps `.gnu.warning.wf`; bald drops it.
/// Offending function: crates/bald-layout-bin-names/src/lib.rs
/// `section_disposition_in` (non-alloc `.gnu.warning.` → `LinkWarning` also
/// for `WarningSections` in ld.lld mode).
#[test]
fn a34_elfin_02_lld_keeps_non_alloc_gnu_warning_symbol_section() {
    let t = scratch("02");
    gas(
        &t,
        &[],
        "w",
        ".section .gnu.warning.wf,\"\",@progbits\n.string \"wf is dangerous\"\n\
         .section .gnu.warning,\"\",@progbits\n.string \"this object is bad\"\n.text\n.globl wf\nwf: ret\n",
    );
    gas(&t, &[], "wm", ".text\n.globl _start\n_start: call wf\nret\n");
    linked(&t, "ld.lld", &["wm.o", "w.o", "-o", "w.out"]);
    let names = section_names(&t.join("w.out"));
    assert!(names.iter().any(|n| n == ".gnu.warning"), "{names:?}");
    assert!(names.iter().any(|n| n == ".gnu.warning.wf"), "LLD 23 keeps .gnu.warning.wf: {names:?}");
}

/// Severity: rejection (valid-for-LLD input refused).
/// Reference: LLD 23 `reportDuplicate` returns early for any `Defined`
/// named `__x86.get_pc_thunk.bx` (glibc < 2.32 crti.o defines it in a
/// `.gnu.linkonce.t` section), on every machine and whatever sections hold
/// the definitions. Two plain `.text` definitions (i386 or x86-64), or an
/// x86-64 COMDAT copy beside the linkonce one, link with LLD 23; other
/// names (`__x86.get_pc_thunk.cx`) are duplicates.
/// Repro: two objects each define global `__x86.get_pc_thunk.bx` in `.text`;
/// `ld.lld -e 0 a.o b.o` (x86-64 and `-m elf_i386`). bald: "duplicate
/// symbol: __x86.get_pc_thunk.bx".
/// Offending function: crates/bald-resolve-shard-state/src/lib.rs
/// `glibc_thunk_duplicate` (requires EM_386 and the linkonce section name;
/// checking the symbol name alone matches LLD).
#[test]
fn a34_elfin_03_lld_accepts_any_duplicate_get_pc_thunk_bx() {
    let t = scratch("03");
    let thunk = |name: &str, extra: &[&str], reg: &str, body: &str| {
        gas(
            &t,
            extra,
            name,
            &format!(
                ".text\n.globl __x86.get_pc_thunk.bx\n.hidden __x86.get_pc_thunk.bx\n\
                 __x86.get_pc_thunk.bx: mov (%{reg}sp),%{reg}bx\n{body}ret\n"
            ),
        )
    };
    thunk("a64", &[], "r", "");
    thunk("b64", &[], "r", "nop\n");
    thunk("a32", &["--32"], "e", "");
    thunk("b32", &["--32"], "e", "nop\n");
    gas(
        &t,
        &[],
        "c64",
        ".section .gnu.linkonce.t.__x86.get_pc_thunk.bx,\"ax\",@progbits\n.globl __x86.get_pc_thunk.bx\n\
         .hidden __x86.get_pc_thunk.bx\n__x86.get_pc_thunk.bx: mov (%rsp),%rbx\nret\n",
    );
    gas(
        &t,
        &[],
        "d64",
        ".section .text.__x86.get_pc_thunk.bx,\"axG\",@progbits,__x86.get_pc_thunk.bx,comdat\n\
         .globl __x86.get_pc_thunk.bx\n.hidden __x86.get_pc_thunk.bx\n\
         __x86.get_pc_thunk.bx: mov (%rsp),%rbx\nnop\nret\n",
    );
    let mut failures = Vec::new();
    for args in [
        &["-e", "0", "a64.o", "b64.o", "-o", "x64.out"][..],
        &["-m", "elf_i386", "-e", "0", "a32.o", "b32.o", "-o", "x32.out"],
        &["-e", "0", "d64.o", "c64.o", "-o", "y64.out"],
    ] {
        let out = link(&t, "ld.lld", args);
        if !out.status.success() {
            failures.push(format!("{args:?}: {}", String::from_utf8_lossy(&out.stderr)));
        }
    }
    assert!(failures.is_empty(), "LLD 23 links all of these:\n{}", failures.join("\n"));
}

/// Severity: wrong-output (`.symtab` binding/visibility; `nm` shows `t`
/// where GNU shows `T`).
/// Reference: GNU ld forces a hidden/internal definition local only when it
/// would otherwise be dynamic (`bfd_elf_link_record_dynamic_symbol`: every
/// definition in a shared library, `-E`), or when a version script localizes
/// it, and then "turns off visibility on local symbol" (`elf_link_output_
/// extsym`). In an executable that does not export it, it stays GLOBAL with
/// its visibility. GNU 2.42 and 2.44: exe `GLOBAL HIDDEN hd`, `GLOBAL
/// INTERNAL id`; `-shared` `LOCAL DEFAULT hd`, `LOCAL DEFAULT id`; a
/// protected definition localized by `local: *` is `LOCAL DEFAULT pd`.
/// (gcc programs: GNU writes `GLOBAL HIDDEN __dso_handle`, `_init`, `_fini`.)
/// Repro: `hd`/`id`/`pd` hidden/internal/protected in `.data`; `ld hv.o`,
/// `ld -shared hv.o`, `ld -shared --version-script` (`local: *`).
/// bald GNU mode: `LOCAL HIDDEN`, `LOCAL INTERNAL`, `LOCAL PROTECTED`.
/// Offending function: GNU-mode `.symtab` record binding
/// (crates/bald-layout-assign-records/src/lib.rs `symtab_record_unless`
/// demotes without clearing `st_other`; executables demote non-dynamic
/// hidden definitions at all).
#[test]
fn a34_elfin_04_gnu_symtab_binding_and_visibility_of_hidden_definitions() {
    let t = scratch("04");
    gas(
        &t,
        &[],
        "hv",
        ".data\n.globl hd\n.hidden hd\nhd: .quad 1\n.globl pd\n.protected pd\npd: .quad 2\n\
         .globl id\n.internal id\nid: .quad 3\n.text\n.globl _start\n_start: ret\n",
    );
    std::fs::write(t.join("lv.map"), "{ global: _start; local: *; };\n").unwrap();
    linked(&t, "ld", &["hv.o", "-o", "hv.exe"]);
    linked(&t, "ld", &["-shared", "hv.o", "-o", "hv.so"]);
    linked(&t, "ld", &["-shared", "--version-script", "lv.map", "hv.o", "-o", "hvl.so"]);
    let got = |image: &str, name: &str| {
        let (_, bind, vis) = symbol(&t.join(image), false, name).unwrap();
        format!("{image} {bind} {vis} {name}")
    };
    let actual =
        [got("hv.exe", "hd"), got("hv.exe", "id"), got("hv.so", "hd"), got("hv.so", "id"), got("hvl.so", "pd")];
    let expected = [
        "hv.exe GLOBAL HIDDEN hd",
        "hv.exe GLOBAL INTERNAL id",
        "hv.so LOCAL DEFAULT hd",
        "hv.so LOCAL DEFAULT id",
        "hvl.so LOCAL DEFAULT pd",
    ];
    assert_eq!(actual, expected);
}

/// Severity: wrong-output (low; symbol type).
/// Reference: an STT_COMMON input symbol (`as --elf-stt-common=yes`) keeps
/// its type where the symbol stays common: GNU ld 2.44 `-r` without
/// `-z [no]common` leaves the input's type ("unchanged"; bald honours only
/// the explicit `-z common`), and LLD 23 copies the input type into the
/// final `.symtab`/`.dynsym` (`COMMON GLOBAL ... cc` at its `.bss` address)
/// and the `-r` symbol table.
/// Repro: `.comm cc,8,8` assembled with `--elf-stt-common=yes`; `ld -r`,
/// `ld.lld` and `ld.lld -shared`. bald writes `OBJECT` in each.
/// Offending function: crates/bald-output-rel-metadata/src/lib.rs
/// `common_symbol` (type from `-z common` only), and the final-link common
/// symbol records (always STT_OBJECT).
#[test]
fn a34_elfin_05_stt_common_input_type_is_kept() {
    let t = scratch("05");
    gas(&t, &["--elf-stt-common=yes"], "c", &format!(".comm cc,8,8\n{START}"));
    assert_eq!(symbol(&t.join("c.o"), false, "cc").unwrap().0, "COMMON", "input must be STT_COMMON");
    linked(&t, "ld", &["-r", "c.o", "-o", "gnur.o"]);
    linked(&t, "ld.lld", &["-r", "c.o", "-o", "lldr.o"]);
    linked(&t, "ld.lld", &["c.o", "-o", "lld.exe"]);
    linked(&t, "ld.lld", &["-shared", "c.o", "-o", "lld.so"]);
    let actual = [
        ("gnu -r", symbol(&t.join("gnur.o"), false, "cc").unwrap().0),
        ("lld -r", symbol(&t.join("lldr.o"), false, "cc").unwrap().0),
        ("lld exe", symbol(&t.join("lld.exe"), false, "cc").unwrap().0),
        ("lld so dynsym", symbol(&t.join("lld.so"), true, "cc").unwrap().0),
    ];
    let expected = ["gnu -r", "lld -r", "lld exe", "lld so dynsym"].map(|what| (what, "COMMON".to_string()));
    assert_eq!(actual, expected);
}

/// Severity: wrong-output (low; TLS block order).
/// Reference: GNU's built-in script places `.tdata` before `.tbss`
/// whatever the input order and types: a PROGBITS `.tbss.x` input (written
/// with an explicit `@progbits`) goes into a PROGBITS `.tbss` that still
/// follows `.tdata` (GNU 2.42 and 2.44).
/// Repro: `.tbss.x` "awT",@progbits first in the file, then `.tdata`; `ld`.
/// bald GNU mode emits `.tbss` before `.tdata` (as LLD 23 does).
/// Offending function: GNU built-in layout ordering of TLS output sections
/// (crates/bald-layout-builtin-* / bald-layout-default-queries rank by input
/// order once `.tbss` carries contents).
#[test]
fn a34_elfin_06_gnu_tdata_precedes_progbits_tbss() {
    let t = scratch("06");
    gas(
        &t,
        &[],
        "tm",
        &format!(".section .tbss.x,\"awT\",@progbits\n.quad 7\n.section .tdata,\"awT\",@progbits\n.quad 9\n{START}"),
    );
    linked(&t, "ld", &["tm.o", "-o", "tm.out"]);
    let names = section_names(&t.join("tm.out"));
    let tls: Vec<&String> = names.iter().filter(|n| n.starts_with(".tdata") || n.starts_with(".tbss")).collect();
    assert_eq!(tls, [".tdata", ".tbss"], "{names:?}");
}

/// Severity: rejection (valid input refused: "undefined symbol: bar").
/// Reference: GNU's `_bfd_elf_section_already_linked` never treats a
/// COMDAT group member as a `.gnu.linkonce.` section ("Don't put group
/// member sections on our list of already linked sections"); only the group
/// signature counts. GNU 2.44 links a lone group `bar` whose member is named
/// `.gnu.linkonce.t.bar`, and keeps the first of it and a later plain
/// `.gnu.linkonce.t.bar`.
/// Repro: `.section .gnu.linkonce.t.bar,"axG",@progbits,bar,comdat` defining
/// `bar`, called from `.text`; `ld -e 0 c4.o`. bald GNU mode discards the
/// member as a duplicate of its own group.
/// Offending function: crates/bald-resolve-comdat/src/lib.rs `dedup_linkonce`
/// (collects group members as linkonce hits; skipping sections with
/// SHF_GROUP in GNU mode is the fix).
#[test]
fn a34_elfin_07_gnu_comdat_member_named_linkonce_is_kept() {
    let t = scratch("07");
    gas(
        &t,
        &[],
        "c4",
        ".section .gnu.linkonce.t.bar,\"axG\",@progbits,bar,comdat\n.globl bar\nbar: mov $4,%eax\nret\n\
         .text\n.globl _start\n_start: call bar\n",
    );
    gas(&t, &[], "c3", ".section .gnu.linkonce.t.bar,\"ax\",@progbits\n.globl bar\nbar: mov $3,%eax\nret\n");
    linked(&t, "ld", &["-e", "0", "c4.o", "-o", "c4.out"]);
    linked(&t, "ld", &["-e", "0", "c4.o", "c3.o", "-o", "c43.out"]);
}

/// Severity: wrong-output (low; output `sh_flags`).
/// Reference: LLD 23 `OutputSection::commitSection` ORs every input's
/// `sh_flags` into the output (only SHF_ARM_PURECODE is ANDed), so
/// SHF_GNU_RETAIN (0x200000) and other OS-specific bits (0x400000) reach the
/// output headers: `.text` 0x200006, `.data` 0x200003, `.rodata` 0x400002.
/// Repro: `.section .text.keep,"axR"`, `.data.r,"awR"` and `.rodata.os,"a0x400000"`
/// beside `_start`; `ld.lld`. bald writes 0x6 / 0x3 / 0x2.
/// Offending function: crates/bald-layout-bin-types/src/flags.rs `add`
/// (keeps only ALLOC|WRITE|EXECINSTR|TLS and x86-64 LARGE in final links).
#[test]
fn a34_elfin_08_lld_output_flags_keep_os_specific_input_bits() {
    let t = scratch("08");
    gas(
        &t,
        &[],
        "rt",
        &format!(
            ".section .text.keep,\"axR\",@progbits\nret\n.section .data.r,\"awR\",@progbits\n.quad 1\n{START}\
             .section .rodata.os,\"a0x400000\",@progbits\n.quad 2\n"
        ),
    );
    linked(&t, "ld.lld", &["rt.o", "-o", "rt.out"]);
    let image = t.join("rt.out");
    let actual = [
        (".text", section_flags(&image, ".text")),
        (".data", section_flags(&image, ".data")),
        (".rodata", section_flags(&image, ".rodata")),
    ];
    assert_eq!(actual, [(".text", 0x200006), (".data", 0x200003), (".rodata", 0x400002)]);
}

/// Severity: wrong-diagnostic (low).
/// Reference: GNU ld (2.42, 2.44) `elf_link_input_bfd` reports a reference
/// to an SHF_EXCLUDE section as "`.exc' referenced in section `.data' of
/// ex.o: defined in discarded section `.exc' of ex.o": a section symbol is
/// named after its section and both sections carry their file.
/// Repro: `.section .exc,"ae"` with a local label `exl`, `.data` holding
/// `.quad exl` (gas emits a section-symbol relocation); `ld ex.o`. bald:
/// "`' referenced in section `.data' of ex.o: defined in discarded section
/// `.exc'" (empty name, no trailing file).
/// Offending function: crates/bald-elf-section-edits/src/lib.rs (the
/// `local_partial || dropped_locals` report, which does not substitute the
/// section name for an unnamed symbol and omits ` of FILE`).
#[test]
fn a34_elfin_09_gnu_excluded_section_reference_names_the_section_symbol() {
    let t = scratch("09");
    gas(&t, &[], "ex", &format!(".section .exc,\"ae\",@progbits\nexl: .quad 5\n.data\n.quad exl\n{START}"));
    let out = link(&t, "ld", &["ex.o", "-o", "ex.out"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("`.exc' referenced in section `.data' of ex.o: defined in discarded section `.exc' of ex.o"),
        "{stderr}"
    );
}

/// The first instruction bytes at `_start` (`objdump -d` hex column).
fn start_bytes(image: &Path, count: usize) -> Vec<String> {
    let out = Command::new("objdump").arg("-d").arg(image).output().unwrap();
    assert!(out.status.success(), "objdump: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    let body = text.split("<_start>:\n").nth(1).expect("no _start");
    body.lines().take(count).map(|line| line.split('\t').nth(1).unwrap_or("").trim().to_string()).collect()
}

const ABSOLUTES: &str = ".globl ab\nab = 0x1234\n.globl ahid\n.hidden ahid\nahid = 0x99\n";
const ABS_LOADS: &str = ".text\n.globl _start\n_start: movq ab@GOTPCREL(%rip), %rcx\nmovq ahid@GOTPCREL(%rip), %rcx\n";

/// Severity: wrong-output (instruction bytes and GOT differ from LLD).
/// Reference: LLD 23 relaxes `R_X86_64_[REX_]GOTPCRELX` only for a
/// non-preemptible symbol whose value is not absolute (`isAbsoluteValue`
/// excluded in `RelocationScanner::process`), so even a non-PIE keeps
/// `mov ab@GOTPCREL(%rip), %rcx` (48 8b 0d ..) and `add ..(%rip)` loading
/// the GOT for `ab = 0x1234` (LLD 18 the same). The immediate rewrite
/// (`mov $0x1234`) is GNU ld's.
/// Repro: `ab`/`ahid` absolute (SHN_ABS) in another object; `_start` loads
/// them through GOTPCRELX; `ld.lld a.o abs.o`. bald: `48 c7 c1 34 12 00 00`.
/// Offending function: crates/bald-x86-got-relax/src/lib.rs `gotpcrel_reach`
/// (`imm && (absolute || !pc)` regardless of personality) and its callers.
#[test]
fn a34_elfin_10_lld_keeps_got_loads_of_absolute_symbols() {
    let t = scratch("10");
    gas(&t, &["-mrelax-relocations=yes"], "a", &format!("{ABS_LOADS}addq ahid@GOTPCREL(%rip), %rcx\n"));
    gas(&t, &[], "abs", ABSOLUTES);
    linked(&t, "ld.lld", &["a.o", "abs.o", "-o", "a.out"]);
    let bytes = start_bytes(&t.join("a.out"), 3);
    let opcodes: Vec<&str> = bytes.iter().map(|b| &b[..b.len().min(5)]).collect();
    assert_eq!(opcodes, ["48 8b", "48 8b", "48 03"], "{bytes:?}");
}

/// Severity: wrong-output (GOT load where GNU ld writes the constant).
/// Reference: GNU ld (`elf_x86_64_convert_load_reloc`, 2.42 and 2.44)
/// rewrites a GOTPCRELX `mov` of a non-preemptible absolute symbol to
/// `mov $imm32, %reg` in PIE and shared outputs too, since its value is a
/// link-time constant: `-pie` gives `mov $0x1234,%rcx` and `mov $0x99,%rcx`,
/// `-shared` `mov $0x99,%rcx` for the hidden `ahid` (`ab` stays a GOT load,
/// being preemptible there).
/// (GNU 2.44 asserts in elflink.c on an `add` of `ahid@GOTPCREL` in
/// `-shared`, so only `mov` is used.)
/// Repro: as A34-ELFIN-10 without the `add`; `ld -pie` and `ld -shared`. bald keeps
/// `48 8b 0d` GOT loads for both.
/// Offending function: crates/bald-x86-got-relax/src/lib.rs `gotpcrel_reach`
/// (`imm` requires `!pic`) and the GOT-slot decision built on it.
#[test]
fn a34_elfin_11_gnu_pic_absolute_got_load_becomes_immediate() {
    let t = scratch("11");
    gas(&t, &["-mrelax-relocations=yes"], "a", ABS_LOADS);
    gas(&t, &[], "abs", ABSOLUTES);
    linked(&t, "ld", &["-pie", "a.o", "abs.o", "-o", "a.pie"]);
    linked(&t, "ld", &["-shared", "a.o", "abs.o", "-o", "a.so"]);
    let pie = start_bytes(&t.join("a.pie"), 2);
    let so = start_bytes(&t.join("a.so"), 2);
    assert_eq!(
        [pie[0].as_str(), pie[1].as_str(), &so[1][..8]],
        ["48 c7 c1 34 12 00 00", "48 c7 c1 99 00 00 00", "48 c7 c1"],
        "pie {pie:?} so {so:?}"
    );
}

/// Severity: wrong-output (low; stub symbols and code layout differ).
/// Reference: LLD 23 reaches a ppc64 ELFv2 callee whose `st_other` says
/// local entry 1 (it may clobber r2, `STO_PPC64_LOCAL` = 1) from a TOC user
/// through `PPC64R2SaveStub`: an 8-byte `std r2,24(r1); b callee` named
/// `__toc_save_<callee>` (`FUNC LOCAL`, size 8).
/// Repro: `f1: .localentry f1,1`, `f8b: .localentry f8b,1` (other file);
/// `_start` (localentry 8) does `bl f1; nop` and `bl f8b; nop`; llvm-mc
/// ppc64le; `ld.lld`. bald emits 16-byte `__long_branch_f1` /
/// `__long_branch_f8b` stubs (`std r2,24(r1); b; trap` + padding).
/// Offending function: crates/bald-arm-mapping/src/ppc.rs (one
/// `__long_branch_` prefix for every ppc64 veneer kind) and the ppc64 r2-save
/// stub size in bald-output-plt-ppc64 `thunk_code_with_policy_in`.
#[test]
fn a34_elfin_12_lld_ppc64_local_entry_one_calls_use_toc_save_stubs() {
    let t = scratch("12");
    let mc = |name: &str, source: &str| {
        let src = t.join(format!("{name}.s"));
        std::fs::write(&src, source).unwrap();
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", "powerpc64le-linux-gnu"])
            .arg(&src)
            .arg("-o")
            .arg(t.join(format!("{name}.o")))
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    };
    mc(
        "pl",
        ".abiversion 2\n.text\n.globl f1\n.type f1,@function\nf1: .localentry f1,1\n blr\n\
         .globl _start\n.type _start,@function\n_start: addis 2,12,.TOC.-_start@ha\n addi 2,2,.TOC.-_start@l\n\
         .localentry _start,.-_start\n bl f1\n nop\n bl f8b\n nop\n",
    );
    mc("pl2", ".abiversion 2\n.text\n.globl f8b\n.type f8b,@function\nf8b: .localentry f8b,1\n blr\n");
    linked(&t, "ld.lld", &["pl.o", "pl2.o", "-o", "pl.out"]);
    let text = readelf(&["-s", "-W"], &t.join("pl.out"));
    let stubs: Vec<String> = text
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() == 8 && f[1].len() == 16 && f[7].starts_with("__")).then(|| format!("{} {}", f[2], f[7]))
        })
        .collect();
    assert_eq!(stubs, ["8 __toc_save_f1", "8 __toc_save_f8b"], "{text}");
}

/// Severity: wrong-output (layout differs from LLD).
/// Reference: LLD 23 ranks output sections by `getSectionRank`, which gives
/// every writable RELRO section the same rank, so `.data.rel.ro`, `.ctors`,
/// `.dtors`, `.jcr`, `.preinit_array`, `.init_array` and `.fini_array` keep
/// the order their output sections were created in (first input). For a
/// gcc PIE (`crtbeginS.o` lists `.fini_array` first) LLD 23 writes
/// `.fini_array .init_array .data.rel.ro`, bald `.init_array .fini_array`.
/// Repro: one object with `.data.rel.ro .dtors .ctors .jcr .fini_array
/// .init_array .preinit_array` in that order; `ld.lld -pie`. LLD 23 keeps that
/// order; bald writes `.preinit_array .init_array .dtors .ctors .jcr
/// .fini_array .data.rel.ro`.
/// Offending function: crates/bald-layout-builtin-order/src/lib.rs `key`
/// (ld.lld ranks 31/32/33 for the array types) and `abi_tie_rank`/`.jcr`
/// default ranks.
#[test]
fn a34_elfin_13_lld_relro_arrays_keep_creation_order() {
    let t = scratch("13");
    gas(
        &t,
        &[],
        "j",
        &format!(
            ".section .data.rel.ro,\"aw\",@progbits\n.quad 3\n.section .dtors,\"aw\",@progbits\n.quad 1\n\
             .section .ctors,\"aw\",@progbits\n.quad 1\n.section .jcr,\"aw\",@progbits\n.quad 5\n\
             .section .fini_array,\"aw\",@fini_array\n.quad 1\n.section .init_array,\"aw\",@init_array\n.quad 1\n\
             .section .preinit_array,\"aw\",@preinit_array\n.quad 1\n{START}"
        ),
    );
    linked(&t, "ld.lld", &["-pie", "j.o", "-o", "j.out"]);
    let names = section_names(&t.join("j.out"));
    let wanted = [".data.rel.ro", ".dtors", ".ctors", ".jcr", ".fini_array", ".init_array", ".preinit_array"];
    let order: Vec<&str> = names.iter().map(String::as_str).filter(|n| wanted.contains(n)).collect();
    assert_eq!(order, wanted, "{names:?}");
}

/// Severity: wrong-output (low; `.symtab` size).
/// Reference: LLD 23 `handleNonPreemptibleIfunc` turns an address-taken
/// non-preemptible IFUNC into a canonical `FUNC` at its `.iplt` entry with
/// `st_size` 0 (`0 FUNC GLOBAL ... f` in a non-PIE, PIE and when a version
/// script localizes it).
/// Repro: gcc -O2 -fPIC `int f(void) __attribute__((ifunc("res")))` with
/// `int (*fp)(void) = f;`, written here as assembly; `_start` calls `g`;
/// `ld.lld` (and `-pie`). bald gives the `.iplt` value but keeps the
/// resolver's size (12).
/// Offending function: crates/bald-layout-assign-records/src/lib.rs
/// `canonical_ifunc_records` (the size it clears does not reach `.symtab`).
#[test]
fn a34_elfin_14_lld_canonical_ifunc_symbol_has_size_zero() {
    let t = scratch("14");
    gas(
        &t,
        &[],
        "if",
        ".text\nimpl: mov $42,%eax\nret\n.size impl,.-impl\n.type res,@function\nres: lea impl(%rip),%rax\nret\nnop\nnop\nnop\nnop\n\
         .size res,.-res\n.globl f\n.type f,@gnu_indirect_function\n.set f,res\n.globl g\n.type g,@function\n\
         g: jmp f@PLT\n.size g,.-g\n.data\n.globl fp\nfp: .quad f\n.text\n.globl _start\n_start: call g\nmov fp(%rip),%rax\nret\n",
    );
    let mut sizes = Vec::new();
    for (image, args) in [("e", &["if.o", "-o", "e"][..]), ("p", &["-pie", "if.o", "-o", "p"])] {
        linked(&t, "ld.lld", args);
        let text = readelf(&["-s", "-W"], &t.join(image));
        let f: Vec<String> = text
            .lines()
            .filter(|line| line.split_whitespace().nth(7) == Some("f"))
            .map(|line| line.split_whitespace().skip(2).take(2).collect::<Vec<_>>().join(" "))
            .collect();
        sizes.push((image, f));
    }
    assert_eq!(sizes, [("e", vec!["0 FUNC".to_string()]), ("p", vec!["0 FUNC".to_string()])]);
}
