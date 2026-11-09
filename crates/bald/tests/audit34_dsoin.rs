#![cfg(target_os = "linux")]
//! Round-34 audit (DSOIN): linking against shared objects with unusual
//! properties. References: GNU ld 2.42 (Ubuntu) and 2.44, LLD 23.1.1.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn scratch(name: &str) -> Option<PathBuf> {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc or llvm-readelf missing");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("bald-audit34-dsoin-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Some(dir)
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
    std::fs::write(&src, source).unwrap();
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

fn link(dir: &Path, flavor: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, flavor)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(out.status.success(), "bald as {flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(image: &Path, args: &[&str]) -> String {
    let out = Command::new("llvm-readelf").args(args).arg("-W").arg(image).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// `(value, binding, ndx)` of `name` in `.dynsym`.
fn dynsym(image: &Path, name: &str) -> Option<(u64, String, String)> {
    readelf(image, &["--dyn-syms"]).lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.len() >= 8 && fields[7] == name)
            .then(|| (u64::from_str_radix(fields[1], 16).unwrap(), fields[4].to_string(), fields[6].to_string()))
    })
}

fn needed(image: &Path) -> Vec<String> {
    readelf(image, &["-d"])
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .map(|line| line.rsplit('[').next().unwrap().trim_end_matches(']').to_string())
        .collect()
}

/// Set `st_shndx`/`st_value` of `name` in an ELF64 little-endian `.dynsym`.
fn patch_dynsym(bytes: &mut [u8], name: &str, shndx: u16, value: u64) {
    let u16_at = |b: &[u8], o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) as usize;
    let u32_at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as usize;
    let u64_at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) as usize;
    let (shoff, shnum) = (u64_at(bytes, 0x28), u16_at(bytes, 0x3c));
    let section = |i: usize| shoff + i * 64;
    let dynsym = (0..shnum).map(section).find(|&s| u32_at(bytes, s + 4) == 11).unwrap();
    let strtab = section(u32_at(bytes, dynsym + 0x28));
    let (symbols, size, strings) =
        (u64_at(bytes, dynsym + 0x18), u64_at(bytes, dynsym + 0x20), u64_at(bytes, strtab + 0x18));
    for entry in (symbols..symbols + size).step_by(24) {
        let start = strings + u32_at(bytes, entry);
        let end = start + bytes[start..].iter().position(|&b| b == 0).unwrap();
        if &bytes[start..end] == name.as_bytes() {
            bytes[entry + 6..entry + 8].copy_from_slice(&shndx.to_le_bytes());
            bytes[entry + 8..entry + 16].copy_from_slice(&value.to_le_bytes());
            return;
        }
    }
    panic!("no {name} in .dynsym");
}

/// Severity: accepts-invalid (low).
///
/// GNU ld 2.42 and 2.44 refuse a shared library without section headers
/// (`llvm-objcopy --strip-sections`, `strip --strip-section-headers`):
/// "lib.so: error adding symbols: file in wrong format". bald's GNU
/// personality reads it as a library with no symbols and no DT_SONAME, links
/// and records `DT_NEEDED` for its path. (LLD 23 also reads no symbols from it
/// and links, which bald's ld.lld personality matches.)
///
/// Repro: `ld -shared l.o -o libl.so; llvm-objcopy --strip-sections libl.so
/// ns.so; ld e.o ns.so` (rc 1 in GNU ld, rc 0 in bald as `ld`).
///
/// Offending code: `crates/bald-dynamic/src/lib.rs`
/// `SharedObject::parse_with_policy` (e_shnum 0 gives an empty section list,
/// so no `.dynsym`/`.dynamic` is read and nothing is refused).
#[test]
fn gnu_refuses_a_shared_library_without_section_headers() {
    let Some(dir) = scratch("noshdr") else { return };
    if !have("llvm-objcopy") {
        eprintln!("skipping: llvm-objcopy missing");
        return;
    }
    assemble(&dir, "l", ".globl fa\n.type fa,@function\nfa: ret\n");
    assemble(&dir, "e", ".globl _start\n_start: ret\n");
    linked(&dir, "ld", &["-shared", "-soname", "libl.so", "l.o", "-o", "libl.so"]);
    let out =
        Command::new("llvm-objcopy").current_dir(&dir).args(["--strip-sections", "libl.so", "ns.so"]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = link(&dir, "ld", &["e.o", "ns.so", "-o", "e.out"]);
    assert!(
        !out.status.success(),
        "GNU ld refuses a shared library without section headers (file in wrong format); bald linked, DT_NEEDED {:?}",
        needed(&dir.join("e.out"))
    );
}

/// Severity: wrong-output (run-time: the loader copies from the absolute
/// address and the program faults).
///
/// GNU ld 2.42/2.44 give an executable's non-PIC reference to a shared
/// library's absolute (`SHN_ABS`) object space in `.bss` but no
/// `R_X86_64_COPY` (`_bfd_elf_adjust_dynamic_copy` / the x86 back end emit
/// the COPY only for a definition in an allocated section): the program runs.
/// bald's GNU personality emits `R_X86_64_COPY absv`, and glibc's loader
/// copies 8 bytes from address 0x1234: SIGSEGV before `main`. (LLD 23 also
/// writes the COPY; bald's ld.lld personality matches it.)
///
/// Repro: library `.globl absv; .set absv,0x1234; .type absv,@object;
/// .size absv,8`; executable `mov absv(%rip),%rax`; `ld c.o libl.so`.
///
/// Offending code: `crates/bald-layout-dyn-copies/src/lib.rs` `allocate`
/// (`copy.duplicate`, the no-record decision, ignores `SHN_ABS` sources).
#[test]
fn gnu_absolute_library_object_gets_no_copy_relocation() {
    let Some(dir) = scratch("abscopy") else { return };
    assemble(&dir, "l", ".globl absv\n.set absv, 0x1234\n.type absv,@object\n.size absv, 8\n");
    assemble(&dir, "c", ".globl _start\n_start: mov absv(%rip),%rax\n ret\n");
    linked(&dir, "ld", &["-shared", "-soname", "libl.so", "l.o", "-o", "libl.so"]);
    linked(&dir, "ld", &["c.o", "libl.so", "-o", "c.out"]);
    let relocations = readelf(&dir.join("c.out"), &["-r"]);
    assert!(
        !relocations.contains("R_X86_64_COPY"),
        "GNU ld writes no COPY for a library's SHN_ABS object (the loader would read address 0x1234):\n{relocations}"
    );
}

/// Severity: wrong-output (symbol binding / DT_NEEDED).
///
/// LLD 23's `--undefined-glob` only extracts lazy archive members
/// (`handleUndefined`); a matching name the object file already references
/// weakly stays a weak reference to the shared definition, so `.dynsym` has
/// `fb` WEAK and, under `--as-needed`, the library (needed only by that weak
/// reference) gets no `DT_NEEDED`. bald's ld.lld personality treats the glob
/// as a strong `-u`: `fb` becomes GLOBAL and `libb.so` is needed, so the
/// program no longer starts without the library. (With no other reference
/// LLD imports the matched symbol GLOBAL and keeps the library, which bald
/// matches since A34-LTO-02.)
///
/// Repro: `.weak fb` in `c.o` (no use); `ld.lld c.o --undefined-glob='f*'
/// --as-needed libb.so`.
///
/// Offending code: ld.lld-mode `--undefined-glob` handling
/// (`crates/bald-dso-selection-policy` `force_glob_providers`, A34-LTO-02's
/// repair).
#[test]
fn lld_undefined_glob_keeps_a_weak_reference_to_a_shared_symbol_weak() {
    let Some(dir) = scratch("uglob") else { return };
    assemble(&dir, "b", ".globl fb\n.type fb,@function\nfb: ret\n");
    assemble(&dir, "c", ".globl _start\n_start: ret\n.weak fb\n");
    linked(&dir, "ld.lld", &["-shared", "-soname", "libb.so", "b.o", "-o", "libb.so"]);
    linked(&dir, "ld.lld", &["c.o", "--undefined-glob=f*", "--as-needed", "libb.so", "-o", "c.out"]);
    let image = dir.join("c.out");
    assert_eq!(needed(&image), Vec::<String>::new(), "LLD 23 drops the --as-needed library (weak reference only)");
    let binding = dynsym(&image, "fb").map(|(_, binding, _)| binding);
    assert_eq!(binding.as_deref(), Some("WEAK"), "LLD 23 keeps fb a weak reference");
}

/// Severity: wrong-output (run-time: the variable starts with bytes of the
/// library's ELF header).
///
/// GNU ld 2.42/2.44 read a shared library's `SHN_COMMON` `.dynsym` entry as
/// a common symbol (`st_value` is its alignment): the executable allocates
/// the variable in its own `.bss`, exports it, and writes no `R_X86_64_COPY`.
/// bald's GNU personality takes it for a definition at address `st_value`
/// and copy-relocates from there: with alignment 16 the program reads
/// `0x1003e0003` (the library's `e_type`/`e_machine`/`e_version`) instead of
/// 0. (LLD 23 also copies, which bald's ld.lld personality matches.)
///
/// Repro: a library defining `dat` whose `.dynsym` entry is patched to
/// `st_shndx = SHN_COMMON, st_value = 16`; executable `mov dat(%rip),%rax`;
/// `ld c.o libc.so`.
///
/// Offending code: `crates/bald-dynamic/src/lib.rs` (DSO definitions keep
/// `st_shndx` only for copy alignment; GNU mode has no shared-COMMON
/// resolution), copy selection in `crates/bald-layout-dyn-copies`.
#[test]
fn gnu_shared_library_common_symbol_is_allocated_not_copied() {
    let Some(dir) = scratch("dsocommon") else { return };
    assemble(&dir, "l", ".data\n.globl dat\n.type dat,@object\n.size dat,8\ndat: .quad 0\n");
    assemble(&dir, "c", ".globl _start\n_start: mov dat(%rip),%rax\n ret\n");
    linked(&dir, "ld", &["-shared", "-soname", "libc.so", "l.o", "-o", "libl.so"]);
    let mut bytes = std::fs::read(dir.join("libl.so")).unwrap();
    patch_dynsym(&mut bytes, "dat", 0xfff2, 16);
    std::fs::write(dir.join("libc.so"), bytes).unwrap();
    linked(&dir, "ld", &["c.o", "libc.so", "-o", "c.out"]);
    let image = dir.join("c.out");
    let relocations = readelf(&image, &["-r"]);
    assert!(
        !relocations.contains("R_X86_64_COPY"),
        "GNU ld allocates a library's SHN_COMMON symbol instead of copying from its alignment:\n{relocations}"
    );
    let ndx = dynsym(&image, "dat").map(|(_, _, ndx)| ndx);
    assert!(ndx.as_ref().is_some_and(|ndx| ndx != "UND"), "GNU ld defines dat in the executable: {ndx:?}");
}

/// Severity: acceptance under `--fatal-warnings` (missing warning).
///
/// GNU ld 2.42/2.44 (`elflink.c`) warn "type and size of dynamic symbol
/// `nt0' are not defined" when the output's `.dynsym` imports a shared
/// library's untyped zero-sized definition (an assembler label without
/// `.type`/`.size`, or an `SHN_ABS` `.set`), so `--fatal-warnings` fails the
/// link (rc 1), in executables, PIEs and shared libraries. bald's GNU
/// personality says nothing and links.
///
/// Repro: library `.data; .globl nt0; nt0: .quad 1`; executable
/// `mov nt0@GOTPCREL(%rip),%rax`; `ld --fatal-warnings c.o libl.so`.
///
/// Offending code: no such check in GNU-mode dynamic import handling
/// (`crates/bald-output-dyn-symbols` / `bald-layout-dyn-imports`).
#[test]
fn gnu_warns_about_an_untyped_unsized_dynamic_symbol() {
    let Some(dir) = scratch("notype") else { return };
    assemble(&dir, "l", ".data\n.globl nt0\nnt0: .quad 1\n");
    assemble(&dir, "c", ".globl _start\n_start: mov nt0@GOTPCREL(%rip),%rax\n ret\n");
    linked(&dir, "ld", &["-shared", "-soname", "libl.so", "l.o", "-o", "libl.so"]);
    let symbols = readelf(&dir.join("libl.so"), &["--dyn-syms"]);
    assert!(
        symbols.lines().any(|l| l.contains(" NOTYPE ") && l.ends_with(" nt0") && l.contains(" 0 NOTYPE")),
        "{symbols}"
    );
    let out = link(&dir, "ld", &["--fatal-warnings", "c.o", "libl.so", "-o", "c.out"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("type and size of dynamic symbol"),
        "GNU ld warns that nt0's type and size are not defined (fatal here); bald rc {:?}: {stderr}",
        out.status.code()
    );
}

/// Severity: rejection under `--fatal-warnings` (spurious warning).
///
/// The untyped-definition warning above is about a library's own
/// definition. A weak import that no retained library answers (gcc's
/// crtbeginS.o `__cxa_finalize` and `_ITM_*` once `--as-needed` drops the
/// only library defining them) has no definition, and GNU ld 2.42 says
/// nothing; bald warned, failing every such `--fatal-warnings` link.
///
/// Repro: `libd.so` defines function `w`; `.weak w; mov w@GOTPCREL(%rip),%rax`;
/// `ld --fatal-warnings -shared s.o --as-needed libd.so`.
#[test]
fn gnu_does_not_warn_about_a_weak_import_no_library_answers() {
    let Some(dir) = scratch("unbound") else { return };
    assemble(&dir, "d", ".globl w\n.type w,@function\nw: ret\n");
    assemble(&dir, "s", ".weak w\n.globl g\ng: mov w@GOTPCREL(%rip),%rax\n ret\n");
    linked(&dir, "ld", &["-shared", "-soname", "libd.so", "d.o", "-o", "libd.so"]);
    let out = link(&dir, "ld", &["--fatal-warnings", "-shared", "s.o", "--as-needed", "libd.so", "-o", "s.so"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && !stderr.contains("type and size"), "GNU ld links silently: {stderr}");
}

/// Severity: acceptance under `--fatal-warnings` (missing warning).
///
/// GNU ld 2.42/2.44 (`ldelf.c` `ldelf_stat_needed`) warn "libb.so.2, needed
/// by ./liba.so, may conflict with libb.so.1" when a DT_NEEDED name of the
/// form `NAME.so.VERSION` is not loaded but a library on the line has the
/// same `NAME.so.` prefix with another version, so `--fatal-warnings` fails
/// the link. bald's GNU personality says nothing and links.
///
/// Repro: `libb.so.1` and `libb.so.2` (sonames alike); `liba.so` needs
/// `libb.so.2`; `ld --fatal-warnings c.o ./liba.so ./libb.so.1 -rpath-link .`.
///
/// Offending code: `crates/bald-layout-dyn-common/src/needed.rs` (only the
/// "not found" warning is produced).
#[test]
fn gnu_warns_when_a_needed_library_version_may_conflict() {
    let Some(dir) = scratch("conflict") else { return };
    assemble(&dir, "b", ".globl fb\n.type fb,@function\nfb: ret\n");
    assemble(&dir, "a", ".globl fa\n.type fa,@function\nfa: call fb@PLT\n ret\n");
    assemble(&dir, "c", ".globl _start\n_start: call fa\n call fb\n ret\n");
    linked(&dir, "ld", &["-shared", "-soname", "libb.so.1", "b.o", "-o", "libb.so.1"]);
    linked(&dir, "ld", &["-shared", "-soname", "libb.so.2", "b.o", "-o", "libb.so.2"]);
    linked(&dir, "ld", &["-shared", "-soname", "liba.so", "a.o", "libb.so.2", "-o", "liba.so"]);
    let out =
        link(&dir, "ld", &["--fatal-warnings", "c.o", "./liba.so", "./libb.so.1", "-rpath-link", ".", "-o", "c.out"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("may conflict with"),
        "GNU ld warns libb.so.2 (needed by liba.so) may conflict with libb.so.1; bald rc {:?}: {stderr}",
        out.status.code()
    );
}

/// Severity: wrong-output (export set / run-time binding, low).
///
/// LLD 23 names a shared library's versioned undefined reference by its
/// version (`fb@V1`, `SharedFile::parse`), a symbol apart from the
/// executable's `fb` that a version script puts in `V1`: with the providing
/// library absent (its DT_NEEDED is not loaded), nothing marks the
/// executable's `fb` as referenced by a shared library, so `.dynsym` does not
/// export it (an unversioned reference, or the provider on the line, does
/// export it). bald's ld.lld personality exports `fb@@V1`, so at run time
/// the library's `fb@V1` binds to the executable instead of its provider.
///
/// Repro: `libb.so` defines `fb@@V1`; `liba.so` calls `fb` (needs
/// `fb@V1` from `libb.so`); executable defines `fb`;
/// `ld.lld c.o ./liba.so --version-script v1.map` (`V1 { fb; };`).
///
/// Offending code: ld.lld-mode export of definitions named by shared
/// libraries' undefined references (versioned references matched to the
/// base name).
#[test]
fn lld_library_versioned_reference_does_not_export_an_unrelated_executable_definition() {
    let Some(dir) = scratch("verref") else { return };
    assemble(&dir, "b", ".globl fb\n.type fb,@function\nfb: ret\n");
    assemble(&dir, "a", ".globl fa\n.type fa,@function\nfa: call fb@PLT\n ret\n");
    assemble(&dir, "c", ".globl _start\n_start: call fa\n.globl fb\n.type fb,@function\nfb: ret\n");
    std::fs::write(dir.join("v1.map"), "V1 { fb; };\n").unwrap();
    linked(&dir, "ld.lld", &["-shared", "-soname", "libb.so", "--version-script", "v1.map", "b.o", "-o", "libb1.so"]);
    linked(&dir, "ld.lld", &["-shared", "-soname", "liba.so", "a.o", "libb1.so", "-o", "liba.so"]);
    assert!(readelf(&dir.join("liba.so"), &["--dyn-syms"]).contains("fb@V1"), "liba.so must need fb@V1");
    linked(&dir, "ld.lld", &["c.o", "./liba.so", "--version-script", "v1.map", "-o", "c.out"]);
    let exported = readelf(&dir.join("c.out"), &["--dyn-syms"]);
    assert!(
        !exported.lines().any(|line| line.contains(" fb@@V1") || line.ends_with(" fb")),
        "LLD 23 does not export the executable's fb for liba.so's fb@V1:\n{exported}"
    );
}

/// Severity: acceptance under `--fatal-warnings` (missing warning).
///
/// GNU ld 2.42/2.44 (`elf_link_add_object_symbols`) warn "type of symbol
/// `foo' changed from 2 to 1 in c.o" when a regular definition of one type
/// (`STT_OBJECT`) replaces a shared library's earlier definition of another
/// (`STT_FUNC`), in executables and shared libraries, so `--fatal-warnings`
/// fails the link (the warning is not given when the object comes first, or
/// for an `--as-needed` library). bald's GNU personality links silently.
///
/// Repro: `libl.so` defines function `foo`; `c.o` defines object `foo`;
/// `ld --fatal-warnings libl.so c.o`.
///
/// Offending code: no such warning in GNU-mode resolution of a regular
/// definition over a shared one (`crates/bald-resolve-dso-types`).
#[test]
fn gnu_warns_when_a_definition_changes_a_library_symbol_type() {
    let Some(dir) = scratch("typechange") else { return };
    assemble(&dir, "l", ".globl foo\n.type foo,@function\nfoo: ret\n");
    assemble(
        &dir,
        "c",
        ".globl _start\n_start: ret\n.data\n.globl foo\n.type foo,@object\n.size foo,8\nfoo: .quad 2\n",
    );
    linked(&dir, "ld", &["-shared", "-soname", "libl.so", "l.o", "-o", "libl.so"]);
    let out = link(&dir, "ld", &["--fatal-warnings", "libl.so", "c.o", "-o", "c.out"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("type of symbol"),
        "GNU ld warns that foo's type changed from 2 to 1 in c.o; bald rc {:?}: {stderr}",
        out.status.code()
    );
}

/// Severity: accepts-invalid (run-time: the copy and the library's own
/// accesses split, `wv = 9` is not seen by the library's `pv`).
///
/// GNU ld 2.42/2.44 copy a weak library object through its strong alias at
/// the same address (`weakdef`); when that alias is protected the copy is
/// refused: "copy relocation against non-copyable protected symbol `pv'".
/// bald's GNU personality checks only the referenced name, so it copies
/// `wv` and the library keeps binding `pv` to its own storage. (LLD 23 links
/// too, which bald's ld.lld personality matches.)
///
/// Repro: library `.globl pv; .protected pv; .weak wv; pv: wv: .quad 5`
/// (both `.type @object`, `.size 8`); executable `mov wv(%rip),%rax`;
/// `ld c.o libl.so`.
///
/// Offending code: GNU-mode protected-copy check (copy of a weak alias,
/// `crates/bald-layout-dyn-copies` alias grouping vs the protected check in
/// the import scan).
#[test]
fn gnu_refuses_to_copy_a_weak_alias_of_a_protected_object() {
    let Some(dir) = scratch("protalias") else { return };
    assemble(
        &dir,
        "l",
        ".data\n.globl pv\n.protected pv\n.type pv,@object\n.size pv,8\n.weak wv\n.type wv,@object\n.size wv,8\npv: wv: .quad 5\n",
    );
    assemble(&dir, "c", ".globl _start\n_start: mov wv(%rip),%rax\n ret\n");
    linked(&dir, "ld", &["-shared", "-soname", "libl.so", "l.o", "-o", "libl.so"]);
    let out = link(&dir, "ld", &["c.o", "libl.so", "-o", "c.out"]);
    assert!(
        !out.status.success(),
        "GNU ld refuses the COPY of wv: its strong alias pv is protected; bald linked:\n{}",
        readelf(&dir.join("c.out"), &["-r"])
    );
}
