#![cfg(target_os = "linux")]
//! Audit 34 (round 2): the linker's textual reports (`-Map`, `-t`,
//! `--print-gc-sections`, `--why-live`), checked against GNU ld 2.42 and
//! LLD 23 and against the binary bald actually wrote.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    fn assemble(&self, name: &str, source: &str) {
        self.write(&format!("{name}.s"), source);
        let out = Command::new("as")
            .args([format!("{name}.s"), "-o".into(), format!("{name}.o")])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "as {name}.s: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// A shared library built by the system's GNU ld, so the library itself
    /// does not depend on the linker under test.
    fn shared(&self, name: &str, object: &str) {
        let out =
            Command::new("/usr/bin/ld").args(["-shared", "-o", name, object]).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "ld -shared: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn run(&self, linker: &str, args: &[&str]) -> Output {
        Command::new(self.dir.join(linker)).args(args).current_dir(&self.dir).output().unwrap()
    }

    fn ok(&self, linker: &str, args: &[&str]) -> String {
        let out = self.run(linker, args);
        assert!(out.status.success(), "{linker} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

fn tools() -> bool {
    let present = have("as") && Path::new("/usr/bin/ld").exists();
    if !present {
        eprintln!("skipping: needs GNU as and ld");
    }
    present
}

/// The whitespace-separated fields of the first LLD-map row whose last
/// field is `name`.
fn lld_row<'a>(map: &'a str, name: &str) -> Option<Vec<&'a str>> {
    map.lines().map(|line| line.split_whitespace().collect::<Vec<_>>()).find(|fields| fields.last() == Some(&name))
}

/// Severity: wrong-output (GNU `-Map` omits entries).
/// Reference: GNU ld 2.42's map lists every input section placed in an
/// output section, SHF_MERGE sections (` .rodata.cst8  0x402000  0x10 ms.o`
/// followed by the symbols they define, `k1`, `k2`) and `.eh_frame` inputs
/// (` .eh_frame  0x402010  0x38 ms.o`) included.
/// Repro: `ld -o a.out ms.o -Map a.map` where `ms.o` defines globals `k1`
/// and `k2` in `.rodata.cst8` (`"aM",@progbits,8`) and has a CFI frame. bald
/// prints the `.rodata` and `.eh_frame` output sections with no input rows,
/// and `k1`/`k2` (which `.symtab` defines at 0x402000/0x402008) are not in
/// the map at all.
/// Offending function: `bald_elf_map::gnu::render`
/// (crates/bald-elf-map/src/gnu.rs): input rows and symbols are collected
/// only for placements whose `out_sec.output_section()` is a real section,
/// so the `MERGE_SEC` and `EH_FRAME_SEC` placement markers are skipped.
#[test]
fn gnu_map_lists_merged_and_eh_frame_inputs_and_their_symbols() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble(
        "ms",
        ".section .rodata.cst8,\"aM\",@progbits,8\n.globl k1, k2\nk1: .quad 1\nk2: .quad 2\n\
         .text\n.globl _start\n_start:\n.cfi_startproc\nmovq k2(%rip), %rax\nret\n.cfi_endproc\n",
    );
    case.ok("ld", &["-o", "a.out", "ms.o", "-Map", "a.map"]);
    let map = case.read("a.map");
    let rows: Vec<&str> = map.lines().collect();
    assert!(
        rows.iter().any(|line| line.starts_with(" .rodata.cst8") && line.trim_end().ends_with("ms.o")),
        "no `.rodata.cst8` input row:\n{map}"
    );
    for symbol in ["k1", "k2"] {
        assert!(rows.iter().any(|line| line.split_whitespace().last() == Some(symbol)), "{symbol} missing:\n{map}");
    }
    assert!(
        rows.iter().any(|line| line.starts_with(" .eh_frame") && line.trim_end().ends_with("ms.o")),
        "no `.eh_frame` input row:\n{map}"
    );
}

/// Severity: wrong-output (ld.lld `-Map` omits entries).
/// Reference: LLD 23's map gives common symbols an input row
/// (`c.o:(COMMON)`) in `.bss` and lists each symbol under it, as the
/// symbols `.symtab` places there.
/// Repro: `ld.lld -o a.out c.o -Map a.map` where `c.o` has
/// `.comm cvar, 400, 32`. bald's `.bss` has size 0x190 but no `(COMMON)` row
/// and no `cvar`, although `nm` shows `cvar` at the start of `.bss`.
/// Offending function: `bald_elf_map::lld::render` / `symbols`
/// (crates/bald-elf-map/src/lld.rs): rows come only from input-section
/// placements and symbols only from `Definition::Section`, so
/// `Definition::Common` is dropped.
#[test]
fn lld_map_lists_common_symbols() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble("c", ".globl _start\n_start: mov cvar(%rip), %eax\nret\n.comm cvar, 400, 32\n");
    case.ok("ld.lld", &["-o", "a.out", "c.o", "-Map", "a.map"]);
    let map = case.read("a.map");
    assert!(map.contains("c.o:(COMMON)"), "no COMMON row:\n{map}");
    assert!(lld_row(&map, "cvar").is_some(), "cvar missing:\n{map}");
}

/// Severity: wrong-output (`-Map` omits entries, both personalities).
/// Reference: a copy-relocated symbol gets space in the executable's `.bss`
/// and both maps say so: GNU ld 2.42 prints ` .dynbss  0x...  0x8 m.o`
/// followed by `cvar`; LLD 23 prints `<internal>:(.bss)` followed by `cvar`.
/// Repro: `libl.so` defines an 8-byte object `cvar`; `m.o` reads it with an
/// absolute (`R_X86_64_32S`) access; `ld -o a.out m.o libl.so -Map a.map`
/// (and the same with ld.lld). bald gives `cvar` a `.bss` copy (`nm`:
/// `B cvar`, `R_X86_64_COPY`), and the map's `.bss` has the size, but
/// neither map names `cvar` or the space it occupies.
/// Offending functions: `bald_elf_map::gnu::render` and
/// `bald_elf_map::lld::symbols` (crates/bald-elf-map/src): only
/// `Definition::Section` symbols are listed; a copy-relocated
/// `Definition::Dynamic` is skipped, and the copy space has no row.
#[test]
fn maps_list_copy_relocated_symbols() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble("l", ".data\n.globl cvar\n.type cvar,@object\n.size cvar,8\ncvar: .quad 1\n");
    case.shared("libl.so", "l.o");
    case.assemble("m", ".globl _start\n_start: mov cvar, %eax\nret\n");
    case.ok("ld", &["-o", "g.out", "m.o", "libl.so", "-Map", "g.map"]);
    case.ok("ld.lld", &["-o", "l.out", "m.o", "libl.so", "-Map", "l.map"]);
    let gnu = case.read("g.map");
    assert!(
        gnu.lines().any(|line| line.split_whitespace().last() == Some("cvar")),
        "GNU map does not list the copy-relocated cvar:\n{gnu}"
    );
    let lld = case.read("l.map");
    assert!(lld_row(&lld, "cvar").is_some(), "ld.lld map does not list the copy-relocated cvar:\n{lld}");
}

/// Severity: wrong-output (ld.lld `-Map` invents placements).
/// Reference: LLD 23's map lists only the section ICF kept; the folded
/// sections are not placed, and their symbols are printed under the kept
/// section (`icf.o:(.text.f1)` then `f1`, `f2`, `f3`).
/// Repro: `ld.lld --icf=all -Map a.map icf.o` with three identical
/// functions `f1`..`f3`. bald prints `icf.o:(.text.f2)` and
/// `icf.o:(.text.f3)` as 6-byte rows at the kept copy's address, so the
/// rows of `.text` add up to more than its size and claim bytes that were
/// never written.
/// Offending function: `bald_elf_map::lld::render`
/// (crates/bald-elf-map/src/lld.rs), which takes every placement with an
/// output section, folded ones included (the GNU renderer does the same).
#[test]
fn lld_map_does_not_place_icf_folded_sections() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let mut source = String::new();
    for name in ["f1", "f2", "f3"] {
        source.push_str(&format!(".section .text.{name},\"ax\"\n.globl {name}\n{name}: mov $1, %eax\nret\n"));
    }
    source.push_str(".section .text._start,\"ax\"\n.globl _start\n_start: call f1\ncall f2\ncall f3\nret\n");
    case.assemble("icf", &source);
    case.ok("ld.lld", &["-o", "a.out", "icf.o", "--icf=all", "-Map", "a.map"]);
    let map = case.read("a.map");
    assert!(map.contains("icf.o:(.text.f1)"), "{map}");
    assert!(
        !map.contains("icf.o:(.text.f2)") && !map.contains("icf.o:(.text.f3)"),
        "folded sections are listed as placed:\n{map}"
    );
}

/// Severity: wrong-output (ld.lld `-Map` symbol value).
/// Reference: LLD 23's map prints a symbol's `getVA()`, which for a TLS
/// symbol is its offset in the TLS segment, i.e. the `st_value` written to
/// `.symtab` (`0 0 0 1 t1`, `8 8 0 1 t2`).
/// Repro: `ld.lld -o a.out t.o -Map a.map` with `t1`, `t2` defined in
/// `.tdata`. bald prints the virtual addresses (`203000`, `203008`) while
/// the output's own `.symtab` has 0 and 8.
/// Offending function: `bald_elf_map::lld::symbols`
/// (crates/bald-elf-map/src/lld.rs), which uses the section address plus
/// offset for every symbol instead of the TLS-relative value.
#[test]
fn lld_map_prints_tls_symbols_as_tls_offsets() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble(
        "t",
        ".globl _start\n_start: ret\n.section .tdata,\"awT\",@progbits\n.globl t1, t2\nt1: .quad 1\nt2: .quad 2\n",
    );
    case.ok("ld.lld", &["-o", "a.out", "t.o", "-Map", "a.map"]);
    let map = case.read("a.map");
    let row = lld_row(&map, "t2").unwrap_or_else(|| panic!("t2 missing:\n{map}"));
    assert_eq!(row[0], "8", "t2's VMA should be its TLS offset:\n{map}");
}

/// Severity: wrong-output (ld.lld `-Map` omits entries).
/// Reference: LLD 23's map prints each linker-script symbol assignment at
/// its place in the section list (`1000f 1000f 0 1   _etext = .`), so the
/// values a script defines can be read from the map.
/// Repro: `ld.lld -T s.ld -o a.out s.o -Map a.map` with
/// `.text : { *(.text) _etext = .; }`. bald's map has no assignment rows
/// and no `_etext` anywhere, although `.symtab` defines it.
/// Offending function: `bald_elf_map::lld::render`
/// (crates/bald-elf-map/src/lld.rs): only input sections and section
/// symbols are rendered; script assignments (`Definition::LinkerDefined` /
/// `Absolute`) are never listed, unlike in the GNU renderer.
#[test]
fn lld_map_lists_script_symbol_assignments() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble("s", ".text\n.globl _start\n_start: mov _etext, %eax\nret\n");
    case.write("s.ld", "SECTIONS { . = 0x10000; .text : { *(.text) _etext = .; } }\n");
    case.ok("ld.lld", &["-T", "s.ld", "-o", "a.out", "s.o", "-Map", "a.map"]);
    let map = case.read("a.map");
    assert!(map.contains("_etext"), "script symbol `_etext` missing:\n{map}");
}

/// Severity: wrong-output (ld.lld `-Map` omits entries).
/// Reference: LLD 23's map lists each object's `.eh_frame` contribution
/// under the output `.eh_frame` (`a.o:(.eh_frame+0x0)`), not a single
/// synthetic row.
/// Repro: `ld.lld -o a.out a.o -Map a.map` with one CFI frame in `a.o`.
/// bald prints only `<internal>:(.eh_frame)` and never says which objects
/// the unwind tables come from.
/// Offending function: `bald_elf_map::lld::render`
/// (crates/bald-elf-map/src/lld.rs): `EH_FRAME_SEC` placements are not
/// output sections, so the output gets the `<internal>` fallback row.
#[test]
fn lld_map_lists_eh_frame_contributions() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble("a", ".text\n.globl _start\n_start:\n.cfi_startproc\nret\n.cfi_endproc\n");
    case.ok("ld.lld", &["-o", "a.out", "a.o", "-Map", "a.map"]);
    let map = case.read("a.map");
    assert!(map.contains("a.o:(.eh_frame"), "no a.o .eh_frame row:\n{map}");
}

/// Severity: wrong-output (`--print-gc-sections` omits entries).
/// Reference: GNU ld 2.42 reports a collected common symbol as
/// `removing unused section 'COMMON' in file 'c.o'`; LLD 23 as
/// `removing unused section c.o:(COMMON)` (one line per symbol).
/// Repro: `ld --gc-sections --print-gc-sections -o a.out c.o` (and ld.lld)
/// where `c.o` has an unreferenced `.comm unused, 400, 32`. bald drops the
/// common from the output (`nm` shows no `unused`) but reports nothing.
/// Offending function: `bald_gc_state::report::collected_sections`
/// (crates/bald-gc-state/src/report.rs; an unused copy lives in
/// crates/bald-elf-reports/src/lib.rs): it walks only input section
/// headers, and commons have none.
#[test]
fn print_gc_sections_reports_collected_commons() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble("c", ".globl _start\n_start: ret\n.comm unused, 400, 32\n");
    for linker in ["ld", "ld.lld"] {
        let report = case.ok(linker, &["--gc-sections", "--print-gc-sections", "-o", "a.out", "c.o"]);
        let nm = Command::new("nm").arg(case.path("a.out")).output().unwrap();
        assert!(!String::from_utf8_lossy(&nm.stdout).contains("unused"), "{linker}: the common was kept");
        assert!(report.contains("COMMON"), "{linker}: collected common not reported:\n{report}");
    }
}

/// Severity: wrong-output (GNU `--print-gc-sections` invents entries).
/// Reference: GNU ld 2.42 (`elf_gc_sweep`) reports a collected section only
/// when its size is nonzero: `_bfd_error_handler ("removing unused section
/// ...")` is guarded by `o->size != 0`. For an object whose only dead
/// section is `.text.dead`, GNU prints that one line, not the empty `.text`,
/// `.data` and `.bss` every assembler output carries.
/// Repro: `ld --gc-sections --print-gc-sections -o a.out a.o`. bald also
/// prints `removing unused section '.text'`/`'.data'`/`'.bss'`.
/// Offending function: `bald_gc_state::report::collected_sections`
/// (crates/bald-gc-state/src/report.rs), which had no size test in the GNU
/// personality (LLD 23 does list empty sections, so this is GNU only).
/// Status: fixed (unit test crates/bald-gc-state/tests/audit34.rs).
#[test]
fn gnu_print_gc_sections_skips_empty_sections() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble(
        "a",
        ".section .text._start,\"ax\"\n.globl _start\n_start: ret\n.section .text.dead,\"ax\"\ndead: ret\n",
    );
    let report = case.ok("ld", &["--gc-sections", "--print-gc-sections", "-o", "a.out", "a.o"]);
    assert!(report.contains("'.text.dead'"), "{report}");
    for empty in ["'.text'", "'.data'", "'.bss'"] {
        assert!(!report.contains(empty), "empty section {empty} reported:\n{report}");
    }
}

/// Severity: wrong-output (`--why-live` omits entries).
/// Reference: LLD 23 matches `--why-live=<glob>` against local symbols too:
/// `--why-live=loc` prints `live symbol: wl.o:(loc)` and the chain that
/// keeps its section.
/// Repro: `ld.lld --gc-sections --why-live=loc -o a.out wl.o` where `loc`
/// is a local label in a section reached from `_start`. bald prints nothing.
/// Offending function: `bald_gc_why_live::why_live`
/// (crates/bald-gc-why-live/src/lib.rs), which iterates only
/// `resolution.globals`.
#[test]
fn lld_why_live_matches_local_symbols() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble(
        "wl",
        ".section .text._start,\"ax\"\n.globl _start\n_start: call loc\nret\n\
         .section .text.loc,\"ax\"\nloc: ret\n",
    );
    let report = case.ok("ld.lld", &["--gc-sections", "--why-live=loc", "-o", "a.out", "wl.o"]);
    assert!(report.contains("loc"), "no why-live chain for the local `loc`:\n{report}");
}

/// Severity: wrong-output (`-t` omits entries).
/// Reference: GNU ld 2.42 and LLD 23 trace every input as it is opened,
/// even when it is the same file as an earlier one: `ld -t m.o liby.so
/// -L. -ly` prints `m.o`, `liby.so` and `./liby.so` (what `-ly` found).
/// Repro: as above. bald prints `m.o` and `liby.so` only, so the trace does
/// not say what `-ly` resolved to (with `-ly` alone it does print
/// `./liby.so`).
/// Offending code: the `-t` trace (crates/bald-elf-reports / input
/// loading), which drops a `-l` result already loaded under another
/// spelling.
#[test]
fn trace_names_a_dash_l_library_already_given_by_path() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble("y", ".globl f\nf: ret\n");
    case.shared("liby.so", "y.o");
    case.assemble("m", ".globl _start\n_start: call f\nret\n");
    for linker in ["ld", "ld.lld"] {
        let trace = case.ok(linker, &["-o", "a.out", "m.o", "liby.so", "-L.", "-ly", "-t"]);
        assert!(trace.lines().any(|line| line.trim() == "./liby.so"), "{linker}: `-ly` not traced:\n{trace}");
    }
}

/// Severity: wrong-output (`-Map` symbol names, both personalities).
/// Reference: GNU ld 2.42 and LLD 23 demangle by default, and their maps
/// print symbols demangled (`bar(int)`); `--no-demangle` keeps `_Z3bari`.
/// bald's own diagnostics and `--cref` demangle by default too.
/// Repro: `ld -shared -o a.so v.o -Map a.map` (and ld.lld) where `v.o`
/// defines `_Z3bari`. Both bald maps print `_Z3bari`.
/// Offending code: `bald_elf_map::render_map` (crates/bald-elf-map/src),
/// which writes `global.name` raw and is not told the demangle setting.
#[test]
fn maps_demangle_symbol_names_by_default() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble("v", ".text\n.globl _Z3bari\n_Z3bari: ret\n");
    for linker in ["ld", "ld.lld"] {
        case.ok(linker, &["-shared", "-o", "a.so", "v.o", "-Map", "a.map"]);
        let map = case.read("a.map");
        assert!(map.contains("bar(int)") && !map.contains("_Z3bari"), "{linker}: map not demangled:\n{map}");
        case.ok(linker, &["-shared", "-o", "a.so", "v.o", "-Map", "a.map", "--no-demangle"]);
        let map = case.read("a.map");
        assert!(map.contains("_Z3bari") && !map.contains("bar(int)"), "{linker}: --no-demangle ignored:\n{map}");
    }
}

/// Severity: wrong-output (ld64.lld `-map` attribution).
/// Reference: LLD 23 attributes a common symbol's `__common` space to the
/// object whose tentative definition was chosen: `0x00004000 0x00000004
/// [  1] _cv`, file 1 being `mc.o`.
/// Repro: `ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -dylib
/// -o mc.dylib mc.o -map mc.map` with `.comm _cv, 4, 2` in `mc.o`. bald
/// prints `[  0] _cv`, i.e. "linker synthesized".
/// Offending function: `bald_macho_map::render_map`
/// (crates/bald-macho-map/src/lib.rs), which pushes common symbols with
/// file index 0 although `CommonSymbol::object` names the owner.
/// Status: fixed (unit test crates/bald-macho-map/tests/audit34.rs).
#[test]
fn macho_map_attributes_commons_to_their_object() {
    if !have("clang") {
        eprintln!("skipping: no clang");
        return;
    }
    let case = Case::new();
    case.write("mc.s", ".globl _f\n_f: ret\n.comm _cv, 4, 2\n");
    let out = Command::new("clang")
        .args(["-target", "arm64-apple-macos11", "-c", "mc.s", "-o", "mc.o"])
        .current_dir(&case.dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(bald_executable())
        .args(["-flavor", "darwin", "-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-dylib"])
        .args(["-o", "mc.dylib", "mc.o", "-map", "mc.map"])
        .current_dir(&case.dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "link: {}", String::from_utf8_lossy(&out.stderr));
    let map = case.read("mc.map");
    let row = map.lines().find(|line| line.ends_with(" _cv")).unwrap_or_else(|| panic!("_cv missing:\n{map}"));
    assert!(row.contains("[  1]"), "_cv attributed to {row:?}, not mc.o:\n{map}");
}

/// Severity: wrong-output (`--why-live` states a wrong reason).
/// Reference: LLD 23 records why each section became live during the mark,
/// so a root is reported as one: with `_start` calling `a` and `a` calling
/// `_start`, `--why-live=_start` prints `live symbol: wl.o:(_start) (entry
/// point)`; likewise a `-u uu` symbol in a cycle is `(undefined command
/// line flag)`.
/// Repro: `ld.lld --gc-sections --why-live=_start -o a.out wl.o` with that
/// cycle. bald prints `live symbol: _start ... >>> referenced by
/// wl.o:(.text.a) >>> which is a root of the link`: `.text.a` is no root,
/// and the entry point is not named.
/// Offending function: `bald_gc_why_live::why_live`
/// (crates/bald-gc-why-live/src/lib.rs): the chain walks referrers
/// breadth-first and calls wherever the walk stops "a root" without
/// checking the actual roots, so a cycle through a root ends at a non-root.
#[test]
fn lld_why_live_names_a_root_inside_a_reference_cycle() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble(
        "wl",
        ".section .text._start,\"ax\"\n.globl _start\n_start: call a\nret\n\
         .section .text.a,\"ax\"\n.globl a\na: call _start\nret\n",
    );
    let report = case.ok("ld.lld", &["--gc-sections", "--why-live=_start", "-o", "a.out", "wl.o"]);
    assert!(report.contains("entry point"), "the entry point is not named as the root:\n{report}");
    assert!(!report.contains("referenced by"), "a root is reported as kept by a reference:\n{report}");
}

/// Severity: wrong-output (`-Map` omits linker-generated code, both
/// personalities).
/// Reference: a range-extension thunk occupies bytes of its output section
/// and both maps give it a row: GNU ld 2.42 (aarch64)
/// ` .text.a.stub  0x10008  0x18 linker stubs`, LLD 23
/// `10008 10008 10 8  <internal>:(.text.thunk)`.
/// Repro: aarch64 `_start: bl far` with `far` placed 512 MiB away by
/// `SECTIONS { .text.a 0x10000 : { *(.text.a) } .text.far 0x20000000 :
/// { *(.text.far) } }`. bald writes the thunk (`nm`:
/// `__AArch64ADRPThunk_0x20000000` / `__0x20000000_veneer` at 0x10008) and
/// sizes `.text.a` 0x18, but neither map has a row for the 0x10 bytes after
/// `th.o:(.text.a)`.
/// Offending code: `bald_elf_map::{gnu, lld}::render`
/// (crates/bald-elf-map/src): rows come only from input-section placements;
/// thunks are not among them.
#[test]
fn maps_list_range_extension_thunks() {
    let mut assembler = if have("aarch64-linux-gnu-as") {
        Command::new("aarch64-linux-gnu-as")
    } else if have("llvm-mc") {
        let mut command = Command::new("llvm-mc");
        command.args(["-triple=aarch64-unknown-linux-gnu", "-filetype=obj"]);
        command
    } else {
        eprintln!("skipping: no AArch64 assembler");
        return;
    };
    let case = Case::new();
    case.write("th.s", ".section .text.a,\"ax\"\n.globl _start\n_start: bl far\nret\n.section .text.far,\"ax\"\n.globl far\nfar: ret\n");
    let out = assembler.args(["th.s", "-o", "th.o"]).current_dir(&case.dir).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    case.write("th.ld", "SECTIONS { .text.a 0x10000 : { *(.text.a) } .text.far 0x20000000 : { *(.text.far) } }\n");
    case.ok("ld", &["-T", "th.ld", "-o", "g.out", "th.o", "-Map", "g.map"]);
    let gnu = case.read("g.map");
    assert!(gnu.contains("linker stubs"), "GNU map has no stub row:\n{gnu}");
    case.ok("ld.lld", &["-T", "th.ld", "-o", "l.out", "th.o", "-Map", "l.map"]);
    let lld = case.read("l.map");
    assert!(lld.contains("thunk"), "ld.lld map has no thunk row:\n{lld}");
}

/// Severity: wrong-output (ld.lld `-Map` symbol value).
/// Reference: in a non-PIC executable LLD 23 makes an IFUNC's canonical
/// address its `.iplt` entry; `.symtab` says so and the map lists the
/// symbol there (`201190 ... <internal>:(.iplt)` then `201190 ... ifn`).
/// Repro: `ld.lld -o a.out if.o -Map a.map` where `_start` calls and takes
/// the address of the IFUNC `ifn`. bald's `.symtab` gives `ifn` its `.iplt`
/// address (0x201020) but the map lists it under `.text` at the resolver
/// (0x201000).
/// Offending function: `bald_elf_map::symtab_value`
/// (crates/bald-elf-map/src/lib.rs), which applies GNU's rule (GNU's
/// `.symtab` keeps the resolver) to the LLD personality too.
#[test]
fn lld_map_lists_an_ifunc_at_its_symtab_value() {
    if !tools() || !have("nm") {
        return;
    }
    let case = Case::new();
    case.assemble(
        "if",
        ".text\n.globl ifn\n.type ifn,@gnu_indirect_function\nifn: lea impl(%rip),%rax\nret\nimpl: ret\n\
         .globl _start\n_start: call ifn\nlea ifn(%rip), %rax\nret\n",
    );
    case.ok("ld.lld", &["-o", "a.out", "if.o", "-Map", "a.map"]);
    let nm = Command::new("nm").arg(case.path("a.out")).output().unwrap();
    let nm = String::from_utf8_lossy(&nm.stdout);
    let value = nm.lines().find(|line| line.ends_with(" ifn")).and_then(|line| line.split_whitespace().next()).unwrap();
    let value = u64::from_str_radix(value, 16).unwrap();
    let map = case.read("a.map");
    let row = lld_row(&map, "ifn").unwrap_or_else(|| panic!("ifn missing:\n{map}"));
    assert_eq!(u64::from_str_radix(row[0], 16).unwrap(), value, "map and .symtab disagree on ifn:\n{map}");
}

/// Severity: wrong-output / rejection (ld.lld `--print-memory-usage` and
/// MEMORY overflow checking).
/// Reference: LLD 23 removes empty synthetic sections before assigning
/// addresses, so they spend no MEMORY region: with a static TLS access
/// (`tv@tpoff`) and the orphan `.tdata`/`.tbss` after a 100-byte NOLOAD
/// `.ccm`, `CCM` ends at 0x1000006c and LLD prints `CCM: 108 B`; a region of
/// exactly 108 bytes links.
/// Repro: `ld.lld -T m.ld -o a.out t.o --print-memory-usage` (script below).
/// bald writes the same layout (no `.got` in the output) but prints
/// `CCM: 112 B`, and with `LENGTH = 108` fails: "section `.got' will not
/// fit in region `CCM' ... overflowed by 4 bytes".
/// Offending code: the MEMORY region cursor
/// (crates/bald-layout-script-regions/src/lib.rs `RegionChecks::place` /
/// `assigned`), which advances for an empty `.got` that the output later
/// drops (its 8-byte alignment pads the cursor from 0x6c to 0x70).
#[test]
fn lld_memory_regions_do_not_spend_space_on_an_empty_got() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble(
        "t",
        ".globl _start\n_start: mov %fs:0, %rax\nmov tv@tpoff(%rax), %eax\nret\n\
         .section .tdata,\"awT\",@progbits\n.globl tv\ntv: .long 1\n.section .tbss,\"awT\",@nobits\n.zero 4\n",
    );
    let script = "MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 64K\n\
                  RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 20K\n\
                  CCM (rw) : ORIGIN = 0x10000000, LENGTH = @SIZE@ }\n\
                  SECTIONS { .text : { *(.text*) } > FLASH\n\
                  .data : { *(.data*) } > RAM AT > FLASH\n\
                  .bss : { *(.bss*) *(COMMON) } > RAM\n\
                  .ccm (NOLOAD) : { . += 100; } > CCM }\n";
    case.write("big.ld", &script.replace("@SIZE@", "1M"));
    let usage = case.ok("ld.lld", &["-T", "big.ld", "-o", "a.out", "t.o", "--print-memory-usage"]);
    let ccm = usage.lines().find(|line| line.trim_start().starts_with("CCM:")).unwrap_or_default();
    assert!(ccm.contains(" 108 B"), "CCM usage should be 108 B:\n{usage}");
    case.write("exact.ld", &script.replace("@SIZE@", "108"));
    case.ok("ld.lld", &["-T", "exact.ld", "-o", "b.out", "t.o"]);
}

/// Severity: wrong-output (GNU `--print-memory-usage`, MEMORY overflow and
/// a stray output section).
/// Reference: GNU ld 2.42 creates no `.got.plt` content for a static link
/// whose only TLS access is local-exec (`tv@tpoff`): the x86-64 backend's
/// three reserved `.got.plt` words exist only when a PLT or GOT does. With
/// `.text`, `.tdata` and `.data` in a 4 KiB `RAM`, GNU prints `RAM: 20 B`.
/// Repro: `ld -T g.ld -o a.out t.o --print-memory-usage` (script below).
/// bald adds a 24-byte orphan `.got.plt` (and `_GLOBAL_OFFSET_TABLE_`) and
/// prints `RAM: 48 B`, so a region GNU fills exactly overflows.
/// Offending code: GNU-personality synthesis of `.got.plt` for TLS-only
/// static links (the GOT/PLT reservation, not the report itself).
#[test]
fn gnu_tls_only_static_link_spends_no_memory_on_got_plt() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.assemble(
        "t",
        ".globl _start\n_start: mov %fs:0, %rax\nmov tv@tpoff(%rax), %eax\nret\n\
         .section .tdata,\"awT\",@progbits\n.globl tv\ntv: .long 1\n",
    );
    case.write(
        "g.ld",
        "MEMORY { RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 4K }\n\
         SECTIONS { .text : { *(.text*) } > RAM\n.tdata : { *(.tdata*) } > RAM\n.data : { *(.data*) } > RAM\n\
         /DISCARD/ : { *(.note*) *(.comment) } }\n",
    );
    let usage = case.ok("ld", &["-T", "g.ld", "-o", "a.out", "t.o", "--print-memory-usage"]);
    let ram = usage.lines().find(|line| line.trim_start().starts_with("RAM:")).unwrap_or_default();
    assert!(ram.contains(" 20 B"), "RAM usage should be 20 B as in GNU ld:\n{usage}");
}
