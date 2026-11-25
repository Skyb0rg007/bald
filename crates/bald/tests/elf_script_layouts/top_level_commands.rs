#![cfg(target_os = "linux")]
use std::path::PathBuf;
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;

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

    fn write(&self, name: &str, text: &str) {
        let path = self.dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// Assemble `source` into `object`.
    fn assemble(&self, object: &str, source: &str) {
        let src = format!("{object}.s");
        self.write(&src, source);
        let out = Command::new("as").args([src.as_str(), "-o", object]).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn run(&self, linker: &str, args: &[&str]) -> Output {
        Command::new(self.dir.join(linker))
            .arg("--no-fork")
            .args(args)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap()
    }

    fn link(&self, linker: &str, args: &[&str]) {
        let out = self.run(linker, args);
        assert!(out.status.success(), "{linker} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn tool(&self, tool: &str, args: &[&str]) -> String {
        let out = Command::new(tool).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{tool} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// (name, address, size) of every section header of `file`.
    fn sections(&self, file: &str) -> Vec<(String, u64, u64)> {
        let text = self.tool("readelf", &["-SW", file]);
        text.lines()
            .filter_map(|line| {
                let rest = line.trim_start().strip_prefix('[')?;
                let rest = rest.split_once(']')?.1;
                let fields: Vec<&str> = rest.split_whitespace().collect();
                if fields.len() < 5 || fields[0] == "Name" || fields[0] == "NULL" {
                    return None;
                }
                let hex = |f: &str| u64::from_str_radix(f, 16).ok();
                Some((fields[0].to_string(), hex(fields[2])?, hex(fields[4])?))
            })
            .collect()
    }

    fn section(&self, file: &str, name: &str) -> Option<(u64, u64)> {
        self.sections(file).into_iter().find(|(n, ..)| n == name).map(|(_, addr, size)| (addr, size))
    }
}

const TEXT_AND_DATA: &str = ".globl _start\n.text\n_start: ret\n.data\n.byte 1\n";
const FULL: &str = "SECTIONS { .text 0x20000 : { *(.text) } .data : { *(.data) } }\n";

/// Rule (GNU ld 2.44): `-T`/`-dT` scripts are parsed while options are read,
/// a script named as an input file only when its file is opened, so a
/// positional `SECTIONS` always comes after the `-T` (or `-dT`, which takes
/// the built-in script's place) layout, wherever it sits on the command line.
/// ld.lld composes in command-line order instead, which bald applies to both
/// personalities ("Explicit and positional layouts compose in source order").
#[test]
fn gnu_positional_sections_follow_a_later_t_or_dt_script() {
    let case = Case::new();
    case.assemble("a.o", TEXT_AND_DATA);
    case.write("full.ld", FULL);
    case.write("mine.ld", "SECTIONS { .mine : { BYTE(1) } }\n");
    for args in [["a.o", "mine.ld", "-T", "full.ld"], ["a.o", "-dT", "full.ld", "mine.ld"]] {
        case.link("ld", &[&args[..], &["-o", "out"]].concat());
        assert_eq!(case.section("out", ".data"), Some((0x20001, 1)), "{args:?}");
        assert_eq!(case.section("out", ".mine"), Some((0x20002, 1)), "{args:?}: {:?}", case.sections("out"));
    }
}

/// Rule (GNU ld 2.44 x86-64 default script, separate-code): after the code
/// segment, `. = ALIGN(CONSTANT (MAXPAGESIZE))` starts the read-only segment
/// whether or not it holds anything, so `DATA_SEGMENT_ALIGN` sees a page
/// boundary and `.data` starts page-aligned (0x402000). A positional script
/// with a `SECTIONS` command does not change that.
#[test]
fn gnu_positional_sections_keep_page_aligned_data_without_rodata() {
    let case = Case::new();
    case.assemble("a.o", TEXT_AND_DATA);
    case.write("foo.ld", "SECTIONS { .foo : { *(.foo) } }\n");
    case.link("ld", &["a.o", "foo.ld", "-o", "out"]);
    assert_eq!(case.section("out", ".text"), Some((0x401000, 1)));
    assert_eq!(case.section("out", ".data"), Some((0x402000, 1)), "{:?}", case.sections("out"));
}

/// Rule (GNU ld 2.44): the default script's
/// `.bss : { ... . = ALIGN(. != 0 ? 64 / 8 : 1); }` with no `.bss` inputs is
/// dropped (the dot assignment reads `.`), as bald does without a positional
/// script and for the same `.bss` under `-T`.
#[test]
fn gnu_positional_text_redescription_keeps_no_empty_bss() {
    let case = Case::new();
    case.assemble("a.o", ".globl _start\n.text\n_start: ret\n.section .rodata,\"a\"\n.byte 1\n.data\n.byte 1\n");
    case.write("full.ld", FULL);
    case.link("ld", &["a.o", "full.ld", "-o", "out"]);
    assert_eq!(case.section("out", ".data"), Some((0x403001, 1)), "{:?}", case.sections("out"));
    assert_eq!(case.section("out", ".bss"), None, "{:?}", case.sections("out"));
}

/// Rule (GNU ld 2.42 and 2.44): the statements of a script read as an input
/// file live in that input's nested statement list, so `INSERT AFTER/BEFORE`
/// there never finds its anchor: "`.text' not found for insert" (also with
/// `-dT`, and for `.data`, `.bss`, `.rodata`). bald inserts into its default
/// layout and links.
#[test]
fn gnu_positional_insert_finds_no_anchor() {
    let case = Case::new();
    case.assemble("a.o", ".globl _start\n.text\n_start: ret\n.section .foo,\"a\"\n.byte 1\n");
    case.write("ins.ld", "SECTIONS { .foo : { *(.foo) } } INSERT AFTER .text;\n");
    let out = case.run("ld", &["a.o", "ins.ld", "-o", "out"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && stderr.contains("not found for insert"), "{stderr}");
}

/// Rule (GNU ld 2.44, x86-64 -shared): `/DISCARD/ : { *(.got.plt) }` is
/// "discarded output section: `.got.plt'" and `/DISCARD/ : { *(.dynsym) }`
/// is "could not find section .dynsym"; both fail the link. bald links: the
/// `.got.plt` case points the JUMP_SLOT relocation into `.plt` code
/// (DT_PLTGOT 0), the `.dynsym` case leaves relocations naming symbols of a
/// table that is not there (no DT_SYMTAB).
#[test]
fn gnu_discarding_got_plt_or_dynsym_fails() {
    let case = Case::new();
    case.assemble("d.o", ".globl f\n.text\nf: call g@PLT\n ret\n.data\n.quad f\n");
    for section in [".got.plt", ".dynsym"] {
        case.write("dg.ld", &format!("SECTIONS {{ /DISCARD/ : {{ *({section}) }} }}\n"));
        let out = case.run("ld", &["-shared", "d.o", "-T", "dg.ld", "-o", "out.so"]);
        assert!(!out.status.success(), "{section}: linked: {}", case.tool("readelf", &["-rW", "out.so"]));
    }
}

/// Rule (GNU ld 2.44): a name `EXTERN(name)` (or `-u name`) asks for and
/// nothing defines stays in the executable's `.symtab` as an undefined
/// symbol (`U missing`); bald keeps it for `-shared` but drops it from an
/// executable.
#[test]
fn gnu_unresolved_extern_stays_undefined_in_symtab() {
    let case = Case::new();
    case.assemble("a.o", ".globl _start\n.text\n_start: ret\n");
    case.write("ex.ld", "EXTERN(missing)\n");
    for args in [&["a.o", "ex.ld"][..], &["a.o", "-u", "missing"]] {
        case.link("ld", &[args, &["-o", "out"]].concat());
        let nm = case.tool("nm", &["out"]);
        assert!(nm.lines().any(|line| line.split_whitespace().eq(["U", "missing"])), "{args:?}: {nm}");
    }
}

/// Rule (ld.lld 23, ScriptParser::readInput/addFile): a script's `INPUT` and
/// `GROUP` open their files as they are parsed, so `-lname` searches only the
/// directories known at that point; a `SEARCH_DIR` later in the same script
/// does not help ("unable to find library -lf").
#[test]
fn lld_input_library_before_search_dir_is_not_found() {
    let case = Case::new();
    case.assemble("m.o", ".globl _start\n.text\n_start: call f\n");
    case.assemble("B/f.o", ".globl f\n.text\nf: ret\n");
    let out = Command::new("ar").args(["rcs", "B/libf.a", "B/f.o"]).current_dir(&case.dir).output().unwrap();
    assert!(out.status.success());
    for script in [&["s.ld"][..], &["-T", "s.ld"], &["-dT", "s.ld"]] {
        case.write("s.ld", "INPUT(-lf)\nSEARCH_DIR(B)\n");
        let args = [&["m.o"][..], script, &["-o", "out"]].concat();
        let out = case.run("ld.lld", &args);
        assert!(!out.status.success(), "{args:?}: linked with a later SEARCH_DIR");
        // Command-line -L paths are gathered before script parsing.
        case.link("ld.lld", &[&args[..], &["-LB"]].concat());
        case.write("s.ld", "SEARCH_DIR(B)\nINPUT(-lf)\n");
        case.link("ld.lld", &args);
    }
    // A later explicit script must not leak its directories into an earlier one.
    case.write("read.ld", "INPUT(-lf)\n");
    case.write("search.ld", "SEARCH_DIR(B)\n");
    let out = case.run("ld.lld", &["m.o", "-T", "read.ld", "-T", "search.ld", "-o", "out"]);
    assert!(!out.status.success(), "a later script supplied an earlier INPUT directory");
    case.link("ld.lld", &["m.o", "-T", "search.ld", "-T", "read.ld", "-o", "out"]);
    // Nested INPUT scripts mutate the same search path in actual parse order.
    for (dir, marker) in [("B", "winner_b"), ("C", "winner_c")] {
        let object = format!("{dir}/f.o");
        case.assemble(&object, &format!(".text\n.globl f,{marker}\nf: ret\n{marker}: ret\n"));
        let library = format!("{dir}/libf.a");
        assert!(Command::new("ar").args(["rcs", &library, &object]).current_dir(&case.dir).status().unwrap().success());
    }
    case.write("grand.ld", "SEARCH_DIR(B)\n");
    for script in [&["s.ld"][..], &["-T", "s.ld"]] {
        for (outer, child, success) in [
            ("INPUT(child.ld) INPUT(-lf)", "SEARCH_DIR(B)", true),
            ("INPUT(child.ld) SEARCH_DIR(B)", "INPUT(-lf)", false),
            ("INPUT(child.ld) SEARCH_DIR(C) INPUT(-lf)", "SEARCH_DIR(B)", true),
            ("INPUT(child.ld) INPUT(-lf)", "INPUT(grand.ld)", true),
        ] {
            case.write("s.ld", outer);
            case.write("child.ld", child);
            let args = [&["m.o"][..], script, &["-o", "out"]].concat();
            let out = case.run("ld.lld", &args);
            assert_eq!(
                out.status.success(),
                success,
                "{args:?}, {outer}, {child}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            if success {
                let nm = case.tool("nm", &["out"]);
                assert!(nm.contains(" winner_b") && !nm.contains(" winner_c"), "{nm}");
            }
        }
    }
}

/// Rule (ld.lld 23, ScriptParser::addFile): a script path `=/p` is opened as
/// `sysroot + "/" + "/p"`, so a library without DT_SONAME is recorded as
/// `<sysroot>//usr/lib/libsg.so` in DT_NEEDED.
#[test]
fn lld_sysroot_script_input_keeps_lld_separator() {
    let case = Case::new();
    case.assemble("m.o", ".globl _start\n.text\n_start: call g\n");
    case.assemble("g.o", ".globl g\n.text\ng: ret\n");
    case.write("sr/usr/lib/.keep", "");
    case.link("ld", &["-shared", "g.o", "-o", "sr/usr/lib/libsg.so"]);
    case.write("s.ld", "INPUT(=/usr/lib/libsg.so)\n");
    let sysroot = case.dir.join("sr");
    let sysroot = format!("--sysroot={}", sysroot.display());
    case.link("ld.lld", &[sysroot.as_str(), "m.o", "s.ld", "-o", "out"]);
    let dynamic = case.tool("readelf", &["-dW", "out"]);
    let expected = format!("[{}//usr/lib/libsg.so]", case.dir.join("sr").display());
    assert!(dynamic.contains(&expected), "{dynamic}");
}

/// Rule (GNU ld 2.42 and 2.44, `ldelf_place_orphan`/`lang_insert_orphan`):
/// orphans are placed in input order; a read-only orphan (`.foo`, `.rodata`)
/// that follows an `.eh_frame` orphan shares the read-only hold's insertion
/// cursor and goes after it, while a read-only orphan following a loaded note
/// (`.interp` hold, a different cursor) is inserted straight after `.text`,
/// ahead of the note.
#[test]
fn gnu_readonly_orphans_follow_ld_insertion_order() {
    let case = Case::new();
    case.write("o.ld", "SECTIONS { .text : { *(.text) } .bss : { *(.bss) } }\n");
    let eh = ".section .eh_frame,\"a\",@unwind\n.long 0\n";
    let foo = ".section .foo,\"a\"\n.byte 1\n";
    let rodata = ".section .rodata,\"a\"\n.byte 1\n";
    let note = ".section .note.x,\"a\",@note\n.long 4,0,1\n.asciz \"GNU\"\n";
    for (parts, expected) in [
        ([eh, foo], [".text", ".eh_frame", ".foo"]),
        ([eh, rodata], [".text", ".eh_frame", ".rodata"]),
        ([note, foo], [".text", ".foo", ".note.x"]),
        // What every CET-enabled gcc object looks like: a property-style note
        // ahead of the assembler-built `.eh_frame`.
        ([note, ".text\n.cfi_startproc\nnop\n.cfi_endproc\n"], [".text", ".eh_frame", ".note.x"]),
    ] {
        case.assemble("a.o", &format!(".globl _start\n.text\n_start: ret\n{}{}", parts[0], parts[1]));
        case.link("ld", &["a.o", "-T", "o.ld", "-o", "out"]);
        let mut sections: Vec<_> =
            case.sections("out").into_iter().filter(|(name, ..)| expected.contains(&name.as_str())).collect();
        sections.sort_by_key(|&(_, addr, _)| addr);
        let order: Vec<_> = sections.iter().map(|(name, ..)| name.as_str()).collect();
        assert_eq!(order, expected, "{:?}", case.sections("out"));
    }
}

/// Rule (GNU ld 2.44, lexsup.c): only `-Ttext`/`-Tdata`/`-Tbss` (and the
/// `-T*-segment` options) name segments for `SEGMENT_START`;
/// `--section-start=.data=ADDR` only places the section, so
/// `SEGMENT_START("data", 0x777)` stays 0x777.
#[test]
fn gnu_section_start_does_not_name_a_segment() {
    let case = Case::new();
    case.assemble("a.o", TEXT_AND_DATA);
    case.write(
        "ss.ld",
        "SECTIONS { .text : { *(.text) } .data : { *(.data) } s1 = SEGMENT_START(\"data\", 0x777); }\n",
    );
    case.link("ld", &["a.o", "-T", "ss.ld", "--section-start=.data=0x123000", "-o", "out"]);
    let nm = case.tool("nm", &["out"]);
    assert!(nm.lines().any(|line| line.starts_with("0000000000000777 ") && line.ends_with(" s1")), "{nm}");
    case.link("ld", &["a.o", "-T", "ss.ld", "-Tdata=0x123000", "-o", "out"]);
    let nm = case.tool("nm", &["out"]);
    assert!(nm.lines().any(|line| line.starts_with("0000000000123000 ") && line.ends_with(" s1")), "{nm}");
    for overrides in
        [["--section-start=.data=0x123000", "-Tdata=0x124000"], ["-Tdata=0x124000", "--section-start=.data=0x123000"]]
    {
        case.link("ld", &[&["a.o", "-T", "ss.ld"][..], &overrides, &["-o", "out"]].concat());
        let nm = case.tool("nm", &["out"]);
        assert!(
            nm.lines().any(|line| line.starts_with("0000000000124000 ") && line.ends_with(" s1")),
            "{overrides:?}: {nm}"
        );
    }
}

/// Rule (ld.lld 23, `demoteSymbolsAndComputeIsPreemptible`): a symbol whose
/// defining section a script discards is demoted to undefined and left out of
/// `.dynsym`.
#[test]
fn lld_discarded_definitions_are_not_exported() {
    let case = Case::new();
    case.assemble(
        "y.o",
        ".section .text.foo,\"ax\"\n.globl foo\nfoo: ret\n.section .data.d,\"aw\"\n.globl dd\ndd: .quad 1\n\
         .section .data.w,\"aw\"\n.weak ww\nww: .quad 1\n",
    );
    case.write(
        "yd.ld",
        "SECTIONS { /DISCARD/ : { *(.data.d) *(.data.w) } .text : { *(.text*) } .data : { *(.data*) } }\n",
    );
    case.link("ld.lld", &["-shared", "y.o", "-T", "yd.ld", "-o", "y.so"]);
    let dynsym = case.tool("readelf", &["--dyn-syms", "-W", "y.so"]);
    assert!(dynsym.contains(" foo"), "{dynsym}");
    assert!(!dynsym.contains(" dd") && !dynsym.contains(" ww"), "{dynsym}");
}

/// Rule (GNU ld 2.42 and 2.44): `NOCROSSREFS` sets `notice_all` only when its
/// script is parsed; a positional script is parsed when its file is opened, so
/// references from objects read before it were never recorded in the
/// cross-reference table and are not checked (`ld n.o nx.ld` links; `ld nx.ld
/// n.o`, `-T nx.ld`, `-dT nx.ld` fail; with `ld n.o nx.ld q.o` only q.o's
/// reference is reported).
#[test]
fn gnu_positional_nocrossrefs_skip_earlier_objects() {
    let case = Case::new();
    case.assemble(
        "n.o",
        ".section .ta,\"ax\"\n.globl _start\n_start: call fb\n.section .tb,\"ax\"\n.globl fb\nfb: ret\n",
    );
    case.write("nx.ld", "NOCROSSREFS(.ta .tb)\n");
    let out = case.run("ld", &["nx.ld", "n.o", "-o", "out"]);
    assert!(!out.status.success(), "a script before the object is enforced");
    case.link("ld", &["n.o", "nx.ld", "-o", "out"]);
    case.link("ld", &["-Map=map", "n.o", "nx.ld", "-o", "out"]);
    for args in [&["--cref", "n.o", "nx.ld"][..], &["n.o", "nx.ld", "--cref"]] {
        assert!(!case.run("ld", &[args, &["-o", "out"]].concat()).status.success(), "{args:?}");
    }
    case.link("ld", &["-r", "n.o", "nx.ld", "-o", "partial.o"]);
    for args in [&["-r", "nx.ld", "n.o"][..], &["n.o", "-T", "nx.ld"], &["n.o", "-dT", "nx.ld"]] {
        assert!(!case.run("ld", &[args, &["-o", "out"]].concat()).status.success(), "{args:?}");
    }
    case.assemble("q.o", ".section .ta,\"ax\"\n.globl later\nlater: call fb\n");
    let out = case.run("ld", &["n.o", "nx.ld", "q.o", "-o", "out"]);
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && error.contains("q.o") && !error.contains("n.o:"), "{error}");
    case.assemble("donor.o", ".globl extra\n.set extra, 1\n");
    case.link("ld", &["-R", "donor.o", "n.o", "nx.ld", "-o", "out"]);
    assert!(!case.run("ld", &["--cref", "-R", "donor.o", "n.o", "nx.ld", "-o", "out"]).status.success());
    assert!(!case.run("ld", &["-R", "donor.o", "nx.ld", "n.o", "-o", "out"]).status.success());

    // An archive's command-line position is insufficient: a group can
    // extract one of its members after the positional script was opened.
    case.assemble("entry.o", ".text\n.globl _start\n_start: call later\n");
    case.assemble(
        "a.o",
        ".section .ta,\"ax\"\n.globl later\nlater: call fb\n.section .tb,\"ax\"\n.globl fb\nfb: ret\n",
    );
    case.tool("ar", &["rcs", "liba.a", "a.o"]);
    case.link("ld", &["--start-group", "entry.o", "liba.a", "nx.ld", "--end-group", "-o", "out"]);
    let out = case.run("ld", &["--start-group", "liba.a", "nx.ld", "entry.o", "--end-group", "-o", "out"]);
    assert!(!out.status.success(), "a member extracted after the script is checked");
}

/// Positional NOCROSSREFS starts when an object is actually read, including
/// archive members selected by a later group rescan.
#[test]
fn gnu_positional_nocrossrefs_use_archive_extraction_frontiers() {
    let case = Case::new();
    case.assemble("m.o", ".text\n.globl _start\n_start: call fa\n");
    case.assemble("a.o", ".section .ta,\"ax\"\n.globl fa\nfa: call fb\n.section .tb,\"ax\"\n.globl fb\nfb: ret\n");
    case.tool("ar", &["rcs", "liba.a", "a.o"]);
    case.write("nx.ld", "NOCROSSREFS(.ta .tb)\n");
    case.link("ld", &["m.o", "liba.a", "nx.ld", "-o", "early"]);
    let out = case.run("ld", &["--start-group", "liba.a", "nx.ld", "m.o", "--end-group", "-o", "late"]);
    assert!(!out.status.success(), "a member extracted after the script is checked");
    assert!(String::from_utf8_lossy(&out.stderr).contains("NOCROSSREFS"), "{out:?}");
    // GNU's first directive activates observation for every later group too.
    case.write("unused.ld", "NOCROSSREFS(.unused1 .unused2)\n");
    let out = case.run("ld", &["unused.ld", "m.o", "a.o", "nx.ld", "-o", "later-group"]);
    assert!(!out.status.success(), "a later group checks objects observed since the first directive");
    assert!(String::from_utf8_lossy(&out.stderr).contains("NOCROSSREFS"), "{out:?}");
}

/// Rule (ld.lld 23, ScriptParser::readTarget): `TARGET(binary)` sets the
/// driver's `formatBinary` flag, which governs every file added afterwards,
/// command-line inputs included (as `-b binary` / `--format=binary` would),
/// until a `TARGET(elf...)` clears it. `ld.lld m.o f.o t.ld blob` and
/// `ld.lld m.o f.o -T t.ld blob` (t.ld = `TARGET(binary)`) link `blob` as raw
/// data (`_binary_blob_start`); bald, run as ld.lld, applies the target only
/// to the script's own `INPUT`s and fails reading `blob` as a linker script.
/// (GNU mode already switches later inputs after a positional script.)
#[test]
fn lld_target_binary_applies_to_later_inputs() {
    let case = Case::new();
    case.assemble("m.o", ".globl _start\n.text\n_start: ret\n");
    case.write("blob", "hello\n");
    case.write("t.ld", "TARGET(binary)\n");
    for args in [&["m.o", "t.ld", "blob"][..], &["m.o", "-T", "t.ld", "blob"]] {
        case.link("ld.lld", &[args, &["-o", "out"]].concat());
        let nm = case.tool("nm", &["out"]);
        assert!(nm.contains(" _binary_blob_start"), "{args:?}: {nm}");
    }
}

/// Rule (GNU ld 2.44 and ld.lld 23): scripts compose before their `PHDRS` are
/// checked, so `PHDRS { text PT_LOAD; }` in one `-T` script (or a positional
/// one) and `SECTIONS { .text : { *(.text) } :text ... }` in another link in
/// either order. GNU only refuses a link with no SECTIONS at all ("no sections
/// assigned to phdrs").
#[test]
fn phdrs_and_sections_may_come_from_separate_scripts() {
    let case = Case::new();
    case.assemble("a.o", ".globl _start\n.text\n_start: ret\n");
    case.write("s.ld", "SECTIONS { .text : { *(.text) } :text }\n");
    case.write("p.ld", "PHDRS { text PT_LOAD; }\n");
    for linker in ["ld", "ld.lld"] {
        for args in [
            &["a.o", "-T", "s.ld", "-T", "p.ld"][..],
            &["a.o", "-T", "p.ld", "-T", "s.ld"],
            &["a.o", "p.ld", "s.ld"],
            &["a.o", "s.ld", "p.ld"],
            &["a.o", "-T", "s.ld", "p.ld"],
            &["a.o", "-T", "p.ld", "s.ld"],
        ] {
            case.link(linker, &[args, &["-o", "out"]].concat());
            let loads = case.tool("readelf", &["-lW", "out"]);
            assert_eq!(loads.lines().filter(|line| line.trim_start().starts_with("LOAD")).count(), 1, "{loads}");
        }
    }
    for args in [&["a.o", "p.ld"][..], &["a.o", "-T", "p.ld"], &["-r", "a.o", "-T", "p.ld"]] {
        let out = case.run("ld", &[args, &["-o", "out"]].concat());
        assert!(!out.status.success(), "PHDRS alone must be rejected: {args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("no sections assigned to phdrs"));
    }
}

/// Rule (GNU ld 2.44): a positional `SECTIONS` description whose name the
/// default script already has (`.text : { *(.mytext) }`) is a second output
/// section of that name, laid out where the positional statements stand: after
/// the whole default script, at its final location counter (here 0x405008, past
/// `.bss` and the `.lrodata`/`.ldata` page steps), with a PT_LOAD of its own.
#[test]
fn gnu_positional_redescribed_name_follows_the_default_script() {
    let case = Case::new();
    case.assemble(
        "a.o",
        ".globl _start\n.text\n_start: ret\n.section .mytext,\"ax\"\n.globl my\nmy: nop\n\
         .section .myro,\"a\"\n.byte 1\n.data\n.byte 2\n",
    );
    case.write("p.ld", "SECTIONS { .text : { *(.mytext) } }\n");
    case.link("ld", &["a.o", "p.ld", "-o", "out"]);
    let texts: Vec<_> = case.sections("out").into_iter().filter(|(name, ..)| name == ".text").collect();
    assert_eq!(texts.len(), 2, "{:?}", case.sections("out"));
    assert_eq!((texts[1].1, texts[1].2), (0x405008, 1), "{:?}", case.sections("out"));
}

/// Rule (GNU ld 2.42 and 2.44): a script that `INPUT`/`GROUP` names is read in
/// its parent's nested statement list, where output section statements are not
/// accepted: `INPUT(sub.ld)` with sub.ld = `SECTIONS { .other : { *(.mytext) }
/// }` fails "sub.ld: file not recognized: file format not recognized", from a
/// `-T` script and from a positional one alike (a nested script of assignments
/// or `INPUT`s is fine).
#[test]
fn gnu_nested_script_rejects_output_sections() {
    let case = Case::new();
    case.assemble("a.o", ".globl _start\n.text\n_start: ret\n.section .mytext,\"ax\"\nnop\n");
    case.write("sub.ld", "SECTIONS { .other : { *(.mytext) } }\n");
    case.write("main.ld", "INPUT(sub.ld)\n");
    case.write("main2.ld", "INPUT(sub.ld)\nSECTIONS { .text 0x10000 : { *(.text) } }\n");
    for args in [&["a.o", "main.ld"][..], &["a.o", "-T", "main2.ld"]] {
        let out = case.run("ld", &[args, &["-o", "out"]].concat());
        assert!(!out.status.success(), "{args:?}: linked: {:?}", case.sections("out"));
    }
    case.write("sub.ld", "x_sym = 1;\n");
    case.link("ld", &["a.o", "main.ld", "-o", "out"]);
}

/// Rule (GNU ld 2.44, `ldelf_place_orphan`): with a script `SECTIONS { . =
/// 0x400000 + SIZEOF_HEADERS; .interp : {...} .text : {...} .data : {...} }`,
/// the linker-made read-only dynamic sections are orphans placed after the last
/// read-only data statement, `.interp`, and the relocation orphan after `.plt`:
/// `.interp .dynsym .dynstr .gnu.hash .text .plt .rela.dyn` (PIE, non-PIE and
/// `-shared` alike).
#[test]
fn gnu_dynamic_orphans_follow_interp_description() {
    let case = Case::new();
    case.assemble("g.o", ".globl g\n.text\ng: ret\n");
    case.link("ld", &["-shared", "g.o", "-o", "libg.so"]);
    case.assemble("a.o", ".globl f\n.text\nf: call g@PLT\n ret\n.data\n.quad f\n");
    case.write(
        "t.ld",
        "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .interp : { *(.interp) } .text : { *(.text) } .data : { *(.data) } }\n",
    );
    let expected = [".dynsym", ".dynstr", ".gnu.hash", ".text", ".plt", ".rela.dyn", ".data"];
    for mode in [&["-dynamic-linker", "/x"][..], &["-shared"]] {
        let args = [mode, &["--hash-style=gnu", "-e", "f", "a.o", "libg.so", "-T", "t.ld", "-o", "out"]].concat();
        case.link("ld", &args);
        let order: Vec<String> = case
            .sections("out")
            .into_iter()
            .map(|(name, ..)| name)
            .filter(|name| expected.contains(&name.as_str()))
            .collect();
        assert_eq!(order, expected, "{mode:?}: {:?}", case.sections("out"));
    }
}

#[test]
fn lld_input_replay_preserves_symbol_and_output_history() {
    let case = Case::new();
    case.assemble("a.o", ".globl _start\n.text\n_start: ret\n");
    case.write("search.ld", "SEARCH_DIR(unused)\n");
    case.write("first.ld", "x = 0x1234;\n");
    case.write("second.ld", "x = 0x7777;\n");
    case.write(
        "main.ld",
        "x = 1; a = x; INPUT(first.ld) b = x; INPUT(second.ld) c = x; OUTPUT(history.out) SECTIONS { . = 0x10000; .text : { *(.text) } }\n",
    );
    case.link("ld.lld", &["a.o", "-T", "search.ld", "-T", "main.ld", "--defsym=x=0x5678"]);
    let symbols = case.tool("nm", &["-P", "history.out"]);
    for (name, value) in [("a", "1"), ("b", "1234"), ("c", "7777"), ("x", "5678")] {
        assert!(symbols.lines().any(|line| line.split_whitespace().eq([name, "A", value])), "{name}: {symbols}");
    }
}
