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
        std::fs::write(self.dir.join(name), text).unwrap();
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

    /// The relocation type names of every dynamic relocation in `file`, in
    /// table order.
    fn reloc_types(&self, file: &str) -> Vec<String> {
        self.tool("readelf", &["-rW", file])
            .lines()
            .filter_map(|line| line.split_whitespace().nth(2).filter(|t| t.starts_with("R_")).map(str::to_string))
            .collect()
    }

    /// `readelf -lW` "Section to Segment mapping" rows: the section names of
    /// each program header in order.
    fn segment_sections(&self, file: &str) -> Vec<Vec<String>> {
        let text = self.tool("readelf", &["-lW", file]);
        let Some((_, mapping)) = text.split_once("Segment Sections...") else {
            return Vec::new();
        };
        mapping
            .lines()
            .skip(1)
            .map_while(|line| {
                let mut fields = line.split_whitespace();
                fields.next()?.parse::<u32>().ok()?;
                Some(fields.map(str::to_string).collect())
            })
            .collect()
    }

    /// The type names of the program headers of `file`, in order.
    fn segment_types(&self, file: &str) -> Vec<String> {
        let text = self.tool("readelf", &["-lW", file]);
        text.lines()
            .skip_while(|line| !line.trim_start().starts_with("Type"))
            .skip(1)
            .take_while(|line| !line.trim().is_empty())
            .filter_map(|line| line.split_whitespace().next().map(str::to_string))
            .filter(|t| !t.starts_with('['))
            .collect()
    }
}

fn library(case: &Case) {
    case.assemble(
        "lib.o",
        ".globl puts\n.type puts,@function\n.text\nputs: ret\n.globl ext\n.type ext,@object\n.size ext,8\n.data\next: .quad 0\n",
    );
    case.link("ld", &["-shared", "lib.o", "-o", "libq.so"]);
}

/// Rule (GNU ld 2.44): `/DISCARD/ : { *(.rela.plt) }` in a `-pie` link
/// with a local IFUNC called through the PLT links (the JUMP_SLOT and
/// IRELATIVE records go with the discarded section; the output only fails
/// later at load time, "unexpected PLT reloc type").
#[test]
fn gnu_discarded_rela_plt_with_ifunc_does_not_panic() {
    let case = Case::new();
    library(&case);
    case.assemble(
        "r.o",
        ".text\n.type res,@function\nres: lea res(%rip),%rax\n ret\n.globl ifn\n.type ifn,@gnu_indirect_function\n.set ifn,res\n.globl main\nmain: call ifn\n call puts@PLT\n mov ext@GOTPCREL(%rip),%rax\n ret\n",
    );
    case.write(
        "t.ld",
        "SECTIONS { . = SIZEOF_HEADERS; /DISCARD/ : { *(.rela.plt) } .rela.dyn : { *(.rela.got) } .text : { *(.text) } }\n",
    );
    let out = case.run("ld", &["-pie", "r.o", "./libq.so", "-T", "t.ld", "-e", "main", "-o", "out"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "bald panicked: {stderr}");
    assert!(out.status.success(), "GNU ld links this script: {stderr}");
}

/// Rule (ld.lld 23): `VersionTableSection::isNeeded` keeps `.gnu.version`
/// only while a `.gnu.version_d` exists or `.gnu.version_r` is live, so
/// `/DISCARD/ : { *(.gnu.version_r) }` drops `.gnu.version` and DT_VERSYM
/// too and the output is unversioned (and runs).
#[test]
fn lld_discarded_verneed_drops_versym() {
    let case = Case::new();
    case.assemble("v.o", ".globl puts\n.type puts,@function\n.text\nputs: ret\n");
    case.write("v.map", "V1 { global: puts; local: *; };\n");
    case.link("ld.lld", &["-shared", "v.o", "--version-script", "v.map", "-o", "libv.so"]);
    case.assemble("m.o", ".text\n.globl _start\n_start: call puts@PLT\n ret\n");
    case.write("t.ld", "SECTIONS { /DISCARD/ : { *(.gnu.version_r) } }\n");
    case.link("ld.lld", &["-pie", "m.o", "./libv.so", "-T", "t.ld", "-o", "out"]);
    let sections = case.tool("readelf", &["-SW", "out"]);
    let dynamic = case.tool("readelf", &["-dW", "out"]);
    assert!(!sections.contains(".gnu.version"), "LLD drops .gnu.version with its VERNEED:\n{sections}");
    assert!(!dynamic.contains("VERSYM"), "LLD writes no DT_VERSYM:\n{dynamic}");
}

/// Rule (GNU ld 2.44): BFD's dynamic relocations come in per-section inputs
/// (`.rela.init_array`, `.rela.foo`, `.rela.got`, ...); those no script
/// pattern names are orphans placed in `.rela.dyn`. No input is named
/// `.rela.dyn`, so `/DISCARD/ : { *(.rela.dyn) }` matches nothing and every
/// RELATIVE record survives.
#[test]
fn gnu_discarding_rela_dyn_name_keeps_orphan_relocation_pieces() {
    let case = Case::new();
    case.assemble(
        "ra.o",
        ".text\n.globl main\nmain: ret\n.section .init_array,\"aw\"\n.quad main\n.section .data.x,\"aw\"\n.quad main\n.section .foo,\"aw\"\n.quad main\n",
    );
    case.write(
        "t.ld",
        "SECTIONS { . = SIZEOF_HEADERS; /DISCARD/ : { *(.rela.dyn) } .rela.dyn : { *(.rela.data*) } .text : { *(.text) } .init_array : { *(.init_array) } .data : { *(.data*) } .foo : { *(.foo) } }\n",
    );
    case.link("ld", &["-pie", "ra.o", "-T", "t.ld", "-e", "main", "-o", "out"]);
    let relative = case.reloc_types("out").iter().filter(|t| *t == "R_X86_64_RELATIVE").count();
    assert_eq!(relative, 3, "GNU keeps the .init_array, .data.x and .foo RELATIVE records");
}

/// Rule (GNU ld 2.44): `bfd_elf_final_link` looks up the output section of each
/// DT_HASH/DT_GNU_HASH/DT_VERSYM/DT_VERDEF/DT_VERNEED entry and fails "could
/// not find section .gnu.hash" (and `.hash`, `.gnu.version`, `.gnu.version_d`,
/// `.gnu.version_r`) when a script discarded it.
#[test]
fn gnu_discarding_hash_or_version_tables_fails() {
    let case = Case::new();
    case.assemble("v.o", ".globl f\n.type f,@function\n.text\nf: ret\n");
    case.write("v.map", "V1 { global: f; local: *; };\n");
    for section in [".gnu.hash", ".hash", ".gnu.version", ".gnu.version_d"] {
        case.write("d.ld", &format!("SECTIONS {{ . = SIZEOF_HEADERS; /DISCARD/ : {{ *({section}) }} }}\n"));
        let out = case.run(
            "ld",
            &["-shared", "v.o", "--version-script", "v.map", "--hash-style=both", "-T", "d.ld", "-o", "out.so"],
        );
        assert!(!out.status.success(), "{section}: GNU fails \"could not find section {section}\"; bald linked");
    }
    // Uncreated version/hash tables have no dynamic tag to resolve.
    for section in [".hash", ".gnu.version", ".gnu.version_d", ".gnu.version_r"] {
        case.write("d.ld", &format!("SECTIONS {{ /DISCARD/ : {{ *({section}) }} }}\n"));
        case.link("ld", &["-shared", "v.o", "--hash-style=gnu", "-T", "d.ld", "-o", "out.so"]);
    }
    // Hash and symbol-table tags disappear with dynstr. Version tags
    // remain needed, and dropping .dynamic itself does not suppress checks.
    for section in [".dynsym", ".gnu.hash", ".hash"] {
        case.write("d.ld", &format!("SECTIONS {{ /DISCARD/ : {{ *(.dynstr {section}) }} }}\n"));
        case.link("ld", &["-shared", "v.o", "--hash-style=both", "-T", "d.ld", "-o", "out.so"]);
    }
    for (section, companion) in
        [(".gnu.hash", ".dynamic"), (".hash", ".dynamic"), (".gnu.version", ".dynstr"), (".gnu.version_d", ".dynstr")]
    {
        case.write("d.ld", &format!("SECTIONS {{ /DISCARD/ : {{ *({companion} {section}) }} }}\n"));
        let out = case.run(
            "ld",
            &["-shared", "v.o", "--version-script", "v.map", "--hash-style=both", "-T", "d.ld", "-o", "out.so"],
        );
        assert!(!out.status.success(), "{section} is still needed after discarding {companion}");
    }
    case.link("ld", &["-shared", "v.o", "--version-script", "v.map", "-o", "libv.so"]);
    case.assemble("m.o", ".globl _start\n.text\n_start: call f@PLT\n ret\n");
    case.write("d.ld", "SECTIONS { /DISCARD/ : { *(.gnu.version_r) } }\n");
    let out = case.run("ld", &["-pie", "m.o", "./libv.so", "-T", "d.ld", "-o", "out"]);
    assert!(!out.status.success(), "a referenced library version requires VERNEED");
}

/// Rule (ld.lld 23): `OutputSection::commitSection` refuses a synthetic
/// section whose type cannot merge into PROGBITS (`.dynsym`, `.dynstr`,
/// `.gnu.hash`, `.hash`, `.gnu.version`, `.rela.dyn`, `.dynamic`) placed in
/// an output section that already holds PROGBITS inputs: "section type
/// mismatch for .dynsym".
#[test]
fn lld_linker_made_section_type_mismatch_is_an_error() {
    let case = Case::new();
    case.assemble("tm.o", ".text\n.globl f\nf: ret\n.section .rodata,\"a\"\n.byte 1\n");
    for section in [".dynsym", ".gnu.hash", ".dynamic"] {
        case.write("t.ld", &format!("SECTIONS {{ . = SIZEOF_HEADERS; .rodata : {{ *(.rodata) *({section}) }} }}\n"));
        let out = case.run("ld.lld", &["-shared", "tm.o", "-T", "t.ld", "-o", "out.so"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("section type mismatch"),
            "{section}: LLD fails \"section type mismatch for {section}\"; bald: {stderr}"
        );
    }
}

/// Rule (GNU ld 2.44 and 2.42): `lang_insert_orphan` gives an orphan its
/// placement anchor's `:phdr` list (`after->phdrs`), which is empty when
/// the anchor has none; `lang_record_phdrs` then gives it, and every later
/// section without a list, the last list seen. So with `.note.bar :hdr
/// :note`, an orphan `.note.foo` and `.text` without `:phdr`, both the
/// orphan and `.text` are in PT_NOTE.
#[test]
fn gnu_orphan_note_keeps_phdr_inheritance_for_following_sections() {
    let case = Case::new();
    case.assemble(
        "n.o",
        ".section .note.foo,\"a\",@note\n.balign 4\n.long 4,4,1\n.asciz \"FOO\"\n.long 0\n.section .note.bar,\"a\",@note\n.balign 4\n.long 4,4,2\n.asciz \"BAR\"\n.long 0\n.text\n.globl _start\n_start: ret\n",
    );
    case.write(
        "n.ld",
        "PHDRS { hdr PT_LOAD FILEHDR PHDRS; note PT_NOTE; }\nSECTIONS { . = SIZEOF_HEADERS; .note.bar : { *(.note.bar) } :hdr :note .text : { *(.text) } .data : { *(.data) } }\n",
    );
    case.link("ld", &["n.o", "-T", "n.ld", "-o", "out"]);
    let types = case.segment_types("out");
    let note = types.iter().position(|t| t == "NOTE").expect("PT_NOTE");
    let members = &case.segment_sections("out")[note];
    assert_eq!(members, &[".note.bar", ".note.foo", ".text"], "GNU's PT_NOTE members");
}

/// Rule (GNU ld 2.44, `-z combreloc`, the default): `elf_link_sort_relocs`
/// sorts every input of the output `.rela.dyn` together — RELATIVE records
/// first — and DT_RELACOUNT counts them, whatever order the script's
/// `.rela.dyn` patterns pick the inputs in.
#[test]
fn gnu_script_selected_dynamic_relocations_are_sorted_together() {
    let case = Case::new();
    library(&case);
    case.assemble(
        "g.o",
        ".text\n.globl _start\n_start: mov ext@GOTPCREL(%rip),%rax\n ret\n.section .data.a,\"aw\"\n.quad _start\n.section .init_array,\"aw\"\n.quad _start\n",
    );
    case.write(
        "tg.ld",
        "SECTIONS { . = SIZEOF_HEADERS; .dynsym : { *(.dynsym) } .dynstr : { *(.dynstr) } .rela.dyn : { *(.rela.data .rela.data.*) *(.rela.got) } .text : { *(.text) } . = ALIGN(4096); .init_array : { *(.init_array) } .dynamic : { *(.dynamic) } .got : { *(.got) } .data : { *(.data*) } }\n",
    );
    case.link("ld", &["-pie", "g.o", "./libq.so", "-T", "tg.ld", "-o", "out"]);
    assert_eq!(case.reloc_types("out"), ["R_X86_64_RELATIVE", "R_X86_64_RELATIVE", "R_X86_64_GLOB_DAT"]);
    let dynamic = case.tool("readelf", &["-dW", "out"]);
    let count =
        dynamic.lines().find(|line| line.contains("(RELACOUNT)")).and_then(|line| line.split_whitespace().last());
    assert_eq!(count, Some("2"), "GNU's DT_RELACOUNT:\n{dynamic}");
}

/// `(name, address, size)` of each section header of `file`.
fn sections(case: &Case, file: &str) -> Vec<(String, u64, u64)> {
    case.tool("readelf", &["-SW", file])
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?.split_once(']')?.1;
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if fields.len() < 5 || fields[0] == "Name" || fields[0] == "NULL" {
                return None;
            }
            let hex = |f: &str| u64::from_str_radix(f, 16).ok();
            Some((fields[0].to_string(), hex(fields[2])?, hex(fields[4])?))
        })
        .collect()
}

fn section(case: &Case, file: &str, name: &str) -> (u64, u64) {
    sections(case, file).into_iter().find(|(n, ..)| n == name).map(|(_, a, s)| (a, s)).expect(name)
}

/// `(p_vaddr, p_memsz)` of the first program header of type `kind`.
fn segment(case: &Case, file: &str, kind: &str) -> Option<(u64, u64)> {
    case.tool("readelf", &["-lW", file]).lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() != Some(&kind) {
            return None;
        }
        let hex = |f: &str| u64::from_str_radix(f.trim_start_matches("0x"), 16).ok();
        Some((hex(fields[2])?, hex(fields[5])?))
    })
}

/// Rule (ld.lld 23): with `DATA_SEGMENT_RELRO_END`, LLD's `.relro_padding`
/// (a RELRO NOBITS section) runs from the last RELRO section to the page `.`
/// moved to. Under PHDRS it is an orphan that inherits the previous
/// section's `:data :relro`, so PT_GNU_RELRO ends on the page boundary.
#[test]
fn lld_phdrs_relro_extends_over_relro_padding() {
    let case = Case::new();
    library(&case);
    case.assemble(
        "h.o",
        ".text\n.globl f\nf: mov ext@GOTPCREL(%rip),%rax\n ret\n.section .data.rel.ro,\"aw\"\n.quad f\n.data\n.quad 1\n",
    );
    case.write(
        "h2.ld",
        "PHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD; dyn PT_DYNAMIC; relro PT_GNU_RELRO; }\nSECTIONS {\n  . = SIZEOF_HEADERS;\n  .dynsym : { *(.dynsym) } :text\n  .dynstr : { *(.dynstr) } .hash : { *(.hash) } .gnu.hash : { *(.gnu.hash) } .rela.dyn : { *(.rela.dyn) }\n  .text : { *(.text) }\n  . = DATA_SEGMENT_ALIGN(0x1000, 0x1000);\n  .data.rel.ro : { *(.data.rel.ro) } :data :relro\n  .dynamic : { *(.dynamic) } :data :relro :dyn\n  .got : { *(.got) } :data :relro\n  . = DATA_SEGMENT_RELRO_END(0, .);\n  .data : { *(.data) } :data\n  . = DATA_SEGMENT_END(.);\n}\n",
    );
    case.link("ld.lld", &["-shared", "h.o", "./libq.so", "-T", "h2.ld", "-o", "h.so"]);
    let (data, _) = section(&case, "h.so", ".data");
    let (start, size) = segment(&case, "h.so", "GNU_RELRO").expect("PT_GNU_RELRO");
    assert_eq!(start + size, data, "LLD's PT_GNU_RELRO ends at the page `.data` starts on ({data:#x})");
}

/// Rule (ld.lld 23): an output with STT_TLS symbols needs a PT_TLS segment
/// holding the TLS sections; a PHDRS `PT_TLS` that no section is assigned to
/// does not count: "tl.o has an STT_TLS symbol but doesn't have a PT_TLS
/// segment".
#[test]
fn lld_empty_declared_pt_tls_with_tls_symbols_fails() {
    let case = Case::new();
    case.assemble(
        "tl.o",
        ".text\n.globl _start\n_start: mov %fs:tv@tpoff,%eax\n ret\n.section .tdata,\"awT\",@progbits\n.globl tv\ntv: .long 7\n",
    );
    case.write(
        "tl.ld",
        "PHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD; tls PT_TLS; }\nSECTIONS { . = SIZEOF_HEADERS; .text : { *(.text) } :text . = ALIGN(0x1000); .tdata : { *(.tdata) } :data }\n",
    );
    let out = case.run("ld.lld", &["tl.o", "-T", "tl.ld", "-o", "out"]);
    assert!(
        !out.status.success(),
        "LLD fails \"has an STT_TLS symbol but doesn't have a PT_TLS segment\"; bald wrote PT_TLS {:?}",
        segment(&case, "out", "TLS")
    );
}

/// Rule (GNU ld 2.44): `INSERT BEFORE X` inserts after the output section
/// statement preceding X (`process_insert_statements`), ahead of the first `.`
/// assignment there (`insert_os_after`). In the built-in `-pie` script
/// `.got.plt` follows `.got` and `. = DATA_SEGMENT_RELRO_END (...)`, so
/// `SECTIONS { .foo : { *(.foo) } } INSERT BEFORE .got.plt;` puts `.foo` ahead
/// of the RELRO end: `.foo` 0x2fe0, `.got.plt` 0x2fe8, PT_GNU_RELRO
/// 0x2ec0..0x3000 covering `.foo`.
#[test]
fn gnu_insert_before_got_plt_precedes_builtin_relro_end() {
    let case = Case::new();
    library(&case);
    case.assemble("j.o", ".text\n.globl main\nmain: call puts@PLT\n ret\n.section .foo,\"aw\"\n.long 3\n");
    case.write("j.ld", "SECTIONS { .foo : { *(.foo) } } INSERT BEFORE .got.plt;\n");
    case.link("ld", &["-pie", "j.o", "./libq.so", "-T", "j.ld", "-e", "main", "-o", "out"]);
    let (foo, foo_size) = section(&case, "out", ".foo");
    let (got_plt, _) = section(&case, "out", ".got.plt");
    let (start, size) = segment(&case, "out", "GNU_RELRO").expect("PT_GNU_RELRO");
    assert_eq!(foo + foo_size + 4, got_plt, "GNU: .foo directly ahead of .got.plt (8-aligned)");
    assert!(start <= foo && foo + foo_size <= start + size, "GNU's PT_GNU_RELRO covers .foo");
}

/// Rule (ld.lld 23, `LinkerScript::processInsertCommands`): an INSERT's
/// commands go immediately after (AFTER) or immediately before (BEFORE)
/// the named output section command; assignments next to it stay where
/// they are. GNU's `insert_os_after` rule (after the previous section,
/// past symbol assignments, ahead of a `.` assignment) is BFD's alone.
#[test]
fn lld_insert_goes_next_to_the_named_section() {
    let case = Case::new();
    case.assemble(
        "ib.o",
        ".text\n.globl _start\n_start: ret\n.section .a,\"a\"\n.byte 1\n.section .b,\"a\"\n.byte 2\n.section .c,\"a\"\n.byte 3\n",
    );
    case.write(
        "m.ld",
        "SECTIONS { .text 0x1000 : { *(.text) } .a : { *(.a) } a_end = .; . = . + 0x100; .b : { *(.b) } }\n",
    );
    case.write("after.ld", "SECTIONS { .c : { *(.c) } } INSERT AFTER .a;\n");
    case.write("before.ld", "SECTIONS { .c : { *(.c) } } INSERT BEFORE .b;\n");
    case.link("ld.lld", &["ib.o", "-T", "m.ld", "-T", "after.ld", "-o", "after"]);
    let symbols = case.tool("nm", &["after"]);
    let a_end = symbols.lines().find(|line| line.ends_with(" a_end")).expect("a_end");
    assert!(a_end.starts_with("0000000000001003"), "LLD: a_end follows the inserted .c: {a_end}");
    case.link("ld.lld", &["ib.o", "-T", "m.ld", "-T", "before.ld", "-o", "before"]);
    assert_eq!(section(&case, "before", ".c").0, 0x1102, "LLD: .c directly ahead of .b, after the gap");
}

/// `__start_SEC`/`__stop_SEC` are defined only for an output section
/// named `SEC`. When a script folds the `foo` inputs into `.data`, nothing
/// defines `__start_foo`: ld.lld 23 `-shared` leaves it undefined (UND in
/// `.dynsym`, GLOB_DAT against it); GNU ld 2.44 fails "undefined reference
/// to `__start_foo'" (AArch64; the x86-64 back end asserts and crashes on
/// the same input). Both reject the executable link, as bald does.
#[test]
fn start_symbol_of_a_renamed_output_is_not_defined_in_shared() {
    let case = Case::new();
    case.assemble(
        "ss.o",
        ".text\n.globl f\nf: mov __start_foo@GOTPCREL(%rip),%rax\n ret\n.section foo,\"aw\"\n.quad 1\n",
    );
    case.write(
        "ss.ld",
        "SECTIONS { . = SIZEOF_HEADERS; .text : { *(.text) } .data : { *(.data) *(foo) } .dynamic : { *(.dynamic) } .got : { *(.got) } }\n",
    );
    case.link("ld.lld", &["-shared", "ss.o", "-T", "ss.ld", "-o", "lld.so"]);
    let symbols = case.tool("readelf", &["--dyn-syms", "-W", "lld.so"]);
    let start = symbols.lines().find(|line| line.ends_with(" __start_foo")).unwrap_or_default();
    assert!(start.contains(" UND "), "LLD leaves __start_foo undefined: {start:?}");
    let out = case.run("ld", &["-shared", "ss.o", "-T", "ss.ld", "-o", "gnu.so"]);
    assert!(!out.status.success(), "GNU fails \"undefined reference to `__start_foo'\"");
}

/// Rule (ld.lld 23, `OutputSection::commitSection`): sections of different
/// types that can merge into PROGBITS (SHT_NOTE among them) make a PROGBITS
/// output section, and only SHT_NOTE outputs get a PT_NOTE.
#[test]
fn lld_build_id_merged_with_progbits_makes_progbits() {
    let case = Case::new();
    case.assemble("tm.o", ".text\n.globl f\nf: ret\n.section .rodata,\"a\"\n.byte 1\n");
    case.write(
        "t.ld",
        "SECTIONS { . = SIZEOF_HEADERS; .rodata : { *(.note.gnu.build-id) *(.rodata) } .text : { *(.text) } .dynamic : { *(.dynamic) } }\n",
    );
    case.link("ld.lld", &["-shared", "--build-id=sha1", "tm.o", "-T", "t.ld", "-o", "b.so"]);
    let headers = case.tool("readelf", &["-SW", "b.so"]);
    let rodata = headers.lines().find(|line| line.contains(" .rodata ")).unwrap_or_default();
    assert!(rodata.contains("PROGBITS"), "LLD's .rodata is PROGBITS: {rodata}");
    assert!(!case.segment_types("b.so").iter().any(|t| t == "NOTE"), "LLD writes no PT_NOTE");
}

/// Rule (ld.lld 23): with `-z pack-relative-relocs`, a discarded `.relr.dyn`
/// is not live, so relative relocations are written to `.rela.dyn` as
/// R_X86_64_RELATIVE instead (`RelrSection` only takes them while alive).
#[test]
fn lld_discarded_relr_falls_back_to_rela() {
    let case = Case::new();
    case.assemble("rl.o", ".text\n.globl _start\n_start: ret\n.data\n.quad _start\n.quad _start\n");
    case.write(
        "rl.ld",
        "SECTIONS { . = SIZEOF_HEADERS; /DISCARD/ : { *(.relr.dyn) } .text : { *(.text) } .data : { *(.data) } .dynamic : { *(.dynamic) } }\n",
    );
    case.link("ld.lld", &["-pie", "-z", "pack-relative-relocs", "rl.o", "-T", "rl.ld", "-o", "out"]);
    let relative = case.reloc_types("out").iter().filter(|t| *t == "R_X86_64_RELATIVE").count();
    assert_eq!(relative, 2, "LLD writes the relative relocations as RELA");
}

/// Rule (GNU ld 2.44): `/DISCARD/ : { *(.relr.dyn) }` under `-z
/// pack-relative-relocs` drops the packed table and BFD emits the relative
/// relocations as R_X86_64_RELATIVE in `.rela.dyn` (no DT_RELR).
#[test]
fn gnu_discarded_relr_falls_back_to_rela() {
    let case = Case::new();
    case.assemble(
        "fl.o",
        ".text\n.globl __libc_start_main\n.type __libc_start_main,@function\n__libc_start_main: ret\n",
    );
    case.link("ld", &["-shared", "fl.o", "-o", "libfl.so"]);
    case.assemble(
        "rx.o",
        ".text\n.globl _start\n_start: mov main@GOTPCREL(%rip),%rdi\n call *__libc_start_main@GOTPCREL(%rip)\n.globl main\nmain: ret\n.section .data.rel.ro.local,\"aw\"\n.quad main\n",
    );
    case.write(
        "rx.ld",
        "SECTIONS { . = SIZEOF_HEADERS; /DISCARD/ : { *(.relr.dyn) } .rela.dyn : { *(.rela.data.rel.ro .rela.data.rel.ro.*) *(.rela.got) } .text : { *(.text) } .data.rel.ro : { *(.data.rel.ro*) } .got : { *(.got) } .dynamic : { *(.dynamic) } }\n",
    );
    case.link("ld", &["-pie", "-z", "pack-relative-relocs", "rx.o", "./libfl.so", "-T", "rx.ld", "-o", "out"]);
    assert!(case.reloc_types("out").iter().any(|t| t == "R_X86_64_RELATIVE"), "GNU writes RELATIVE in .rela.dyn");
    assert!(!case.tool("readelf", &["-dW", "out"]).contains("(RELR)"), "GNU writes no DT_RELR");
}
