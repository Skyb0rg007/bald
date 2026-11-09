#![cfg(target_os = "linux")]
//! Round-34 SCRIPTDYN audit: user linker scripts combined with dynamic
//! outputs (`-pie`, `-shared`): placement and `/DISCARD/` of linker-made
//! dynamic sections, dynamic relocation pieces, PHDRS membership. Expected
//! values are GNU ld 2.44's (x86-64 cross build) and ld.lld 23's.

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

/// A shared library (built by bald) defining `puts` and the data object
/// `ext`, for executables that need PLT and GOT relocations against it.
fn library(case: &Case) {
    case.assemble(
        "lib.o",
        ".globl puts\n.type puts,@function\n.text\nputs: ret\n.globl ext\n.type ext,@object\n.size ext,8\n.data\next: .quad 0\n",
    );
    case.link("ld", &["-shared", "lib.o", "-o", "libq.so"]);
}

/// Severity: crash.
/// Rule (GNU ld 2.44): `/DISCARD/ : { *(.rela.plt) }` in a `-pie` link
/// with a local IFUNC called through the PLT links (the JUMP_SLOT and
/// IRELATIVE records go with the discarded section; the output only fails
/// later at load time, "unexpected PLT reloc type").
/// Repro: `ld -pie r.o libq.so -T t.ld -e main` with r.o calling a local
/// `@gnu_indirect_function` and `puts@PLT` and loading `ext@GOTPCREL`, and
/// t.ld = `SECTIONS { . = SIZEOF_HEADERS; /DISCARD/ : { *(.rela.plt) }
/// .rela.dyn : { *(.rela.got) } .text : { *(.text) } }`. bald panics
/// "range end index 48 out of range for slice of length 24".
/// Offender: crates/bald-output-dyn-relocs/src/lib.rs:write_ifunc_records —
/// with no `.rela.plt` output (`rela_plt_sec` None) the IRELATIVE records
/// are written into `.rela.dyn`, which was not sized for them.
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

/// Severity: wrong-output (the executable crashes in ld.so).
/// Rule (ld.lld 23): `VersionTableSection::isNeeded` keeps `.gnu.version`
/// only while a `.gnu.version_d` exists or `.gnu.version_r` is live, so
/// `/DISCARD/ : { *(.gnu.version_r) }` drops `.gnu.version` and DT_VERSYM
/// too and the output is unversioned (and runs).
/// Repro: `ld.lld -pie m.o libv.so -T t.ld` with m.o calling `puts@PLT`,
/// libv.so defining `puts` under a version node, and t.ld =
/// `SECTIONS { /DISCARD/ : { *(.gnu.version_r) } }`. bald keeps
/// `.gnu.version` and DT_VERSYM with version indexes no VERNEED defines
/// (glibc's ld.so segfaults on it).
/// Offender: ld.lld-mode liveness of `.gnu.version` after its VERNEED
/// partner is discarded (bald-output-dyn / version table emission).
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

/// Severity: wrong-output (unrelocated `.init_array` entries: the PIE
/// segfaults at startup).
/// Rule (GNU ld 2.44): BFD's dynamic relocations come in per-section inputs
/// (`.rela.init_array`, `.rela.foo`, `.rela.got`, ...); those no script
/// pattern names are orphans placed in `.rela.dyn`. No input is named
/// `.rela.dyn`, so `/DISCARD/ : { *(.rela.dyn) }` matches nothing and every
/// RELATIVE record survives.
/// Repro: `ld -pie ra.o -T t.ld -e main` with RELATIVE-needing words in
/// `.init_array`, `.data.x` and `.foo`, and t.ld = `SECTIONS { . =
/// SIZEOF_HEADERS; /DISCARD/ : { *(.rela.dyn) } .rela.dyn : {
/// *(.rela.data*) } ... }`: GNU writes 3 R_X86_64_RELATIVE, bald 1 (the
/// `.init_array` and `.foo` records are folded into a pool that takes
/// `.rela.dyn`'s placement and is discarded). GNU's own default `-pie`
/// script plus `/DISCARD/ : { *(.rela.dyn) }` likewise makes a PIE whose
/// constructors crash.
/// Offender: crates/bald-script-relocation-inputs/src/lib.rs:placement
/// (unplaced pieces fall back to the `.rela.dyn` pool's placement).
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

/// Severity: accepts-invalid (the output's dynamic tables are broken; with
/// `.gnu.version` gone the executable crashes in ld.so).
/// Rule (GNU ld 2.44): `bfd_elf_final_link` looks up the output section of
/// each DT_HASH/DT_GNU_HASH/DT_VERSYM/DT_VERDEF/DT_VERNEED entry and fails
/// "could not find section .gnu.hash" (and `.hash`, `.gnu.version`,
/// `.gnu.version_d`, `.gnu.version_r`) when a script discarded it.
/// Incomplete repair of A34-SCRIPT3-05, which covered `.got.plt` and
/// `.dynsym` only.
/// Repro: `ld -shared v.o --version-script v.map --hash-style=both -T d.ld`
/// with d.ld = `SECTIONS { . = SIZEOF_HEADERS; /DISCARD/ : { *(X) } }` for
/// X in `.gnu.hash .hash .gnu.version .gnu.version_d`: GNU fails, bald links.
/// Offender: crates/bald-layout-script-pass/src/lib.rs:check_discarded_plt.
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
}

/// Severity: accepts-invalid (low).
/// Rule (ld.lld 23): `OutputSection::commitSection` refuses a synthetic
/// section whose type cannot merge into PROGBITS (`.dynsym`, `.dynstr`,
/// `.gnu.hash`, `.hash`, `.gnu.version`, `.rela.dyn`, `.dynamic`) placed in
/// an output section that already holds PROGBITS inputs: "section type
/// mismatch for .dynsym".
/// Repro: `ld.lld -shared tm.o -T t.ld` with tm.o holding `.rodata` and t.ld
/// = `SECTIONS { . = SIZEOF_HEADERS; .rodata : { *(.rodata) *(X) } }`: LLD
/// errors for each X; bald links. (Input-section mismatches are already
/// diagnosed by crates/bald-elf-section-contracts; linker-made sections
/// are not part of that check.)
/// Offender: ld.lld-mode output-section type check of linker-made sections.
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

/// Severity: wrong-output (low).
/// Rule (GNU ld 2.44 and 2.42): `lang_insert_orphan` gives an orphan its
/// placement anchor's `:phdr` list (`after->phdrs`), which is empty when
/// the anchor has none; `lang_record_phdrs` then gives it, and every later
/// section without a list, the last list seen. So with `.note.bar :hdr
/// :note`, an orphan `.note.foo` and `.text` without `:phdr`, both the
/// orphan and `.text` are in PT_NOTE.
/// Repro: `ld n.o -T n.ld` with n.o holding `.note.foo`, `.note.bar` and
/// `.text`, n.ld = `PHDRS { hdr PT_LOAD FILEHDR PHDRS; note PT_NOTE; }
/// SECTIONS { . = SIZEOF_HEADERS; .note.bar : { *(.note.bar) } :hdr :note
/// .text : { *(.text) } .data : { *(.data) } }`: GNU's PT_NOTE holds
/// `.note.bar .note.foo .text`; bald's stops at `.note.foo` (its orphan
/// note grouping treats every orphan as an inheritance boundary). GNU 2.44
/// also differs when the anchor has its own list: with `.note.bar : {...}
/// :hdr` and `.text : {...} :hdr :note`, 2.44 puts `.note.foo` in PT_NOTE
/// (anchor `.text`), bald does not.
/// Offender: crates/bald-layout-script-phdr-members/src/lib.rs:note_orphans
/// (and the previous-section inheritance for orphans in `collect`).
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

/// Severity: wrong-output (low: DT_RELACOUNT and record order).
/// Rule (GNU ld 2.44, `-z combreloc`, the default): `elf_link_sort_relocs`
/// sorts every input of the output `.rela.dyn` together — RELATIVE records
/// first — and DT_RELACOUNT counts them, whatever order the script's
/// `.rela.dyn` patterns pick the inputs in. Without a script bald does the
/// same.
/// Repro: `ld -pie g.o libq.so -T tg.ld` with a GOT load of `ext`, a
/// RELATIVE word in `.data.a` and one in `.init_array`, and tg.ld's
/// `.rela.dyn : { *(.rela.data .rela.data.*) *(.rela.got) }`: GNU writes
/// RELATIVE, RELATIVE, GLOB_DAT and DT_RELACOUNT 2; bald writes RELATIVE,
/// GLOB_DAT, RELATIVE with DT_RELACOUNT 1 (with `*(.rela.got)` first, no
/// DT_RELACOUNT at all). GNU's own default `-pie` script given with `-T`
/// shows the same (bald: RELACOUNT 1, GNU 7).
/// Offender: crates/bald-output-dyn/src/lib.rs (only the pooled records
/// are sorted when script-selected `input_relocations` groups exist; the
/// groups are sorted only with IFUNC inputs) and
/// bald_layout_dyn_claims::write::relative_prefix.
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
