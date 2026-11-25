#![cfg(target_os = "linux")]
//! Round-7 audit of the repairs landed on main after round 6's FIXREGRESS3
//! review (source commits after `0ab308bbc7`): each test is a case one of
//! those repairs broke, or a neighbour of the repaired rule the repair does
//! not cover. Each names the commit it comes from. References: GNU ld 2.44
//! (cross binutils 2.44) and 2.42 (Ubuntu), LLD 23.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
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

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn tool(&self, tool: &str, args: &[&str]) -> String {
        let out = Command::new(tool).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{tool} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// Assemble x86-64 `source` with GNU as into `name`.
    fn assemble(&self, name: &str, source: &str) {
        self.write(&format!("{name}.s"), &format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n"));
        self.tool("as", &[&format!("{name}.s"), "-o", name]);
    }

    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.dir.join(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn link(&self, flavor: &str, args: &[&str]) {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// The section names of each program header, in order.
    fn segment_sections(&self, file: &str) -> Vec<String> {
        let text = self.tool("readelf", &["-lW", file]);
        let mapping = text.split("Section to Segment mapping:").nth(1).unwrap_or_default();
        mapping
            .lines()
            .skip(2)
            .take_while(|line| !line.trim().is_empty())
            .map(|line| line.split_whitespace().skip(1).collect::<Vec<_>>().join(" "))
            .collect()
    }

    /// `(binding, visibility)` of `name` in `.symtab`.
    fn symtab_entry(&self, file: &str, name: &str) -> (String, String) {
        let text = self.tool("readelf", &["-sW", file]);
        let mut symtab = false;
        for line in text.lines() {
            if line.starts_with("Symbol table '.symtab'") {
                symtab = true;
            } else if line.starts_with("Symbol table") {
                symtab = false;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            if symtab && fields.len() >= 8 && fields[7] == name {
                return (fields[4].to_owned(), fields[5].to_owned());
            }
        }
        panic!("{name} not in .symtab of {file}: {text}");
    }
}

/// Severity: rejection (low) / wrong-output (low, segment membership).
/// Rule (GNU ld 2.44 and 2.42, `lang_record_phdrs`): every output statement
/// in `lang_os_list`, `/DISCARD/` included, passes its `:phdr` list on to the
/// allocated sections after it that name none, and "no sections assigned to
/// phdrs" is reported only when no statement names one.
/// Repro (x86-64, GNU mode): `PHDRS { text PT_LOAD; } SECTIONS { /DISCARD/ :
/// { *(.a) } :text .text : { *(.text) } }`: GNU links with `.text` in
/// `text`; bald refuses "no sections assigned to phdrs" since `2bab23994e`
/// moved the check to "some output section has phdrs" (before, any output
/// statement passed it, and the link put `.text` in no segment). With
/// `.text : {..} :text /DISCARD/ : {..} :data .b : {..}`, GNU puts `.b` in
/// `data`; bald keeps it in `text`.
/// Offender: `bald-script-sections` `Command::Discard` keeps no phdr list
/// (`Command::output` is `None` for it), read by `bald-elf-prepare`
/// `prepare_link_expanded` (the phdrs check) and the phdr inheritance walk.
#[test]
fn gnu_discard_statement_phdrs_are_inherited() {
    let case = Case::new();
    case.assemble(
        "a.o",
        ".text\n.globl _start\n_start: ret\n.section .a,\"ax\"\n.byte 1\n.section .b,\"ax\"\n.byte 2\n",
    );
    case.write("p3.ld", "PHDRS { text PT_LOAD; } SECTIONS { /DISCARD/ : { *(.a) } :text .text : { *(.text) } }\n");
    case.link("ld", &["a.o", "-T", "p3.ld", "-o", "p3"]);
    assert_eq!(
        case.segment_sections("p3"),
        [".text .b"],
        "GNU ld 2.44: .text and its orphan inherit /DISCARD/'s :text"
    );
    case.write(
        "p6.ld",
        "PHDRS { text PT_LOAD; data PT_LOAD; } SECTIONS { . = 0x10000; .text : { *(.text) } :text \
         /DISCARD/ : { *(.a) } :data . = 0x20000; .b : { *(.b) } }\n",
    );
    case.link("ld", &["a.o", "-T", "p6.ld", "-o", "p6"]);
    assert_eq!(case.segment_sections("p6"), [".text", ".b"], "GNU ld 2.44: .b inherits /DISCARD/'s :data");
}

/// Severity: wrong-output (low, `.symtab` binding/visibility).
/// Rule (GNU ld 2.44 and 2.42): a hidden or internal definition that would
/// otherwise be dynamic is forced local (`_bfd_elf_link_hash_hide_symbol`)
/// and written `LOCAL DEFAULT` in `.symtab`; the others stay `GLOBAL
/// HIDDEN`/`INTERNAL` in executables (A34-ELFIN-04). Besides `-shared` and
/// `-E`, `--dynamic-list` and `--export-dynamic-symbol` make the names they
/// list dynamic, so GNU localizes those hidden definitions.
/// Repro (x86-64): `ld -pie --dynamic-list=dl a.o` (dl = `{ h; i; };`, h
/// hidden, i internal): GNU `h`, `i` `LOCAL DEFAULT`; bald `GLOBAL HIDDEN`,
/// `GLOBAL INTERNAL`. `--export-dynamic-symbol=h`: GNU `h` `LOCAL DEFAULT`,
/// `i` `GLOBAL INTERNAL`; bald keeps `h` `GLOBAL HIDDEN`.
/// Offender: `bald-layout-assign/src/lib.rs` `assign_addresses`
/// (`localize_hidden` = `-shared` or `-E` with dynamic sections, a link-wide
/// flag; `2bab23994e`), passed to `bald-layout-assign-records` `symtab_local`.
#[test]
fn gnu_dynamic_list_localizes_the_hidden_definitions_it_names() {
    let case = Case::new();
    case.assemble(
        "a.o",
        ".globl _start,h,i\n.hidden h\n.internal i\n.text\n_start: ret\nh: ret\ni: ret\n.data\n.quad h,i\n",
    );
    case.write("dl", "{ h; i; };\n");
    case.link("ld", &["-pie", "--dynamic-list=dl", "a.o", "-o", "dl.out"]);
    for name in ["h", "i"] {
        assert_eq!(
            case.symtab_entry("dl.out", name),
            ("LOCAL".to_owned(), "DEFAULT".to_owned()),
            "GNU ld 2.44 --dynamic-list: {name}"
        );
    }
    case.link("ld", &["-pie", "--export-dynamic-symbol=h", "a.o", "-o", "eds.out"]);
    assert_eq!(case.symtab_entry("eds.out", "h"), ("LOCAL".to_owned(), "DEFAULT".to_owned()));
    assert_eq!(case.symtab_entry("eds.out", "i"), ("GLOBAL".to_owned(), "INTERNAL".to_owned()));
}

fn have(tools: &[&str]) -> bool {
    tools.iter().all(|tool| Command::new(tool).arg("--version").output().is_ok())
}

/// Severity: wrong-output (low, image symbol table).
/// Rule (LLD 23, MinGW mode): an auto-imported data reference read through
/// `.refptr.dv` makes that pointer the import's address-table slot; the
/// image symbol table names the slot `.refptr.dv` and has no `__imp_dv`,
/// which LLD writes only for slots an input names or for imports with a live
/// jump thunk (a `DATA` import has none). Passed in rounds 4 and 5 as
/// `audit8_sweep_formats::lld_mingw_auto_imported_slot_keeps_the_refptr_name`,
/// which fails again.
/// Repro: `llvm-dlltool -d foo.def` (`dv DATA`), clang
/// `--target=x86_64-w64-mingw32` `extern int dv; int start(void) { return dv;
/// }`, `ld.lld -m i386pep -e start e.o libfoo.a`: LLD `nm` = `.refptr.dv
/// start`; bald adds `R __imp_dv` (i686: `__imp__dv` beside `.refptr._dv`).
/// Offender: `bald-pe-coff-symtab/src/lib.rs` `lld_inputs` (the LLD
/// first-occurrence walk added by `428de16e36` for A34-COFFIN-09 visits the
/// linker's `<auto-import refptr>` object and names its `__imp_` reference
/// from `import_slots`).
#[test]
fn lld_mingw_auto_import_names_no_imp_symbol_for_a_data_import() {
    if !have(&["clang", "llvm-nm", "llvm-dlltool"]) {
        return;
    }
    let case = Case::new();
    case.write("foo.def", "LIBRARY foo.dll\nEXPORTS\ndv DATA\n");
    case.write("e.c", "extern int dv;\nint start(void) { return dv; }\n");
    for (machine, triple, emulation, entry, slot) in [
        ("i386:x86-64", "x86_64-w64-mingw32", "i386pep", "start", ".refptr.dv"),
        ("i386", "i686-w64-mingw32", "i386pe", "_start", ".refptr._dv"),
    ] {
        case.tool("llvm-dlltool", &["-m", machine, "-d", "foo.def", "-l", "libfoo.a"]);
        case.tool("clang", &[&format!("--target={triple}"), "-c", "e.c", "-o", "e.o"]);
        case.link("ld.lld", &["-m", emulation, "-e", entry, "-o", "e.exe", "e.o", "libfoo.a"]);
        let names: Vec<String> = case
            .tool("llvm-nm", &["e.exe"])
            .lines()
            .filter_map(|line| line.split_whitespace().nth(2).map(str::to_owned))
            .collect();
        assert_eq!(names, [slot, entry], "LLD 23 ({emulation}) names the slot only {slot}");
    }
}

/// Severity: wrong-output (low, `.symtab`).
/// Rule (GNU ld 2.44 and 2.42): in a static non-PIE executable a `-u` name
/// that is also weakly referenced, or whose only definition lies in a
/// discarded (losing) COMDAT copy, is not written to `.symtab`; only a `-u`
/// name nothing else mentions stays `GLOBAL UND` (A34-SCRIPT3-06), and PIE
/// or `-shared` outputs list them all as `GLOBAL UND`.
/// Repro (x86-64; AArch64 the same): `ld -u wref
/// --unresolved-symbols=ignore-all m.o wr.o` with wr.o `.weak wref; .quad
/// wref`: GNU has no `wref`; bald writes `NOTYPE GLOBAL UND wref`. Likewise
/// `--gc-sections -u wref`, and `-u losing_strong` where losing_strong is
/// defined only in the losing copy of a COMDAT group. Also fails
/// `elf_wild_backlog::losing_comdat_weak_names_survive_only_with_live_references`
/// (passed in rounds 4 and 5).
/// Offender: `bald-layout-assign-values/src/lib.rs` `resolve_general`,
/// `Definition::WeakUndef` arm: `8950d6fb80` (the A34-SCRIPT3-06 repair)
/// exempts `StrongReference::Forced` from the GNU drop rule and makes it
/// `GLOBAL`, without the static-executable condition.
#[test]
fn gnu_static_forced_undefined_names_of_weak_or_discarded_symbols_stay_out_of_symtab() {
    let case = Case::new();
    case.assemble("m.o", ".text\n.globl _start\n_start: ret\n");
    case.assemble("wr.o", ".weak wref\n.data\n.quad wref\n");
    case.assemble("w.o", ".section .text.keep,\"axG\",@progbits,key,comdat\n.globl keep\nkeep: ret\n");
    case.assemble(
        "l.o",
        ".section .text.keep,\"axG\",@progbits,key,comdat\n.globl losing_strong\nlosing_strong: ret\n",
    );
    for args in [
        &["-u", "wref", "--unresolved-symbols=ignore-all", "m.o", "wr.o"][..],
        &["--gc-sections", "-u", "wref", "m.o", "wr.o"],
        &["-u", "losing_strong", "--unresolved-symbols=ignore-all", "m.o", "w.o", "l.o"],
    ] {
        case.link("ld", &[args, &["-o", "out"]].concat());
        let symbols = case.tool("readelf", &["-sW", "out"]);
        assert!(
            !symbols.lines().any(|line| line.ends_with(" wref") || line.ends_with(" losing_strong")),
            "GNU ld 2.44 lists neither name: {args:?}\n{symbols}"
        );
    }
    case.link("ld", &["-u", "nothere", "--unresolved-symbols=ignore-all", "m.o", "-o", "out"]);
    assert!(case.tool("readelf", &["-sW", "out"]).contains("GLOBAL DEFAULT  UND nothere"));
}

/// GNU PIE localizes hidden/internal definitions named by PLT-capable
/// calls, independently of the symbol's type or whether it takes a slot.
/// An address alone leaves them global; protected definitions stay global.
#[test]
fn gnu_pie_hidden_metadata_follows_call_demands() {
    let case = Case::new();
    for kind in ["notype", "function"] {
        case.assemble(
            "defs.o",
            &format!(
                ".text\n.globl h,i,p\n.hidden h\n.internal i\n.protected p\n\
             .type h,@{kind}\n.type i,@{kind}\n.type p,@{kind}\n\
             h: ret\ni: ret\np: ret\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
        for calls in [false, true] {
            let refs = if calls {
                "call h@PLT\ncall i@PLT\ncall p@PLT"
            } else {
                "lea h(%rip),%rax\nlea i(%rip),%rax\nlea p(%rip),%rax"
            };
            case.assemble("refs.o", &format!(".text\n.globl entry\nentry:\n{refs}\nret\n"));
            for flavor in ["ld", "ld.lld"] {
                for output in ["-pie", "-no-pie", "-shared"] {
                    case.link(flavor, &[output, "--no-dynamic-linker", "-e", "entry", "defs.o", "refs.o", "-o", "out"]);
                    let local = flavor == "ld.lld" || output == "-shared" || output == "-pie" && calls;
                    for (name, visibility) in [("h", "HIDDEN"), ("i", "INTERNAL")] {
                        let expected = if flavor == "ld.lld" {
                            ("LOCAL", visibility)
                        } else if local {
                            ("LOCAL", "DEFAULT")
                        } else {
                            ("GLOBAL", visibility)
                        };
                        assert_eq!(
                            case.symtab_entry("out", name),
                            (expected.0.into(), expected.1.into()),
                            "{flavor} {output} calls={calls} {kind} {name}"
                        );
                    }
                    assert_eq!(case.symtab_entry("out", "p"), ("GLOBAL".into(), "PROTECTED".into()));
                }
            }
        }
    }
}

/// Changing only PC32 to PLT32 changes GNU PIE metadata even when the
/// relocation field, body size, undefined names and provider all stay put.
#[test]
fn hidden_pie_call_transitions_match_fresh_links_and_keep_ordinary_edits_fast() {
    let case = Case::new();
    case.assemble("entry.o", ".text\n.globl entry\nentry:\ncall caller1\nmov %eax,%ebx\ncall caller2\nadd %ebx,%eax\nmov %eax,%edi\nmov $60,%eax\nsyscall\n");
    case.assemble(
        "provider.o",
        ".text\n.globl h\n.hidden h\n.type h,@function\nh:\n.cfi_startproc\nmov $42,%eax\nret\n.cfi_endproc\n.fill 128,1,0x90\n",
    );
    let provider = std::fs::read(case.dir.join("provider.o")).unwrap();
    let common = [
        "--no-fork",
        "--threads=1",
        "--incremental",
        "--stats",
        "--eh-frame-hdr",
        "-pie",
        "--no-dynamic-linker",
        "--build-id=none",
        "-e",
        "entry",
        "entry.o",
        "provider.o",
        "caller1.o",
        "caller2.o",
    ];
    let warm = || {
        let output = Command::new(case.dir.join("ld"))
            .args(common)
            .args(["-o", "warm"])
            .current_dir(&case.dir)
            .env("BALD_CACHE", case.dir.join("cache"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stderr).unwrap()
    };
    for (step, (one, two, variant)) in [
        (false, false, false),
        (true, false, false),
        (true, false, true),
        (false, false, false),
        (true, true, false),
        (false, true, false),
        (false, false, false),
    ]
    .into_iter()
    .enumerate()
    {
        for (name, calls) in [("caller1", one), ("caller2", two)] {
            let body = if calls {
                ".byte 0x66,0x90\ncall h@PLT\nnop\nnop\nnop\nnop\nnop"
            } else {
                "lea h(%rip),%rax\nmov $42,%eax"
            };
            let padding = if variant && name == "caller1" { ".byte 0x66,0x90" } else { "nop\nnop" };
            case.assemble(
                &format!("{name}.o"),
                &format!(
                    ".text\n.globl {name}\n.type {name},@function\n{name}:\n{body}\n{padding}\nret\n.fill 128,1,0x90\n"
                ),
            );
        }
        assert_eq!(std::fs::read(case.dir.join("provider.o")).unwrap(), provider);
        let route = warm();
        case.link("ld", &[common.as_slice(), &["-o", "fresh"]].concat());
        let expected = if one || two { ("LOCAL".into(), "DEFAULT".into()) } else { ("GLOBAL".into(), "HIDDEN".into()) };
        assert_eq!(case.symtab_entry("warm", "h"), expected, "step {step}: {route}");
        assert_eq!(case.symtab_entry("warm", "h"), case.symtab_entry("fresh", "h"));
        for image in ["warm", "fresh"] {
            assert_eq!(Command::new(case.dir.join(image)).status().unwrap().code(), Some(84));
        }
        if step == 2 || step == 5 {
            assert!(route.contains("patch-link") || route.contains("replace-link"), "{route}");
        }
        assert!(warm().contains("null-link"), "step {step}");
    }
}

/// A branch instruction is not by itself the GNU localization predicate:
/// AArch64/RISC-V narrow branches preserve globals; LoongArch's do not.
#[test]
fn cross_pie_hidden_metadata_uses_target_relocation_families() {
    let case = Case::new();
    for (target, emulation, reference, ret, local) in [
        ("x86_64-linux-gnu", "elf_x86_64", ".quad h@PLTOFF", "ret", true),
        ("i386-linux-gnu", "elf_i386", "call h", "ret", false),
        ("i386-linux-gnu", "elf_i386", "call h@PLT", "ret", true),
        ("aarch64-linux-gnu", "aarch64linux", "b.eq h", "ret", false),
        ("aarch64-linux-gnu", "aarch64linux", "tbz x0,#0,h", "ret", false),
        ("riscv64-linux-gnu", "elf64lriscv", ".word 0x63\n.reloc 0,R_RISCV_BRANCH,h", "ret", false),
        ("riscv64-linux-gnu", "elf64lriscv", "jal ra,h", "ret", false),
        ("riscv64-linux-gnu", "elf64lriscv", ".half 0xc001\n.reloc 0,R_RISCV_RVC_BRANCH,h", "ret", false),
        ("riscv64-linux-gnu", "elf64lriscv", ".half 0xa001\n.reloc 0,R_RISCV_RVC_JUMP,h", "ret", false),
        ("loongarch64-linux-gnu", "elf64loongarch", "beq $a0,$a1,h", "jr $ra", true),
        ("loongarch64-linux-gnu", "elf64loongarch", "beqz $a0,h", "jr $ra", true),
        ("powerpc64le-linux-gnu", "elf64lppc", "beq h", "blr", true),
    ] {
        let header = if target.starts_with("powerpc") { ".abiversion 2\n" } else { "" };
        case.write("defs.s", &format!("{header}.text\n.globl h\n.hidden h\n.type h,@function\nh: {ret}\n"));
        let target_flag = format!("--target={target}");
        let probe = Command::new("clang")
            .args([target_flag.as_str(), "-c", "defs.s", "-o", "defs.o"])
            .current_dir(&case.dir)
            .output()
            .unwrap();
        if !probe.status.success() {
            eprintln!("skipping unavailable {target} assembler: {}", String::from_utf8_lossy(&probe.stderr));
            continue;
        }
        case.write("dso.s", &format!("{header}.text\n.globl g\ng: {ret}\n"));
        case.tool("clang", &[target_flag.as_str(), "-c", "dso.s", "-o", "dso.o"]);
        for (imported, allocated) in [(false, true), (true, true), (false, false)] {
            // Allocation matters only for families that localize on a call;
            // nonlocalizing short branches can overflow from a debug VMA of zero.
            if !allocated && !local {
                continue;
            }
            let word = if target.starts_with("i386") { ".long" } else { ".quad" };
            let data = if imported { format!(".data\n{word} g\n") } else { String::new() };
            let section = if allocated { ".text" } else { ".section .debug_ref,\"\",@progbits" };
            case.write("refs.s", &format!("{header}.section .text.entry,\"ax\",@progbits\n.globl entry\nentry: {ret}\n{section}\n{reference}\n{ret}\n{data}"));
            case.tool("clang", &[target_flag.as_str(), "-c", "refs.s", "-o", "refs.o"]);
            for flavor in ["ld", "ld.lld"] {
                // LLD 23 rejects nonallocated narrow branch relocations. The
                // allocation predicate here belongs to GNU's metadata policy.
                if !allocated && flavor == "ld.lld" {
                    continue;
                }
                case.link(flavor, &["-m", emulation, "-shared", "dso.o", "-o", "provider.so"]);
                let mut args = vec![
                    "-m",
                    emulation,
                    "-pie",
                    "--no-dynamic-linker",
                    "-e",
                    "entry",
                    "defs.o",
                    "refs.o",
                    "-o",
                    "out",
                ];
                if imported {
                    args.push("provider.so");
                }
                case.link(flavor, &args);
                if !allocated {
                    let headers = case.tool("readelf", &["-SW", "out"]);
                    let section = headers.lines().find(|line| line.contains(".debug_ref ")).unwrap();
                    assert!(!section.split_whitespace().any(|field| field.contains('A')), "{section}");
                }
                let expected = if flavor == "ld.lld" {
                    ("LOCAL", "HIDDEN")
                } else if local && allocated {
                    ("LOCAL", "DEFAULT")
                } else {
                    ("GLOBAL", "HIDDEN")
                };
                assert_eq!(
                    case.symtab_entry("out", "h"),
                    (expected.0.into(), expected.1.into()),
                    "{target} {reference} {flavor} imported={imported} allocated={allocated}"
                );
            }
        }
    }
}

#[test]
fn visible_calls_and_wrapped_hidden_calls_keep_exact_source_provenance() {
    for wrapped_hidden in [false, true] {
        let case = Case::new();
        let name = if wrapped_hidden { "__wrap_h" } else { "h" };
        let visibility = if wrapped_hidden { ".hidden __wrap_h\n" } else { "" };
        case.assemble("entry.o", ".text\n.globl entry\nentry: call caller\nmov %eax,%edi\nmov $60,%eax\nsyscall\n");
        case.assemble("provider.o", &format!(".text\n.globl {name}\n{visibility}.type {name},@function\n{name}:\n.cfi_startproc\nmov $42,%eax\nret\n.cfi_endproc\n.fill 128,1,0x90\n"));
        let mut common = vec![
            "--no-fork",
            "--threads=1",
            "--incremental",
            "--stats",
            "--eh-frame-hdr",
            "-pie",
            "--no-dynamic-linker",
            "--build-id=none",
            "-e",
            "entry",
            "entry.o",
            "provider.o",
            "caller.o",
        ];
        if wrapped_hidden {
            common.push("--wrap=h");
        }
        let warm = || {
            let output = Command::new(case.dir.join("ld"))
                .args(&common)
                .args(["-o", "warm"])
                .current_dir(&case.dir)
                .env("BALD_CACHE", case.dir.join("cache"))
                .output()
                .unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            String::from_utf8(output.stderr).unwrap()
        };
        for (step, (calls, edit)) in
            [(true, false), (false, false), (true, false), (true, true), (false, false)].into_iter().enumerate()
        {
            let body = if calls {
                ".byte 0x66,0x90\ncall h@PLT\nnop\nnop\nnop\nnop\nnop"
            } else {
                "lea h(%rip),%rax\nmov $42,%eax"
            };
            let padding = if edit { ".byte 0x66,0x90" } else { "nop\nnop" };
            case.assemble(
                "caller.o",
                &format!(
                    ".text\n.globl caller\n.type caller,@function\ncaller:\n{body}\n{padding}\nret\n.fill 128,1,0x90\n"
                ),
            );
            let route = warm();
            case.link("ld", &[common.as_slice(), &["-o", "fresh"]].concat());
            let expected = if wrapped_hidden && calls {
                ("LOCAL", "DEFAULT")
            } else if wrapped_hidden {
                ("GLOBAL", "HIDDEN")
            } else {
                ("GLOBAL", "DEFAULT")
            };
            assert_eq!(
                case.symtab_entry("warm", name),
                (expected.0.into(), expected.1.into()),
                "{wrapped_hidden} step {step}: {route}"
            );
            assert_eq!(case.symtab_entry("warm", name), case.symtab_entry("fresh", name));
            for image in ["warm", "fresh"] {
                assert_eq!(Command::new(case.dir.join(image)).status().unwrap().code(), Some(42));
            }
            if step > 0 && (!wrapped_hidden || edit) {
                assert!(
                    route.contains("patch-link") || route.contains("replace-link"),
                    "{wrapped_hidden} step {step}: {route}"
                );
            }
            assert!(warm().contains("null-link"), "{wrapped_hidden} step {step}");
        }
    }
}

/// GC can admit another section of an owner that already calls a hidden target.
/// That owner contributes once, including after later whole-object replacement.
#[test]
fn partial_gc_admission_preserves_hidden_call_owner_counts() {
    let case = Case::new();
    let entry = |calls: bool| {
        format!(
            ".section .text.entry,\"ax\"\n.globl entry\n.type entry,@function\nentry: lea h(%rip),%r10\n{}\n\
             call active\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.fill {},1,0x90\n",
            if calls { "call h@PLT" } else { "mov $42,%eax" },
            if calls { 64 } else { 2048 }
        )
    };
    let owner = |calls: bool| {
        ".file \"owner.s\"\n".to_owned() + &["keep", "newly"].map(|name| format!(
            ".section .text.{name},\"ax\"\n.globl {name}\n.type {name},@function\n{name}: {}\nret\n.fill 128,1,0x90\n",
            if calls { "call h@PLT" } else { "mov $42,%eax" }
        )).concat()
    };
    let phase = |expanded: bool| {
        format!(
            ".section .text.active,\"ax\"\n.globl active\n.type active,@function\nactive: call keep\n{}\nret\n.fill {},1,0x90\n",
            if expanded { "mov %eax,%ebx\ncall newly\nadd %ebx,%eax" } else { "" },
            if expanded { 2048 } else { 64 }
        )
    };
    case.assemble("entry.o", &entry(true));
    case.assemble("provider.o", ".section .text.h,\"ax\"\n.globl h\n.hidden h\n.type h,@function\nh: mov $42,%eax\nret\n.section .text.unwind_anchor,\"ax\"\n.globl unwind_anchor\n.type unwind_anchor,@function\nunwind_anchor:\n.cfi_startproc\nret\n.cfi_endproc\n");
    let common = [
        "-u",
        "unwind_anchor",
        "--gc-sections",
        "--eh-frame-hdr",
        "-pie",
        "--no-dynamic-linker",
        "--build-id=none",
        "-e",
        "entry",
        "entry.o",
        "phase.o",
        "owner.o",
        "provider.o",
    ];
    let native = ["--no-fork", "--threads=1", "--incremental", "--stats"];
    let warm = || {
        let output = Command::new(case.dir.join("ld"))
            .args(native)
            .args(common)
            .args(["-o", "warm"])
            .current_dir(&case.dir)
            .env("BALD_CACHE", case.dir.join("cache"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stderr).unwrap()
    };
    let reference = bald_test_support_elf::elf_script::system_ld();
    for step in 0..4 {
        if step < 2 {
            case.assemble("phase.o", &phase(step == 1));
        }
        if step == 0 || step == 2 {
            case.assemble("owner.o", &owner(step == 0));
        }
        if step == 3 {
            case.assemble("entry.o", &entry(false));
        }
        let route = warm();
        case.link("ld", &[native.as_slice(), common.as_slice(), &["-o", "fresh"]].concat());
        let expected = if step == 3 { ("GLOBAL".into(), "HIDDEN".into()) } else { ("LOCAL".into(), "DEFAULT".into()) };
        let exit = if step == 0 { 42 } else { 84 };
        for image in ["warm", "fresh"] {
            assert_eq!(case.symtab_entry(image, "h"), expected, "step {step}: {route}");
            assert_eq!(Command::new(case.dir.join(image)).status().unwrap().code(), Some(exit));
        }
        if let Some(reference) = reference {
            case.tool(reference, &[common.as_slice(), &["-o", "gnu"]].concat());
            assert_eq!(case.symtab_entry("gnu", "h"), expected, "GNU step {step}");
            assert_eq!(Command::new(case.dir.join("gnu")).status().unwrap().code(), Some(exit));
        }
        // The last call going (step 3) is the patch's too: it writes `h`
        // global and hidden again, as a full link and GNU ld do.
        if step > 0 {
            assert!(route.contains("replace-link"), "step {step}: {route}");
        } else {
            assert!(!route.contains("patch-link") && !route.contains("replace-link"), "step {step}: {route}");
        }
        assert!(warm().contains("null-link"), "step {step}");
    }
}
