#![cfg(target_os = "linux")]
//! Round-7 audit (LEADS): items earlier audit-34 ledgers saw outside their
//! own area and left unverified ("not filed", "seen, out of scope"), each
//! checked here against GNU ld 2.44 (Ubuntu cross binutils 2.44; 2.42 where
//! stated) or LLD 23.1.1 and filed when the reference confirms it. The
//! ledger is `docs/audit34/LEADS.md`.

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
        for name in ["ld", "ld.lld", "lld-link"] {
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

    /// Assemble `source` with GNU as (extra flags first) into `name`.
    fn assemble_with(&self, flags: &[&str], name: &str, source: &str) {
        self.write(&format!("{name}.s"), source);
        let input = format!("{name}.s");
        let mut args = flags.to_vec();
        args.extend([input.as_str(), "-o", name]);
        self.tool("as", &args);
    }

    fn assemble(&self, name: &str, source: &str) {
        self.assemble_with(&[], name, source);
    }

    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.dir.join(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn link(&self, flavor: &str, args: &[&str]) -> String {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stderr).into_owned()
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

    /// `(p_vaddr, flags)` of each PT_LOAD, in order.
    fn loads(&self, file: &str) -> Vec<(u64, String)> {
        self.tool("readelf", &["-lW", file])
            .lines()
            .filter(|line| line.trim_start().starts_with("LOAD"))
            .map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let vaddr = u64::from_str_radix(fields[2].trim_start_matches("0x"), 16).unwrap();
                (vaddr, fields[6..fields.len() - 1].join(" "))
            })
            .collect()
    }

    /// `(binding, visibility, section index)` of `name` in `.symtab`, if listed.
    fn symtab_entry(&self, file: &str, name: &str) -> Option<(String, String, String)> {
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
                return Some((fields[4].to_owned(), fields[5].to_owned(), fields[6].to_owned()));
            }
        }
        None
    }
}

fn have(tools: &[&str]) -> bool {
    tools.iter().all(|tool| Command::new(tool).arg("--version").output().is_ok())
}

/// Severity: wrong-output (low, `.symtab` visibility).
/// Rule (LLD 23 `excludeLibs`): `--exclude-libs` gives a member's
/// definitions `VER_NDX_LOCAL`, which keeps them out of `.dynsym` and makes
/// them `STB_LOCAL` in `.symtab`; their `st_other` visibility is untouched
/// (`LOCAL DEFAULT`, `LOCAL PROTECTED`), in executables, PIEs and `-shared`.
/// Repro (x86-64, ld.lld mode): `ld.lld main.o libx.a --exclude-libs ALL`
/// where `lib.o` (in libx.a) defines default `libf` and protected `libp`:
/// LLD 23 `libf LOCAL DEFAULT`, `libp LOCAL PROTECTED`; bald writes both
/// `LOCAL HIDDEN`.
/// Offender: `crates/bald-elf-common-policy/src/lib.rs` `hide_excluded`
/// (`global.visibility = merge_visibility(.., STV_HIDDEN)` in ld.lld mode
/// too, so the symbol's own visibility is lost).
#[test]
fn lld_exclude_libs_keeps_the_members_own_visibility() {
    let case = Case::new();
    case.assemble(
        "lib.o",
        ".globl libf, libp\n.protected libp\n.type libf,@function\n.type libp,@function\n.text\nlibf: ret\nlibp: ret\n",
    );
    case.tool("ar", &["rc", "libx.a", "lib.o"]);
    case.assemble("main.o", ".globl _start\n.text\n_start: call libf\n call libp\n ret\n");
    for kind in ["-pie", "-no-pie", "-shared"] {
        case.link("ld.lld", &[kind, "main.o", "libx.a", "--exclude-libs", "ALL", "-o", "out"]);
        for (name, visibility) in [("libf", "DEFAULT"), ("libp", "PROTECTED")] {
            let (binding, other, _) = case.symtab_entry("out", name).unwrap();
            assert_eq!((binding.as_str(), other.as_str()), ("LOCAL", visibility), "LLD 23 {kind}: {name}");
        }
    }
}

/// Severity: wrong-output (sections mapped by no PT_LOAD).
/// Rule (LLD 23 `LinkerScript::adjustOutputSections`/`createPhdrs`): with a
/// `PHDRS` command, allocated sections that come before the first
/// `:phdr` (or when no section names one at all) are assigned to the first
/// `PT_LOAD`; later sections inherit the previous section's list. GNU's
/// forward scan to the first named list is not LLD's rule.
/// Repro (x86-64, ld.lld mode): `PHDRS { text PT_LOAD FILEHDR PHDRS; data
/// PT_LOAD; } SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) }
/// .data : { *(.data) } }`: LLD 23 maps `.text .data` in `text`; bald maps
/// them in no segment ("allocated section `.text' not in segment", an image
/// that loads nothing). With `.data : {..} :data`, LLD puts `.text` in
/// `text` and `.data` in `data`; bald puts both in `data`.
/// Offender: `crates/bald-layout-script-phdr-members/src/lib.rs` `collect`
/// (the initial `current` list: the first named list, or empty, in both
/// personalities).
#[test]
fn lld_sections_before_any_phdr_go_to_the_first_load() {
    let case = Case::new();
    case.assemble("a.o", ".globl _start\n.text\n_start: ret\n.data\n.quad 1\n");
    case.write(
        "none.ld",
        "PHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD; }\nSECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } .data : { *(.data) } }\n",
    );
    case.link("ld.lld", &["-T", "none.ld", "a.o", "-o", "none"]);
    assert_eq!(case.segment_sections("none")[0], ".text .data", "LLD 23: the first PT_LOAD takes them");
    case.write(
        "later.ld",
        "PHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD; }\nSECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } .data : { *(.data) } :data }\n",
    );
    case.link("ld.lld", &["-T", "later.ld", "a.o", "-o", "later"]);
    assert_eq!(case.segment_sections("later")[..2], [".text", ".data"], "LLD 23: .text in text, .data in data");
}

/// GNU's forward seed includes failed descriptions. Its `last` list also
/// survives across PHDR declarations, so an initial untagged section may
/// reserve bytes in several LOADs while its final owner writes the payload.
#[test]
fn gnu_forward_phdr_scan_sees_a_failed_constraint_statement() {
    let case = Case::new();
    case.assemble("a.o", ".globl _start\n.text\n_start: ret\n.data\n.quad 1\n");
    // readelf's mapping labels use each section's final sh_offset and hide
    // earlier duplicate LOAD reservations. Compare raw headers and bytes.
    let load_images = |name: &str| {
        let bytes = std::fs::read(case.dir.join(name)).unwrap();
        assert_eq!(&bytes[4..6], &[2, 1], "64-bit little-endian fixture");
        let word = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let count = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
        let width = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
        let table = word(32) as usize;
        let header_end = table + count * width;
        (0..count)
            .filter_map(|i| {
                let at = table + i * width;
                if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) != 1 {
                    return None;
                }
                let header = [
                    u64::from(u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap())),
                    word(at + 8),
                    word(at + 16),
                    word(at + 24),
                    word(at + 32),
                    word(at + 40),
                    word(at + 48),
                ];
                let offset = header[1] as usize;
                let end = offset + header[4] as usize;
                // ELF metadata can contain independent symbol/section-table offsets.
                let start = if offset == 0 { header_end.min(end) } else { offset };
                Some((header, bytes[start..end].to_vec()))
            })
            .collect::<Vec<_>>()
    };
    for (name, declarations, base, body) in [
        (
            "after.ld",
            "text PT_LOAD FILEHDR PHDRS;",
            "0x10000 + SIZEOF_HEADERS",
            ".text : { *(.text) } .data : { *(.data) } .x : ONLY_IF_RW { *(.text) } :text",
        ),
        (
            "only.ld",
            "text PT_LOAD FILEHDR PHDRS;",
            "0x10000 + SIZEOF_HEADERS",
            ".text : ONLY_IF_RW { *(.text) } :text .data : { *(.data) }",
        ),
        (
            "duplicate.ld",
            "text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(7);",
            "0x10000",
            ".text : { *(.text) } .empty : { *(.missing) } :text .data : { *(.data) } :data",
        ),
    ] {
        case.write(name, &format!("PHDRS {{ {declarations} }} SECTIONS {{ . = {base}; {body} }}\n"));
        case.tool("ld", &["-T", name, "a.o", "-o", "native"]);
        let expected = load_images("native");
        if name == "duplicate.ld" {
            assert_eq!(expected.len(), 2);
            assert!(!expected[0].1.is_empty() && expected[0].1.iter().all(|&byte| byte == 0));
            assert!(expected[1].1.iter().any(|&byte| byte != 0));
        } else {
            assert_eq!(expected.len(), 1);
            assert!(expected[0].1.iter().any(|&byte| byte != 0), "GNU actually loaded the inputs");
        }
        case.link("ld", &["-T", name, "a.o", "-o", "out"]);
        assert_eq!(load_images("out"), expected, "GNU ld 2.44 raw LOADs with {name}");
    }
}

/// Severity: wrong-output (low, `.symtab`).
/// Rule (GNU ld 2.44 and 2.42, x86-64 and AArch64): in a non-PIE executable
/// an undefined weak symbol that is resolved to zero at link time (not
/// dynamic) is forced local and, being undefined, left out of `.symtab`,
/// even when relocations reference it (`UNDEFINED_WEAK_RESOLVED_TO_ZERO`);
/// an unreferenced one is left out as well (bald already does that).
/// Repro: `ld a.o` with `.weak w; _start: mov $w,%eax` (or AArch64 `adrp
/// x0,w` + `.quad w`), static or against a shared library: GNU `.symtab`
/// has no `w`; bald lists `w` `WEAK DEFAULT UND`.
/// Offender: `crates/bald-layout-assign-values/src/lib.rs` `resolve_general`
/// (`Definition::WeakUndef` drops a GNU weak undefined only when
/// `strong_ref` is set and no relocation needs it).
#[test]
fn gnu_non_pie_zero_resolved_weak_undefined_is_not_in_symtab() {
    let case = Case::new();
    case.assemble("a.o", ".weak w\n.globl _start\n.text\n_start: mov $w, %eax\n mov w@GOTPCREL(%rip), %rax\n ret\n");
    for extra in [&[][..], &["-static"][..]] {
        let mut args = extra.to_vec();
        args.extend(["a.o", "-o", "out"]);
        case.link("ld", &args);
        assert_eq!(case.symtab_entry("out", "w"), None, "GNU ld 2.44 {extra:?}: no `w` in .symtab");
    }
}

/// Severity: rejects-valid / wrong-output (dead EH data and its personality
/// kept live).
/// Rule (GNU ld 2.44 and 2.42, `_bfd_elf_gc_mark_extra_sections` /
/// `_bfd_elf_parse_eh_frame`): under `--gc-sections` the FDEs of collected
/// functions are dropped, and a CIE no surviving FDE uses is dropped with
/// them; its personality reference (`DW.ref.__gxx_personality_v0`) marks
/// nothing, so that COMDAT data and `__gxx_personality_v0` are collected.
/// (LLD 23 keeps CIEs and their references, and errors, as bald's ld.lld
/// mode does.)
/// Repro (x86-64, GNU mode): `_start` with a plain CIE, `dead` in
/// `.text.dead` with `.cfi_personality 0x9b, DW.ref.__gxx_personality_v0`
/// and an LSDA; `ld --gc-sections a.o`: GNU links (one CIE, no `.data`);
/// bald refuses "undefined symbol: __gxx_personality_v0". With a definition
/// supplied, bald keeps the second CIE, the `DW.ref` data and the
/// personality function.
/// Offender: GNU-mode `.eh_frame` GC (`crates/bald-eh-frame-live` dead-CIE
/// ranges are not applied before the personality reference roots the
/// `DW.ref` COMDAT and the undefined-symbol check).
#[test]
fn gnu_gc_drops_the_cie_and_personality_of_collected_functions() {
    let case = Case::new();
    case.assemble(
        "a.o",
        ".section .text.dead,\"ax\",@progbits\n.globl dead\ndead:\n.cfi_startproc\n\
         .cfi_personality 0x9b, DW.ref.__gxx_personality_v0\n.cfi_lsda 0x1b, .LLSDA\n ret\n.cfi_endproc\n\
         .section .gcc_except_table.dead,\"a\",@progbits\n.LLSDA: .byte 0xff, 0xff, 1, 0\n\
         .section .data.rel.local.DW.ref.__gxx_personality_v0,\"awG\",@progbits,DW.ref.__gxx_personality_v0,comdat\n\
         .weak DW.ref.__gxx_personality_v0\n.hidden DW.ref.__gxx_personality_v0\n\
         DW.ref.__gxx_personality_v0: .quad __gxx_personality_v0\n\
         .section .text._start,\"ax\",@progbits\n.globl _start\n_start:\n.cfi_startproc\n ret\n.cfi_endproc\n",
    );
    case.link("ld", &["--gc-sections", "a.o", "-o", "out"]);
    let frames = case.tool("readelf", &["-wf", "out"]);
    assert_eq!(frames.matches(" CIE").count(), 1, "GNU ld 2.44 drops the dead function's CIE:\n{frames}");
}

/// Severity: accepts-invalid (image whose pseudo-relocations are never
/// applied).
/// Rule (LLD 23 MinGW, `Writer::createRuntimePseudoRelocs`): an image with
/// runtime pseudo-relocations needs `_pei386_runtime_relocator`, looked up
/// with the target's C decoration (`__pei386_runtime_relocator` on i386,
/// `_pei386_runtime_relocator` on x64); otherwise "output image has runtime
/// pseudo relocations, but the function _pei386_runtime_relocator is
/// missing".
/// Repro: i686 `-lldmingw` link of an object defining only the undecorated
/// `_pei386_runtime_relocator` (C name `pei386_runtime_relocator`) with
/// `.long _values+12` against an llvm-dlltool import library exporting
/// `values DATA`: LLD 23 refuses; bald links.
/// Offender: `crates/bald-pe-image-relocations/src/pseudo_reloc.rs`
/// `write` and `crates/bald-pe-driver-load/src/lib.rs`
/// (`runtime_relocator_known`): both accept either spelling on any machine.
#[test]
fn lld_mingw_i386_needs_the_decorated_runtime_relocator() {
    if !have(&["clang", "llvm-dlltool"]) {
        return;
    }
    let case = Case::new();
    case.write("p.def", "LIBRARY provider.dll\nEXPORTS\nvalues DATA\n");
    case.tool("llvm-dlltool", &["-m", "i386", "-d", "p.def", "-l", "p.lib"]);
    case.write(
        "in.s",
        ".text\n.globl _entry, _pei386_runtime_relocator\n_entry:\n_pei386_runtime_relocator: ret\n.data\n.long _values+12\n",
    );
    case.tool("clang", &["-target", "i686-w64-windows-gnu", "-c", "in.s", "-o", "in.obj"]);
    let out = case.run(
        "lld-link",
        &[
            "-lldmingw",
            "/nodefaultlib",
            "/entry:entry",
            "/subsystem:console",
            "/machine:x86",
            "/safeseh:no",
            "/out:out.exe",
            "in.obj",
            "p.lib",
        ],
    );
    assert!(!out.status.success(), "LLD 23 refuses: the i386 relocator is `__pei386_runtime_relocator`");
}

/// Severity: accepts-invalid (low).
/// Rule (GNU ld 2.44 and 2.42, `ldlex.l`/`ldgram.y`): in the SCRIPT lexer
/// state `0x1234` and `1234` are INT tokens, and `ENTRY ( NAME )` takes a
/// NAME, so `ENTRY(0x1234)` is "syntax error". (LLD accepts it as a
/// symbol name, as bald's ld.lld mode does.)
/// Repro (x86-64): `ld s.o -T e.ld` with e.ld = `ENTRY(0x1234)`: GNU
/// "e.ld:1: syntax error"; bald links with entry 0x1234.
/// Offender: `crates/bald-script-parse-top/src/lib.rs` (`"ENTRY"` arms use
/// `symbol_name`, which accepts a number in GNU mode).
#[test]
fn gnu_entry_of_a_number_is_a_syntax_error() {
    let case = Case::new();
    case.assemble("s.o", ".globl _start\n.text\n_start: ret\n");
    for text in ["ENTRY(0x1234)\n", "ENTRY(1234)\n"] {
        case.write("e.ld", text);
        let out = case.run("ld", &["s.o", "-T", "e.ld", "-o", "out"]);
        assert!(!out.status.success(), "GNU ld 2.44 rejects {text:?} as a syntax error");
    }
}

/// Severity: wrong-output (hardening: ELF headers mapped executable).
/// Rule (GNU ld 2.44 and 2.42, x86-64 default `-z separate-code`): the ELF
/// and program headers sit in a read-only PT_LOAD of their own; code
/// segments never map them. With `--section-start=.far=0x300000` for an
/// executable orphan, GNU writes `R` 0x2ff000 (headers), `R E` 0x300000
/// (`.far`), `R E` 0x401000 (`.text`).
/// Repro: `ld --section-start=.far=0x300000 a.o` (`.far` `"ax"`): bald
/// writes one `R E` LOAD at 0x2ff000 holding the headers and `.far`.
/// Offender: GNU built-in segment planning for `--section-start` code below
/// the default text start (`crates/bald-layout-builtin-segments`,
/// headers' LOAD merged with the next executable section).
#[test]
fn gnu_section_start_code_below_text_keeps_headers_read_only() {
    let case = Case::new();
    case.assemble("a.o", ".globl _start\n.text\n_start: ret\n.section .far,\"ax\"\nf: ret\n");
    case.link("ld", &["--section-start=.far=0x300000", "a.o", "-o", "out"]);
    let loads = case.loads("out");
    assert_eq!(loads.first(), Some(&(0x2ff000, "R".to_owned())), "GNU ld 2.44: headers LOAD is R only: {loads:?}");
    assert!(loads.iter().any(|load| *load == (0x300000, "R E".to_owned())), "GNU ld 2.44: .far's own R E LOAD");
}

/// Severity: accepts-invalid (wrong value at run time).
/// Rule (GNU ld 2.44 and 2.42, `elf_i386_relocate_section`):
/// `R_386_GOTOFF` against an undefined (weak) symbol is refused in a shared
/// object ("relocation R_386_GOTOFF against undefined symbol `w' can not be
/// used when making a shared object"), also under `-z
/// nodynamic-undefined-weak`: the GOT-relative value would be the load
/// base, not 0. bald's GNU mode refuses the preemptible case (default) but
/// links the non-preemptible one. A34-ELFDYN-06 noted this beside its
/// repaired rule; its repair does not cover it.
/// Repro (i386): `ld -m elf_i386 -shared -z nodynamic-undefined-weak w.o`
/// with `.weak w; f: leal w@GOTOFF(%ebx),%eax`: GNU refuses; bald links.
/// Offender: `crates/bald-reloc-scan-i386/src/lib.rs` (`R_386_GOTOFF` arm:
/// the GNU refusal keys off preemptibility, not an undefined target).
#[test]
fn gnu_i386_shared_gotoff_to_an_undefined_weak_is_refused() {
    let case = Case::new();
    case.assemble_with(&["--32"], "w.o", ".weak w\n.globl f\n.text\nf: leal w@GOTOFF(%ebx),%eax\n ret\n");
    let out = case.run("ld", &["-m", "elf_i386", "-shared", "-z", "nodynamic-undefined-weak", "w.o", "-o", "w.so"]);
    assert!(!out.status.success(), "GNU ld 2.44 refuses R_386_GOTOFF against undefined `w` in -shared");
}

/// Archive exclusion localizes the selected name without overwriting a
/// stronger visibility constraint supplied by another input declaration.
#[test]
fn lld_exclude_libs_preserves_merged_input_visibility() {
    let case = Case::new();
    case.assemble(
        "main.o",
        ".globl _start, hidden_ref, protected_ref\n.hidden hidden_ref\n.protected protected_ref\n.text\n_start: ret\n.data\n.quad hidden_ref, protected_ref, default_ref\n",
    );
    case.assemble(
        "member.o",
        ".globl hidden_ref, protected_ref, default_ref\n.text\nhidden_ref: ret\nprotected_ref: ret\ndefault_ref: ret\n",
    );
    case.tool("ar", &["crs", "libmixed.a", "member.o"]);
    for (number, mode) in [&[][..], &["-pie"][..], &["-shared"][..]].into_iter().enumerate() {
        let args: Vec<_> = mode.iter().copied().chain(["main.o", "libmixed.a", "--exclude-libs=ALL", "-o"]).collect();
        for (flavor, expected) in [("reference", true), ("ld.lld", false)] {
            let image = format!("{number}-{flavor}.out");
            let mut command = if expected {
                bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::LdLld)
            } else {
                Command::new(case.dir.join(flavor))
            };
            let out = command.current_dir(&case.dir).env("BALD_CACHE", "0").args(&args).arg(&image).output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            for (name, visibility) in
                [("hidden_ref", "HIDDEN"), ("protected_ref", "PROTECTED"), ("default_ref", "DEFAULT")]
            {
                let (binding, actual, _) = case.symtab_entry(&image, name).unwrap();
                assert_eq!((binding.as_str(), actual.as_str()), ("LOCAL", visibility), "{mode:?} {name} {flavor}");
            }
        }
    }
}
