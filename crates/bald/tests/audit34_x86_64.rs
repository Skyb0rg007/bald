#![cfg(target_os = "linux")]
//! Round-34 audit of x86-64 ELF as one architecture (X86_64): GOT-load
//! relaxation forms, TLS sequences, large/medium code model, PLT flavours,
//! IFUNC and overflow checks, both personalities, against GNU ld 2.44
//! (`x86_64-linux-gnu-ld.bfd`), GNU ld 2.42 (`/usr/bin/ld`) and LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-x86-64-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `ld` (GNU personality) or `ld.lld` (LLD personality) naming bald.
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
    let out = Command::new("as").arg("--64").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link_as(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked_as(dir: &Path, personality: &str, args: &[&str]) -> Output {
    let out = link_as(dir, personality, args);
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// `objdump -d` of one function: its instructions' raw bytes, one string
/// (space-separated hex) per instruction.
fn function_bytes(image: &Path, function: &str) -> Vec<String> {
    let dump = tool("objdump", &["-d", "-w"], image);
    let header = format!("<{function}>:");
    let mut inside = false;
    let mut bytes = Vec::new();
    for line in dump.lines() {
        if line.ends_with(&header) {
            inside = true;
            continue;
        }
        if inside {
            let mut fields = line.split('\t');
            let (Some(addr), Some(raw)) = (fields.next(), fields.next()) else { break };
            if !addr.trim().trim_end_matches(':').bytes().all(|b| b.is_ascii_hexdigit()) {
                break;
            }
            bytes.push(raw.trim().to_owned());
        }
    }
    bytes
}

/// Severity: wrong-output (low: a GOT slot and, in a PIE, an
/// `R_X86_64_RELATIVE` record both references remove).
/// Reference: GNU ld 2.44 (`elf_x86_64_convert_load_reloc`) and LLD 23
/// (`X86_64::relaxGot`) relax an `R_X86_64_REX_GOTPCRELX` (and the APX
/// `R_X86_64_CODE_4_GOTPCRELX`) whose REX prefix lacks `REX.W` — a 32-bit
/// operation on `%r8d`-`%r15d` — exactly like the non-REX and REX.W forms:
/// `movl foo@GOTPCREL(%rip), %r9d` becomes `lea foo(%rip), %r9d`
/// (`44 8d 0d`) in a PIE, and outside PIC `subl`/`testl` become
/// `subl $foo, %r11d` (`41 81 eb`) / `testl $foo, %r10d` (`41 f7 c2`).
/// Repro: `movl foo@GOTPCREL(%rip), %r9d` with `foo` in `.data`; `ld -pie`
/// (or `ld.lld -pie`) → reference `44 8d 0d`, no dynamic relocation; bald
/// keeps `44 8b 0d <slot>` and an `R_X86_64_RELATIVE` for the slot. Non-PIE
/// `subl foo@GOTPCREL(%rip), %r11d` stays `44 2b 1d <slot>` in bald.
/// Offender: crates/bald-x86-got-relax/src/lib.rs `classify_gotpcrel`
/// (`REX_GOTPCRELX` arms accept only `0x48..=0x4f`, the CODE_4 arms only a
/// payload with W; anything else is `GotUse::Slot`).
#[test]
fn a34_x86_64_01_rex_gotpcrelx_without_rex_w_is_relaxed() {
    let dir = scratch("rexw");
    assemble(
        &dir,
        "a",
        ".globl _start\n_start:\n movl foo@GOTPCREL(%rip), %r9d\n ret\n.data\n.globl foo\nfoo: .quad 0\n",
    );
    assemble(
        &dir,
        "b",
        ".globl _start\n_start:\n subl foo@GOTPCREL(%rip), %r11d\n ret\n.data\n.globl foo\nfoo: .quad 0\n",
    );
    for personality in ["ld", "ld.lld"] {
        linked_as(&dir, personality, &["-pie", "a.o", "-o", "pie"]);
        let code = function_bytes(&dir.join("pie"), "_start");
        assert!(code[0].starts_with("44 8d 0d"), "{personality} -pie: {code:?}");
        let relocs = tool("readelf", &["-rW"], &dir.join("pie"));
        assert!(!relocs.contains("R_X86_64_RELATIVE"), "{personality} -pie:\n{relocs}");
        linked_as(&dir, personality, &["b.o", "-o", "exe"]);
        let code = function_bytes(&dir.join("exe"), "_start");
        assert!(code[0].starts_with("41 81 eb"), "{personality}: {code:?}");
    }
}

/// Severity: rejection (`--fatal-warnings`) / spurious diagnostic.
/// Reference: GNU ld 2.44 and 2.42 print "type and size of dynamic symbol
/// `x' are not defined" only for a *defined* untyped zero-sized dynamic
/// symbol (A34-DSOIN-08's library labels); a shared library's ordinary
/// undefined references (`call foo@PLT`, GOT loads, data words, undefined
/// weak names — and gcc's own `__gmon_start__`, `__cxa_finalize`,
/// `_ITM_*TMCloneTable` in every `gcc -shared` link) get no warning, and
/// `--fatal-warnings` links.
/// Repro: `f: call foo@PLT` with `foo` undefined; `ld -shared
/// --fatal-warnings a.o` → GNU rc 0, silent; bald warns "type and size of
/// dynamic symbol `foo' are not defined" and fails. Regression from
/// bf9c68a376 (the A34-DSOIN-08 repair).
/// Offender: crates/bald-layout-dyn-imports/src/lib.rs `classify` (the
/// warning tests `is_import`, which `dynamic_metadata` also sets for an
/// unresolved `DynamicSource::UNRESOLVED` reference).
#[test]
fn a34_x86_64_02_gnu_shared_undefined_references_do_not_warn_about_type_and_size() {
    let dir = scratch("tswarn");
    assemble(
        &dir,
        "a",
        ".text\n.globl f\nf: call foo@PLT\n mov bar@GOTPCREL(%rip), %rax\n ret\n.weak w\n.data\n.quad w\n",
    );
    let out = link_as(&dir, "ld", &["-shared", "--fatal-warnings", "a.o", "-o", "liba.so"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && !stderr.contains("type and size"), "{stderr}");
}

/// Severity: rejection (valid link refused).
/// Reference: GNU ld 2.44 links an `-shared -Bsymbolic` (or
/// `-Bsymbolic-functions`) library whose code takes a global IFUNC's address
/// PC-relatively (`lea gi(%rip), %rax`, `R_X86_64_PC32`): `-Bsymbolic` binds
/// the IFUNC locally, so the reference is the IFUNC's PLT entry (GNU keeps
/// its `JUMP_SLOT gi`/`R_X86_64_64 gi` records, as bald does). LLD 23 links
/// it under `-Bsymbolic` too, and bald's ld.lld personality agrees.
/// Repro: global `gi` (`@gnu_indirect_function`), `_start: call gi@PLT; lea
/// gi(%rip), %rax`; `ld -shared -Bsymbolic a.o` → GNU rc 0; bald "R_X86_64_PC32
/// against `gi` cannot bind to a preemptible symbol in a shared library".
/// Offender: GNU-mode x86-64 shared-library IFUNC binding in the relocation
/// scan (crates/bald-reloc-scan-x86-64, `pic_error` reached because a
/// global IFUNC stays interposable under `-Bsymbolic` in GNU mode).
#[test]
fn a34_x86_64_03_gnu_bsymbolic_pc32_to_a_global_ifunc_links() {
    let dir = scratch("bsymifunc");
    assemble(
        &dir,
        "a",
        ".globl _start, gi\n.text\n.type gi,@gnu_indirect_function\ngi: lea impl(%rip), %rax\n ret\nimpl: ret\n\
         _start:\n call gi@PLT\n lea gi(%rip), %rax\n ret\n",
    );
    for symbolic in ["-Bsymbolic", "-Bsymbolic-functions"] {
        linked_as(&dir, "ld", &["-shared", symbolic, "a.o", "-o", "liba.so"]);
    }
}

/// Severity: wrong-output (low: `-z report-relative-reloc` report).
/// Reference: GNU ld 2.44 (`elf_x86_64_relocate_section` /
/// `_bfd_x86_elf_link_report_relative_reloc`) reports every relative
/// dynamic relocation it writes, not only data words: a GOT slot's
/// `R_X86_64_RELATIVE` ("R_X86_64_RELATIVE (offset: 0x2fe0, ...) against
/// 'foo' for section '.text' in g.o") and each `R_X86_64_IRELATIVE` (data
/// words naming an IFUNC, and `.rela.plt` slots).
/// Repro: `_start: mov foo@GOTPCREL(%rip), %rax; call li@PLT` with local
/// `foo` and IFUNC `li`, `.data: .quad li`; `ld -pie --no-relax -z
/// report-relative-reloc` → GNU prints a RELATIVE line for `foo` and
/// IRELATIVE lines for `li`; bald prints nothing.
/// Offender: crates/bald-relative-report/src/lib.rs `report` (walks only
/// `abs64_sites`; GOT slots and IRELATIVE records are never listed).
#[test]
fn a34_x86_64_04_report_relative_reloc_lists_got_slots_and_irelative() {
    let dir = scratch("relreport");
    assemble(
        &dir,
        "g",
        ".globl _start\n_start: mov foo@GOTPCREL(%rip), %rax\n call li@PLT\n ret\n\
         .type li,@gnu_indirect_function\nli: ret\n.data\nfoo: .quad 0\n.quad li\n",
    );
    let out = linked_as(&dir, "ld", &["-pie", "--no-relax", "-z", "report-relative-reloc", "g.o", "-o", "g"]);
    let report = String::from_utf8_lossy(&out.stderr);
    assert!(report.contains("R_X86_64_RELATIVE") && report.contains("'foo'"), "{report}");
    assert!(report.contains("R_X86_64_IRELATIVE") && report.contains("'li'"), "{report}");
}

/// Severity: wrong-output (low: an extra RW `LOAD` segment holding an
/// unused `.got.plt`).
/// Reference: GNU ld 2.44 and 2.42 size the x86-64 `.got.plt` away when no
/// PLT entry, GOT slot or `_GLOBAL_OFFSET_TABLE_` reference survives: a
/// static link whose only GOT-type references are `R_X86_64_GOTPCRELX`/
/// `REX_GOTPCRELX` loads and calls that were all relaxed (`mov $foo`,
/// `addr32 call foo`) has no `.got`, no `.got.plt`, no
/// `_GLOBAL_OFFSET_TABLE_` and two `LOAD` segments. (A34-SCRIPTLAYOUT-04's
/// repair covers the TLS-only case; `tls_only_empty_got` bails out as soon
/// as relaxable GOT addresses exist.)
/// Repro: `_start: mov foo@GOTPCREL(%rip), %rax; call *foo@GOTPCREL(%rip)`
/// with `foo` defined in another object; `ld a.o b.o` → GNU: no `.got.plt`;
/// bald: a 24-byte `.got.plt` in a third (RW) `LOAD` and a local
/// `_GLOBAL_OFFSET_TABLE_`.
/// Offender: crates/bald-layout-dyn-got/src/lib.rs `tls_only_empty_got`
/// (`!got.no_relaxable_addresses` keeps the GNU-mode `.got.plt`).
#[test]
fn a34_x86_64_05_gnu_fully_relaxed_gotpcrelx_link_has_no_got_plt() {
    let dir = scratch("emptygotplt");
    assemble(&dir, "a", ".globl _start\n_start: mov foo@GOTPCREL(%rip), %rax\n call *foo@GOTPCREL(%rip)\n ret\n");
    assemble(&dir, "b", ".globl foo\nfoo: ret\n");
    linked_as(&dir, "ld", &["a.o", "b.o", "-o", "out"]);
    let sections = tool("readelf", &["-SW"], &dir.join("out"));
    assert!(!sections.contains(".got"), "{sections}");
    let code = function_bytes(&dir.join("out"), "_start");
    assert!(code[0].starts_with("48 c7 c0"), "{code:?}");
}

/// Severity: crash (internal invariant failure; valid link refused).
/// Reference: GNU ld 2.44 links a GOT load of a symbol defined by an
/// expression (`--defsym ab=_start+16`, or `ab = _start + 16;` in an
/// implicit script) and relaxes it (`mov $0x401010, %rax`); LLD 23 and
/// bald's ld.lld mode link it too.
/// Repro: `_start: mov ab@GOTPCREL(%rip), %rax; ret`; `ld a.o --defsym
/// ab=_start+16` (non-PIE; also `_start+0`, `ADDR(.text)+1`, any of the
/// GOTPCRELX forms) → bald "internal error: planned and emitted real
/// program-header counts differ". A plain alias (`ab=_start`), an absolute
/// number and `-pie` link.
/// Offender: GNU-mode x86-64 GOT planning for script-defined symbols: the
/// layout plans a GOT (and its segment) that relaxation of the
/// expression symbol later removes (crates/bald-layout-dyn-got,
/// segment planning in the built-in layout).
#[test]
fn a34_x86_64_06_gnu_gotpcrel_to_an_expression_symbol_links() {
    let dir = scratch("defsymexpr");
    assemble(&dir, "a", ".globl _start\n_start:\n mov ab@GOTPCREL(%rip), %rax\n ret\n");
    linked_as(&dir, "ld", &["a.o", "--defsym", "ab=_start+16", "-o", "out"]);
    let code = function_bytes(&dir.join("out"), "_start");
    assert_eq!(code[0], "48 c7 c0 10 10 40 00", "{code:?}");
}
