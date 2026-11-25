#![cfg(target_os = "linux")]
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

/// GNU ld 2.44 (`elf_x86_64_convert_load_reloc`) and LLD 23
/// (`X86_64::relaxGot`) relax an `R_X86_64_REX_GOTPCRELX` (and the APX
/// `R_X86_64_CODE_4_GOTPCRELX`) whose REX prefix lacks `REX.W` — a 32-bit
/// operation on `%r8d`-`%r15d` — exactly like the non-REX and REX.W forms:
/// `movl foo@GOTPCREL(%rip), %r9d` becomes `lea foo(%rip), %r9d`
/// (`44 8d 0d`) in a PIE, and outside PIC `subl`/`testl` become
/// `subl $foo, %r11d` (`41 81 eb`) / `testl $foo, %r10d` (`41 f7 c2`).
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

/// GNU ld 2.44 and 2.42 print "type and size of dynamic symbol `x' are not
/// defined" only for a *defined* untyped zero-sized dynamic symbol; a shared
/// library's ordinary undefined references (`call foo@PLT`, GOT loads, data
/// words, undefined weak names — and gcc's own `__gmon_start__`,
/// `__cxa_finalize`, `_ITM_*TMCloneTable` in every `gcc -shared` link) get no
/// warning, and `--fatal-warnings` links.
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

/// GNU ld 2.44 links an `-shared -Bsymbolic` (or
/// `-Bsymbolic-functions`) library whose code takes a global IFUNC's address
/// PC-relatively (`lea gi(%rip), %rax`, `R_X86_64_PC32`): `-Bsymbolic` binds
/// the IFUNC locally, so the reference is the IFUNC's PLT entry (GNU keeps
/// its `JUMP_SLOT gi`/`R_X86_64_64 gi` records, as bald does). LLD 23 links
/// it under `-Bsymbolic` too, and bald's ld.lld personality agrees.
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

/// GNU ld 2.44 (`elf_x86_64_relocate_section` /
/// `_bfd_x86_elf_link_report_relative_reloc`) reports every relative
/// dynamic relocation it writes, not only data words: a GOT slot's
/// `R_X86_64_RELATIVE` ("R_X86_64_RELATIVE (offset: 0x2fe0, ...) against
/// 'foo' for section '.text' in g.o") and each `R_X86_64_IRELATIVE` (data
/// words naming an IFUNC, and `.rela.plt` slots).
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

/// GNU ld 2.44 and 2.42 size the x86-64 `.got.plt` away when no PLT entry, GOT
/// slot or `_GLOBAL_OFFSET_TABLE_` reference survives: a static link whose only
/// GOT-type references are `R_X86_64_GOTPCRELX`/ `REX_GOTPCRELX` loads and
/// calls that were all relaxed (`mov $foo`, `addr32 call foo`) has no `.got`,
/// no `.got.plt`, no `_GLOBAL_OFFSET_TABLE_` and two `LOAD` segments.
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

/// GNU ld 2.44 links a GOT load of a symbol defined by an
/// expression (`--defsym ab=_start+16`, or `ab = _start + 16;` in an
/// implicit script) and relaxes it (`mov $0x401010, %rax`); LLD 23 and
/// bald's ld.lld mode link it too.
#[test]
fn a34_x86_64_06_gnu_gotpcrel_to_an_expression_symbol_links() {
    let dir = scratch("defsymexpr");
    assemble(&dir, "a", ".globl _start\n_start:\n mov ab@GOTPCREL(%rip), %rax\n ret\n");
    linked_as(&dir, "ld", &["a.o", "--defsym", "ab=_start+16", "-o", "out"]);
    let code = function_bytes(&dir.join("out"), "_start");
    assert_eq!(code[0], "48 c7 c0 10 10 40 00", "{code:?}");
}
