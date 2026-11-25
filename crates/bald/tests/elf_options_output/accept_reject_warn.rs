#![cfg(target_os = "linux")]
use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Assemble x86-64 `source`, marking the stack non-executable as GNU as
/// does by default (so no "missing .note.GNU-stack" warning interferes).
fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    assemble_for(dir, "x86_64-linux-gnu", name, source)
}

fn assemble_for(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, flavor: &str, args: &[&str]) -> Output {
    Command::new(bald_as(dir, flavor)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn assert_links(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(out.status.success(), "bald as {flavor} {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(dir.join("out").exists(), "bald as {flavor} {args:?} wrote no output");
}

fn assert_fails(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(
        !out.status.success(),
        "bald as {flavor} {args:?} succeeded; the reference linker fails it. stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

const START_STACK: &str = ".globl _start\n_start: ret\n";

/// GNU ld's `-w`/`--no-warnings` is documented as "Do not display
/// any warning or error messages ... This option can be used when it is
/// known that the output binary will not work, but there is still a need to
/// create it." GNU ld 2.42 (and 2.44) exit 0 and write the output for the
/// non-fatal errors it suppresses: an undefined reference, a multiple
/// definition, a DSO's undefined reference, `-z text` with a text
/// relocation. (LLD's `-w` silences warnings only; ld.lld mode is right.)
#[test]
fn gnu_no_warnings_writes_the_output_through_an_undefined_reference() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "a", ".globl _start\n_start: call foo\n");
    assert_links(&dir, "ld", &["a.o", "-w", "-o", "out"]);
}

#[test]
fn gnu_no_warnings_writes_the_output_through_a_duplicate_definition() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "a", ".globl _start\n_start: ret\n.globl x\nx: ret\n");
    assemble(&dir, "b", ".globl x\nx: ret\n");
    assert_links(&dir, "ld", &["a.o", "b.o", "--no-warnings", "-o", "out"]);
}

/// LLD 23 lists `--warn-execstack` among the GNU options it accepts and ignores
/// (no "unknown argument", no effect), so `ld.lld -z execstack --warn-execstack
/// --fatal-warnings` links silently.
#[test]
fn lld_ignores_warn_execstack() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "n", START_STACK);
    assert_links(&dir, "ld.lld", &["n.o", "-z", "execstack", "--warn-execstack", "--fatal-warnings", "-o", "out"]);
}

/// LLD 23 also ignores `--warn-shared-textrel`; with `-z notext` it writes the
/// DT_TEXTREL library without a warning.
#[test]
fn lld_ignores_warn_shared_textrel() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "tr", ".globl f\n.text\nf: movabs $g, %rax\n ret\n.data\n.globl g\ng: .quad 0\n");
    assert_links(
        &dir,
        "ld.lld",
        &["tr.o", "-shared", "-z", "notext", "--warn-shared-textrel", "--fatal-warnings", "-o", "out"],
    );
}

/// GNU ld (elflink.c `elf_link_add_object_symbols`) warns
/// "alignment 1 of normal symbol `x' in dd.o is smaller than 8 used by the
/// common definition in c.o" (plus "NOTE: alignment discrepancies can cause
/// real problems") whenever a real definition overrides a COMMON symbol and
/// the definition's section is less aligned than the common. GNU ld 2.42
/// warns without any option, so `--fatal-warnings` fails the link.
#[test]
fn gnu_warns_when_a_definition_is_less_aligned_than_the_common_it_overrides() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "s", START_STACK);
    assemble(&dir, "c", ".comm x,8,8\n");
    assemble(&dir, "dd", ".globl x\n.data\nx: .quad 1\n");
    assert_fails(&dir, "ld", &["s.o", "c.o", "dd.o", "--fatal-warnings", "-o", "out"]);
}

/// GNU ld warns "size of symbol `x' changed from 16 in c2.o to 8
/// in d8.o" (plus "NOTE: size discrepancies can cause real problems") when a
/// sized definition replaces an earlier COMMON of a different size (also a
/// DSO definition replacing a COMMON). GNU ld 2.42 warns without any
/// option, so `--fatal-warnings` fails.
#[test]
fn gnu_warns_when_a_definition_changes_the_size_of_a_common() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "s", START_STACK);
    assemble(&dir, "c2", ".comm x,16,8\n");
    assemble(&dir, "d8", ".globl x\n.data\n.p2align 3\nx: .quad 1\n.size x,8\n.type x,@object\n");
    assert_fails(&dir, "ld", &["s.o", "c2.o", "d8.o", "--fatal-warnings", "-o", "out"]);
}

/// A sized, strong `.bss` definition in a shared object is a dynamic
/// common to GNU ld 2.44 (`newdyncommon` in `_bfd_elf_merge_symbol`): it
/// merges with an object's common with no size or alignment warning, while
/// a real definition still warns and adds 2.44's note.
#[test]
fn gnu_dynamic_common_in_a_shared_object_does_not_warn() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "s", START_STACK);
    assemble(&dir, "c", ".comm ccom,16,16\n");
    assemble(&dir, "lib", ".globl ccom\n.bss\n.p2align 2\nccom: .zero 4\n.size ccom,4\n.type ccom,@object\n");
    assert!(link(&dir, "ld", &["lib.o", "-shared", "-o", "lib.so"]).status.success());
    assert_links(&dir, "ld", &["s.o", "c.o", "lib.so", "--fatal-warnings", "-o", "out"]);
    assemble(&dir, "c2", ".comm x,16,8\n");
    assemble(&dir, "d8", ".globl x\n.data\n.p2align 3\nx: .quad 1\n.size x,8\n.type x,@object\n");
    let stderr = String::from_utf8(link(&dir, "ld", &["s.o", "c2.o", "d8.o", "-o", "out2"]).stderr).unwrap();
    let size = stderr.find("size of symbol `x' changed").expect(&stderr);
    let note = stderr.find("NOTE: size discrepancies can cause real problems.").expect(&stderr);
    assert!(size < note, "{stderr}");
}

/// GNU2.44 applies its final fatal-warning policy to ignored -z options.
/// Other parse-time diagnostics keep their own positional behavior.
#[test]
fn gnu_ignored_z_warning_uses_the_final_fatal_warning_policy() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "n", START_STACK);
    let mut linkers = vec![bald_as(&dir, "ld")];
    // binutils 2.42 leaves an ignored -z option's warning unfatal.
    let since = |reference: &PathBuf| bald_test_support_base::elf_tools::gnu_ld_since(reference, (2, 44));
    match bald_test_support_elf::elf_script::system_ld_path() {
        Some(reference) if since(&reference) => linkers.push(reference),
        Some(_) => eprintln!("skipping the GNU reference: system ld predates 2.44"),
        None => {}
    }
    let cases: &[(&[&str], bool)] = &[
        (&["-z", "bogus", "--fatal-warnings"], true),
        (&["--fatal-warnings", "-z", "bogus"], true),
        (&["-z", "bogus", "--fatal-warnings", "--no-fatal-warnings"], false),
        (&["--fatal-warnings", "-z", "bogus", "--no-fatal-warnings"], false),
        (&["-z", "bogus", "--no-fatal-warnings", "--fatal-warnings"], true),
    ];
    for &(options, fatal) in cases {
        for linker in &linkers {
            let output = dir.join("out");
            let _ = std::fs::remove_file(&output);
            let result = Command::new(linker)
                .current_dir(&dir)
                .env("BALD_CACHE", "0")
                .arg("n.o")
                .args(options)
                .args(["-o", "out"])
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert_eq!(result.status.success(), !fatal, "{linker:?} {options:?}: {stderr}");
            assert_eq!(output.exists(), !fatal, "{linker:?} {options:?}: output ownership");
            assert!(stderr.contains("bogus"), "{linker:?} {options:?}: {stderr}");
        }
    }
}

/// LLD 23 (`readSymbolOrderingFile`) warns "<file>: duplicate
/// ordered symbol: _start" for a name listed twice in
/// `--symbol-ordering-file` (unless `--no-warn-symbol-ordering`); with
/// `--fatal-warnings` the link fails.
#[test]
fn lld_warns_about_a_duplicate_ordered_symbol() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "n", START_STACK);
    std::fs::write(dir.join("o.txt"), "_start\n_start\n").unwrap();
    assert_fails(&dir, "ld.lld", &["n.o", "--symbol-ordering-file=o.txt", "--fatal-warnings", "-o", "out"]);
}

fn object_with_section_type(dir: &Path, flags: &str, sh_type: &str) {
    assemble(dir, "v", &format!("{START_STACK}.section .foo,\"{flags}\",@{sh_type}\n.quad 1\n"));
}

/// LLD 23 refuses an input section whose type is a generic (below SHT_LOOS)
/// type it does not handle, alloc or not: "v.o:(.foo): unknown section type
/// 0x20" (also 0x5 SHT_HASH, 0x6 SHT_DYNAMIC, 0x13, 0x1000, 0x5fffffff), in
/// final links and `-r`, unless `--no-warn-mismatch`.
#[test]
fn lld_refuses_an_unknown_generic_section_type() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    object_with_section_type(&dir, "", "0x20");
    assert_fails(&dir, "ld.lld", &["v.o", "-o", "out"]);
    object_with_section_type(&dir, "a", "0x1000");
    assert_fails(&dir, "ld.lld", &["v.o", "-o", "out"]);
}

/// LLD 23's `--no-warn-mismatch` ("Suppress errors for certain unknown section
/// types") lets an allocated SHT_LOUSER-range input link: `ld.lld v.o
/// --no-warn-mismatch` → rc 0.
#[test]
fn lld_no_warn_mismatch_accepts_an_unknown_user_section_type() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    object_with_section_type(&dir, "a", "0x80000123");
    assert_links(&dir, "ld.lld", &["v.o", "--no-warn-mismatch", "-o", "out"]);
}

/// GNU ld 2.42 does not take an x86-64 object holding a section
/// of a type BFD does not know outside the OS range (generic 0x20, 0x1000,
/// processor 0x70000123, user 0x80000123) as an elf64-x86-64 input: "unknown
/// architecture of input file `v.o' is incompatible with i386:x86-64
/// output", rc 1, unless `--no-warn-mismatch` (then it links). bald links
/// it silently.
#[test]
fn gnu_refuses_an_unknown_section_type_without_no_warn_mismatch() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    object_with_section_type(&dir, "a", "0x1000");
    assert_fails(&dir, "ld", &["v.o", "-o", "out"]);
}

/// LLD 23 reports an undefined non-default-visibility symbol
/// ("undefined hidden symbol: foo", "undefined protected symbol: foo") with
/// `errorOrWarn`, so `--noinhibit-exec` makes it a warning and writes the
/// output (rc 0), in executables and `-shared` alike. (GNU ld 2.42 still
/// fails "hidden symbol `foo' isn't defined" under `--noinhibit-exec`; GNU
/// mode is right.) bald as ld.lld fails "hidden symbol `foo` isn't
/// defined" and writes nothing.
#[test]
fn lld_noinhibit_exec_writes_the_output_through_an_undefined_hidden_symbol() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "he", ".globl _start\n_start: call foo\n.hidden foo\n");
    assert_links(&dir, "ld.lld", &["he.o", "--noinhibit-exec", "-o", "out"]);
}

/// LLD 23 reports "unknown section type" with `errorOrWarn`, so
/// `--noinhibit-exec` makes it a warning and writes the output (rc 0).
#[test]
fn lld_noinhibit_exec_writes_the_output_through_an_unknown_section_type() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    object_with_section_type(&dir, "a", "0x80000123");
    assert_links(&dir, "ld.lld", &["v.o", "--noinhibit-exec", "-o", "out"]);
}

/// LLD 23 reports "TLS attribute mismatch: x" (a COMMON `x` in c.o and a
/// `.tbss` definition in tl.o) with `errorOrWarn`; under `--noinhibit-exec` it
/// is a warning and the output is written (rc 0). (GNU ld 2.42 fails it even
/// with `--noinhibit-exec`; GNU mode is right.)
#[test]
fn lld_noinhibit_exec_writes_the_output_through_a_tls_attribute_mismatch() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "s", START_STACK);
    assemble(&dir, "c", ".comm x,8,8\n");
    assemble(&dir, "tl", ".section .tbss,\"awT\",@nobits\n.globl x\nx: .zero 8\n");
    assert_links(&dir, "ld.lld", &["s.o", "c.o", "tl.o", "--noinhibit-exec", "-o", "out"]);
}

/// GNU ld 2.42 and LLD 23 both let `--noinhibit-exec` write the
/// output past an input of the wrong machine: GNU prints "i386 architecture
/// of input file `i3.o' is incompatible with i386:x86-64 output", LLD
/// "warning: i3.o is incompatible with s.o", and both exit 0 with the
/// output written. bald fails "object machine 3 (ELFCLASS32) does not match
/// the link's architecture X86_64" in either personality.
#[test]
fn noinhibit_exec_writes_the_output_past_an_incompatible_input() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "s", START_STACK);
    assemble_for(&dir, "i386-linux-gnu", "i3", ".globl g\ng: ret\n");
    for flavor in ["ld", "ld.lld"] {
        assert_links(&dir, flavor, &["s.o", "i3.o", "--noinhibit-exec", "-o", "out"]);
    }
}

/// GNU ld's `--no-warn-mismatch` ("Normally ld will give an error if you try to
/// link together input files that are mismatched for some reason, perhaps
/// because they have been compiled for different processors ... This option
/// tells ld that it should silently permit such possible errors") makes GNU ld
/// 2.42 link an i386 object into an x86-64 output silently (rc 0). LLD 23 still
/// refuses; ld.lld mode is right.
#[test]
fn gnu_no_warn_mismatch_permits_a_mismatched_machine() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "s", START_STACK);
    assemble_for(&dir, "i386-linux-gnu", "i3", ".globl g\ng: ret\n");
    assert_links(&dir, "ld", &["s.o", "i3.o", "--no-warn-mismatch", "-o", "out"]);
}

/// LLD 23 reports "section type mismatch for .xx" (an OS-specific type next to
/// SHT_PROGBITS) with `errorOrWarn`; `--noinhibit-exec` makes it a warning and
/// the output is written (rc 0).
#[test]
fn lld_noinhibit_exec_writes_the_output_through_a_section_type_mismatch() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "s", START_STACK);
    assemble(&dir, "y1", ".section .xx,\"a\",@0x6fffff00\n.quad 1\n");
    assemble(&dir, "y2", ".section .xx,\"a\",@progbits\n.quad 2\n");
    assert_links(&dir, "ld.lld", &["s.o", "y1.o", "y2.o", "--noinhibit-exec", "-o", "out"]);
}

/// LLD 23 reports "version script assignment of 'V1' to symbol 'nothere'
/// failed: symbol not defined" with `errorOrWarn`; under `--noinhibit-exec` it
/// is a warning and the library is written (rc 0).
#[test]
fn lld_noinhibit_exec_writes_the_output_through_an_undefined_version_script_symbol() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "f", ".globl f\nf: ret\n");
    std::fs::write(dir.join("v.map"), "V1 { global: f; nothere; local: *; };\n").unwrap();
    assert_links(&dir, "ld.lld", &["-shared", "f.o", "--version-script", "v.map", "--noinhibit-exec", "-o", "out"]);
}

/// GNU ld 2.42 `--warn-common` also reports a COMMON meeting a shared library's
/// definition: "libd8.so: warning: definition of `x' overriding common from
/// c2.o" (common first) and "c2.o: warning: common of `x' overridden by
/// definition from libd8.so" (library first).
#[test]
fn gnu_warn_common_reports_a_common_meeting_a_shared_definition() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "s", START_STACK);
    assemble(&dir, "c2", ".comm x,16,8\n");
    assemble(&dir, "d8", ".globl x\n.data\n.p2align 3\nx: .quad 1\n.size x,8\n.type x,@object\n");
    linked_library(&dir, "d8.o", "libd8.so");
    assert_fails(&dir, "ld", &["s.o", "c2.o", "./libd8.so", "--warn-common", "--fatal-warnings", "-o", "out"]);
    assert_fails(&dir, "ld", &["s.o", "./libd8.so", "c2.o", "--warn-common", "--fatal-warnings", "-o", "out"]);
}

fn linked_library(dir: &Path, object: &str, library: &str) {
    let out = link(dir, "ld", &["-shared", object, "-o", library]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// LLD 23 (`Symbol::shouldReplace`) warns "common x is overridden" under
/// `--warn-common` whenever a definition meets an existing COMMON, even a weak
/// one that then loses to the common. (GNU ld is silent here; GNU mode is
/// right.)
#[test]
fn lld_warn_common_reports_a_weak_definition_meeting_a_common() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "s", START_STACK);
    assemble(&dir, "c2", ".comm x,16,8\n");
    assemble(&dir, "wk", ".weak x\n.data\n.p2align 3\nx: .quad 1\n.size x,8\n.type x,@object\n");
    assert_fails(&dir, "ld.lld", &["s.o", "c2.o", "wk.o", "--warn-common", "--fatal-warnings", "-o", "out"]);
}

/// GNU ld 2.42 warns "<output> has a LOAD segment with RWX permissions" by
/// default for script layouts too: `-T x.ld` with `SECTIONS { .text : {
/// *(.text) } .data : { *(.data) } }` (one RWE LOAD), also with a `PHDRS`
/// command, `-shared`, and on aarch64/riscv64 GNU ld. So `--fatal-warnings`
/// fails such a link.
#[test]
fn gnu_warns_about_an_rwx_segment_from_a_linker_script() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "a", ".globl _start\n_start: ret\n.data\n.quad 2\n");
    std::fs::write(dir.join("x.ld"), "SECTIONS { .text : { *(.text) } .data : { *(.data) } }\n").unwrap();
    assert_fails(&dir, "ld", &["a.o", "-T", "x.ld", "--fatal-warnings", "-o", "out"]);
}

/// GNU ld 2.42 warns "section `.bss' type changed to PROGBITS"
/// when a script data statement (`LONG(0)`) gives a NOBITS output section
/// contents. bald converts the section the same way but says nothing.
#[test]
fn gnu_warns_when_a_data_statement_turns_bss_into_progbits() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "a", ".globl _start\n_start: ret\n.bss\n.zero 8\n");
    std::fs::write(dir.join("x.ld"), "SECTIONS { .text : { *(.text) } .bss : { *(.bss) LONG(0) } }\n").unwrap();
    assert_fails(&dir, "ld", &["a.o", "-T", "x.ld", "--no-warn-rwx-segments", "--fatal-warnings", "-o", "out"]);
}

/// GNU ld 2.42 refuses a PC-relative code reference to an undefined weak symbol
/// in a PIE whether or not any shared library is linked: x86-64 `lea w(%rip)` →
/// "relocation R_X86_64_PC32 against undefined symbol `w' can not be used when
/// making a PIE object; recompile with -fPIE" (also with `-z
/// nodynamic-undefined-weak`, `--no-dynamic-linker`); AArch64 `adrp x0, w` →
/// "relocation R_AARCH64_ADR_PREL_PG_HI21 against symbol `w' which may bind
/// externally can not be used when making a shared object".
#[test]
fn gnu_pie_refuses_pc_relative_code_reference_to_undefined_weak_without_shared_inputs() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "xw", ".globl _start\n_start: lea w(%rip), %rax\n.weak w\n");
    assert_fails(&dir, "ld", &["xw.o", "-pie", "-o", "out"]);
    assemble_for(&dir, "aarch64-linux-gnu", "aw", ".globl _start\n_start: adrp x0, w\n add x0, x0, :lo12:w\n.weak w\n");
    assert_fails(&dir, "ld", &["aw.o", "-pie", "-o", "out"]);
}

/// LLD 23 unlinks the existing output file when it opens the new one
/// (`Writer::openFile` → `unlinkAsync`), after layout and before relocations
/// are applied. An error found while writing (a relocation out of range)
/// therefore leaves no output at all; only errors found before that
/// (undefined/duplicate symbols) keep the previous file. (GNU mode removes it,
/// as GNU ld does.)
#[test]
fn lld_write_time_error_removes_the_previous_output() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "ov", ".globl _start\n_start: movl $big, %eax\n");
    std::fs::write(dir.join("out"), "old").unwrap();
    let out = link(&dir, "ld.lld", &["ov.o", "--defsym", "big=0x100000000", "-o", "out"]);
    assert!(!out.status.success(), "the link must fail: {}", String::from_utf8_lossy(&out.stderr));
    assert!(!dir.join("out").exists(), "LLD 23 has unlinked the previous output by the time the overflow is found");
}

/// GNU ld 2.42 gives "warning: fn.o: missing .note.GNU-stack section implies
/// executable stack" (and the deprecation NOTE) in a relocatable link too, when
/// another input has a `.note.GNU-stack`; the `-r` output's note becomes `X` in
/// both linkers.
#[test]
fn gnu_relocatable_link_warns_about_a_missing_stack_note() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "s", START_STACK);
    let src = dir.join("fn.s");
    std::fs::write(&src, ".globl f\nf: ret\n").unwrap();
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "x86_64-linux-gnu"])
        .arg(&src)
        .arg("-o")
        .arg(dir.join("fn.o"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_fails(&dir, "ld", &["-r", "s.o", "fn.o", "--fatal-warnings", "-o", "out"]);
}

/// GNU ld 2.42 reports `--orphan-handling=error` orphans ("error: unplaced
/// orphan section `.foo' from `a.o'") as non-fatal errors, so
/// `--noinhibit-exec` writes the output and exits 0 (built-in layout and `-T`
/// scripts alike). (LLD 23 still fails with a script; ld.lld mode is right.)
#[test]
fn gnu_noinhibit_exec_writes_the_output_through_orphan_handling_error() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    assemble(&dir, "a", ".globl _start\n_start: ret\n.section .foo,\"a\"\n.quad 1\n");
    assert_links(&dir, "ld", &["a.o", "--orphan-handling=error", "--noinhibit-exec", "-o", "out"]);
}
