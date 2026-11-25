#![cfg(target_os = "linux")]
//! Round-6 audit of the repairs landed on main after round 5's FIXREGRESS2
//! review (source commits after `8c40fd26bf`): each test is a case one of
//! those repairs broke (an older test that passed before now fails, the
//! reference still agreeing with it) or a neighbour the repair got wrong.
//! Each names the commit it comes from. References: GNU ld 2.44 (cross
//! binutils 2.44) and 2.42 (Ubuntu), LLD 23.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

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

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn write(&self, name: &str, text: &str) -> String {
        std::fs::write(self.path(name), text).unwrap();
        name.to_owned()
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        self.write(&format!("{name}.s"), source);
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// bald run as `flavor` (a symlink name in the case directory).
    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn ok(&self, flavor: &str, args: &[&str]) -> String {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn tool(&self, tool: &str, args: &[&str]) -> String {
        let out = Command::new(tool).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{tool} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    fn symbol_value(&self, image: &str, name: &str) -> Option<u64> {
        self.tool("llvm-nm", &[image]).lines().find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() == 3 && f[2] == name).then(|| u64::from_str_radix(f[0], 16).unwrap())
        })
    }
}

/// Severity: rejection (valid link refused; the Linux arm64 kernel and
/// U-Boot scripts).
///
/// Regression from commit 3e1eb466e3 (the A34-SCRIPT3-05 repair,
/// `bald-layout-script-pass/src/lib.rs` `check_discarded_plt`): in GNU mode
/// any `/DISCARD/`ed `.dynsym` now fails "discarded output section:
/// `.dynsym'". GNU ld 2.44 and 2.42 fail ("could not find section .dynsym")
/// only while `.dynstr` survives; a script that discards the dynamic tables
/// together (`*(.dynsym .dynstr .hash .gnu.hash)`, with or without
/// `.dynamic`, as arm64 `vmlinux.lds.S` does for its `-shared -Bsymbolic`
/// link) links, leaving `.rela.dyn` with only RELATIVE rows.
/// Repro: `ld -shared a.o -T all.ld`, all.ld =
/// `SECTIONS { /DISCARD/ : { *(.dynsym) *(.dynstr) *(.dynamic) *(.hash)
/// *(.gnu.hash) } }` → GNU 2.44/2.42 rc 0; bald refuses. Also fails
/// `audit6_scripts::discarded_dynsym_leaves_rela_dyn_unlinked` and
/// `elf_gnu_backend_orphans::kernel_pie_script_places_backend_tables_without_iplt_patterns`
/// (both passed before).
#[test]
fn gnu_discarding_all_dynamic_tables_together_still_links() {
    if !have("llvm-mc") {
        return;
    }
    let case = Case::new();
    let obj = case.asm("x86_64-linux-gnu", "a", ".globl f\n.text\nf: ret\n.data\n.quad f\n");
    for script in [
        "SECTIONS { /DISCARD/ : { *(.dynsym) *(.dynstr) } }\n",
        "SECTIONS { /DISCARD/ : { *(.dynsym) *(.dynstr) *(.dynamic) *(.hash) *(.gnu.hash) } }\n",
    ] {
        case.write("all.ld", script);
        let out = case.run("ld", &["-shared", &obj, "-T", "all.ld", "-o", "out.so"]);
        assert!(out.status.success(), "GNU ld 2.44 links {script:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

/// Severity: rejection (valid link refused).
///
/// Regression from commit 3e1eb466e3 (the A34-SCRIPT3-04 repair,
/// `bald-args-script/src/lib.rs` `replace_layout`): GNU mode now refuses
/// every positional script holding `INSERT AFTER/BEFORE` ("`X' not found
/// for insert"). GNU ld 2.44 and 2.42 refuse it only where the anchor is
/// genuinely missing; with a `-T` layout, positional INSERT scripts are
/// applied like `-T` ones: `ld -T base.ld first.ld later.ld l.o` (base
/// `.text`/`.data`, first `INSERT AFTER .foo` of `.bar`, later `INSERT
/// AFTER .text` of `.foo`) links with `foo` at 0x100001, as does
/// `ld first.ld later.ld -T base.ld`. Also fails
/// `elf_insert_sort::gnu_insert_can_anchor_to_a_later_fragment` (which runs
/// the same cases against the system GNU ld and passed before).
#[test]
fn gnu_positional_insert_scripts_beside_a_t_script_still_link() {
    if !have("llvm-mc") || !have("llvm-nm") {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "l",
        ".globl _start,foo,bar,datum\n.text\n_start: ret\n.data\ndatum: .quad 11\n\
         .section .foo,\"aw\"\nfoo: .quad 7\n.section .bar,\"a\"\nbar: .byte 3\n",
    );
    case.write("base.ld", "SECTIONS { . = 0x100000; .text : { *(.text) } .data : { *(.data) } }\n");
    case.write("first.ld", "SECTIONS { .bar : { *(.bar) } } INSERT AFTER .foo;\n");
    case.write("later.ld", "SECTIONS { .foo : { *(.foo) } } INSERT AFTER .text;\n");
    for args in [["-T", "base.ld", "first.ld", "later.ld"], ["first.ld", "later.ld", "-T", "base.ld"]] {
        case.ok("ld", &[&args[..], &[&obj, "-o", "out"]].concat());
        assert_eq!(case.symbol_value("out", "foo"), Some(0x100001), "{args:?}: GNU ld 2.44");
    }
    let out = case.run("ld", &["-T", "base.ld", "later.ld", &obj, "-o", "out"]);
    assert!(!out.status.success(), "the first INSERT cannot anchor in its own preceding prefix");
}

/// Severity: wrong-output (low: a dead record in a partial link's
/// `.eh_frame`).
///
/// Incomplete A34-UNWIND-01 repair (commits 6b5cc987a0 / 4f8f3a5cb7: GNU
/// mode now drops zero-length FDEs from final links only). GNU ld 2.44 and
/// 2.42 parse and edit `.eh_frame` in `-r` links too and remove an FDE whose
/// `pc_range` is zero (x86-64 and AArch64); LLD 23 keeps it in `-r`.
/// Repro: `_start` (1 byte, FDE) plus an empty `f` in `.text.z` → `ld -r`:
/// GNU 1 FDE; bald GNU mode 2, the second covering `f..f`.
#[test]
fn gnu_partial_link_drops_zero_length_fdes() {
    if !have("llvm-mc") || !have("readelf") {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "z",
        ".text\n.globl _start\n_start:\n.cfi_startproc\nnop\n.cfi_endproc\n\
         .section .text.z,\"ax\",@progbits\nf:\n.cfi_startproc\n.cfi_endproc\n",
    );
    case.ok("ld", &["-r", &obj, "-o", "r.o"]);
    let frames = case.tool("readelf", &["-wf", "r.o"]);
    let fdes = frames.lines().filter(|line| line.contains(" FDE ")).count();
    assert_eq!(fdes, 1, "GNU ld 2.44 -r keeps only the non-empty FDE:\n{frames}");
}

/// Severity: accepts-invalid (prohibited cross reference not reported).
///
/// Over-reach of the A34-SCRIPT3-12 repair (commit 3e1eb466e3,
/// `bald-args-implicit-directives/src/lib.rs` `apply`): a positional
/// `NOCROSSREFS` script now skips every reference from objects read before
/// it. GNU ld skips only the global-symbol references it never noticed;
/// `check_local_sym_xref` walks every input's local symbols (and the section
/// symbols GAS uses for them) after the link, so `ld x.o cross.ld` with
/// `_start: .quad data_target` and a local `data_target` in `.data` still
/// fails "prohibited cross reference from .text to `.data'" (GNU ld 2.44 and
/// 2.42; a global `data_target` links). bald links. Also fails
/// `elf_script_backlog::implicit_common_allocation_and_no_cross_refs_directives_apply`
/// (passed before).
#[test]
fn gnu_positional_nocrossrefs_still_checks_earlier_local_references() {
    if !have("llvm-mc") {
        return;
    }
    let case = Case::new();
    case.write("cross.ld", "NOCROSSREFS(.text .data)\n");
    for (name, reference) in [("q", ".quad data_target"), ("m", "movl $data_target, %eax")] {
        let obj = case.asm(
            "x86_64-linux-gnu",
            name,
            &format!(".text\n.globl _start\n_start: {reference}\n.data\ndata_target: .quad 0\n"),
        );
        let out = case.run("ld", &[&obj, "cross.ld", "-o", "out"]);
        assert!(
            !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("NOCROSSREFS"),
            "{reference}: GNU ld 2.44 reports the local cross reference: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        case.write("to.ld", "NOCROSSREFS_TO(.data .text)\n");
        assert!(!case.run("ld", &[&obj, "to.ld", "-o", "out"]).status.success());
        case.write("reverse.ld", "NOCROSSREFS_TO(.text .data)\n");
        case.ok("ld", &[&obj, "reverse.ld", "-o", "out"]);
    }
}

/// Severity: rejection (valid link refused).
///
/// Regression after `8c40fd26bf` (not bisected; the shared binary from
/// `0ab308bbc7` fails, round 4's and round 5's runs passed): GNU mode
/// AArch64 `-pie --no-dynamic-linker` now refuses `adr`/`adrp` to an
/// undefined weak symbol nothing binds ("R_AARCH64_ADR_PREL_LO21 cannot
/// refer to absolute symbol `w` in a position-independent output"). GNU ld
/// 2.44 and LLD 23 link it (no loader, so the weak settles: `adr x1, w+4`
/// reaches the place plus the addend, `0x10000021`); ld.lld mode still
/// links. `-pie` with a loader is refused by all three (A34-DIAG-20), and
/// `ldr x0, w` still links. Offender: the PIC PC-relative arm of
/// `bald-reloc-scan-aarch64/src/lib.rs` (`target_is_absolute` now true for
/// the settled weak). Also fails
/// `weak_definitions::aarch64_pc_relative_references_to_an_unbound_weak_symbol`.
#[test]
fn gnu_aarch64_static_pie_adr_to_an_unbound_weak_symbol_links() {
    if !have("llvm-mc") {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "aarch64-linux-gnu",
        "w",
        ".weak w\n.text\n.globl f\n.type f,@function\nf:\nadr x1, w+4\nadrp x0, w\nret\n.size f, .-f\n",
    );
    for flavor in ["ld", "ld.lld"] {
        case.ok(flavor, &["-e", "f", "-pie", "--no-dynamic-linker", &obj, "-o", "out"]);
    }
}
