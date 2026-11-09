#![cfg(target_os = "linux")]
//! Round-8 audit of the repairs landed on main after FIXREGRESS5's base
//! (source commits after `0d6ae9922b`, checked on `8a565b92a7`): each test is
//! a case one of those repairs broke, or a neighbour of the repaired rule the
//! repair does not cover. Each names the commit it comes from. References:
//! GNU ld 2.44 (Ubuntu cross binutils 2.44) and 2.42 (Ubuntu).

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
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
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
        self.write(&format!("{name}.s"), source);
        self.tool("as", &[&format!("{name}.s"), "-o", name]);
    }

    /// Assemble `source` for `triple` with llvm-mc into `name`.
    fn assemble_for(&self, triple: &str, name: &str, source: &str) {
        self.write(&format!("{name}.s"), source);
        self.tool("llvm-mc", &["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", name]);
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(self.dir.join("ld")).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    /// Link with bald's GNU personality; return its stderr.
    fn link(&self, args: &[&str]) -> String {
        let out = self.run(args);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "ld {args:?}: {stderr}");
        stderr
    }
}

/// Severity: wrong-diagnostic (spurious warning; a valid link fails under
/// `--fatal-warnings`).
///
/// Reference: GNU ld 2.44 and 2.42 (`elflink.c`) warn "type and size of
/// dynamic symbol `x' are not defined" only for a shared library's own
/// untyped zero-sized definition, and not once any object calls it through
/// the PLT (x86-64 `call nt@PLT`/`jmp nt`, AArch64 `bl`/`b`: no warning, even
/// beside a GOT load of the same name; a GOT load or data word alone warns).
/// Repro: (1) `ld -shared u.o` where u.o calls `foo@PLT` and loads
/// `bar@GOTPCREL` with no library defining either: GNU silent, bald warns for
/// both (so `-shared --fatal-warnings` fails); (2) `ld m.o libl.so` where m.o
/// only calls `nt@PLT` and libl.so defines `nt` as a bare label: GNU silent,
/// bald warns. Over-reach of the A34-DSOIN-08 repair (`bf9c68a376`).
/// Offending code: `crates/bald-layout-dyn-imports/src/lib.rs` `classify`
/// (warns for any `is_import`, including `DynamicSource::UNRESOLVED`, and
/// ignores `RefFlags::PLT_CALL`).
#[test]
fn gnu_untyped_dynamic_symbol_warning_skips_unresolved_and_called_names() {
    let case = Case::new();
    case.assemble("u.o", " .text\n.globl f\nf: call foo@PLT\n mov bar@GOTPCREL(%rip), %rax\n ret\n");
    let stderr = case.link(&["-shared", "--fatal-warnings", "u.o", "-o", "u.so"]);
    assert!(!stderr.contains("type and size"), "unresolved imports of -shared output: {stderr}");

    case.assemble("lib.o", " .data\n.globl nt\nnt: .quad 1\n");
    case.link(&["-shared", "lib.o", "-o", "libl.so"]);
    case.assemble("call.o", " .text\n.globl _start\n_start: call nt@PLT\n jmp nt\n");
    let stderr = case.link(&["call.o", "libl.so", "-o", "call"]);
    assert!(!stderr.contains("type and size"), "called untyped library symbol: {stderr}");
    // The repaired case still warns.
    case.assemble("got.o", " .text\n.globl _start\n_start: mov nt@GOTPCREL(%rip), %rax\n");
    let stderr = case.link(&["got.o", "libl.so", "-o", "got"]);
    assert!(stderr.contains("type and size of dynamic symbol `nt' are not defined"), "{stderr}");
}

/// Severity: wrong-diagnostic (spurious warning; a valid link fails under
/// `--fatal-warnings`).
///
/// Reference: GNU ld 2.44 and 2.42 (`ldelf_after_open`,
/// `ldelf_stat_needed`) give "NAME.so.X, needed by L, may conflict with
/// NAME.so.Y" only while loading what the DT_NEEDED search found for an
/// entry, once per entry name: never for an entry a library on the command
/// line answers, nor for one the search did not find (that one only gets
/// "not found"). Repro: libA.so and libB.so need libfoo.so.1;
/// (1) `ld m.o libA.so libfoo.so.2 libfoo.so.1`: GNU silent, bald warns;
/// (2) `ld m.o libA.so libfoo.so.2` with libfoo.so.1 nowhere: GNU only "not
/// found", bald adds "may conflict"; (3) `ld m.o libA.so libB.so libfoo.so.2
/// -rpath-link d1`: GNU warns once (libA.so), bald twice. Over-reach of the
/// A34-DSOIN-09 repair (`c21096a366`). Offending code:
/// `crates/bald-layout-dyn-refs/src/lib.rs` `version_conflicts` (walks every
/// kept library's every DT_NEEDED name).
#[test]
fn gnu_needed_version_conflict_warning_follows_the_search() {
    let case = Case::new();
    for dir in ["d1", "d2"] {
        std::fs::create_dir(case.dir.join(dir)).unwrap();
    }
    case.assemble("foo.o", ".globl foo\n.type foo,@function\nfoo: ret\n");
    case.link(&["-shared", "-soname", "libfoo.so.1", "foo.o", "-o", "d1/libfoo.so.1"]);
    case.link(&["-shared", "-soname", "libfoo.so.2", "foo.o", "-o", "d2/libfoo.so.2"]);
    for user in ["a", "b"] {
        case.assemble(&format!("{user}.o"), &format!(".globl {user}\n.type {user},@function\n{user}: jmp foo@PLT\n"));
        let soname = format!("lib{}.so", user.to_uppercase());
        case.link(&["-shared", "-soname", &soname, &format!("{user}.o"), "d1/libfoo.so.1", "-o", &soname]);
    }
    case.assemble("m.o", ".globl _start\n_start: call a@PLT\n call foo@PLT\n");
    case.assemble("mab.o", ".globl _start\n_start: call a@PLT\n call b@PLT\n call foo@PLT\n");

    let stderr = case.link(&["m.o", "libA.so", "d2/libfoo.so.2", "d1/libfoo.so.1", "-o", "both"]);
    assert!(!stderr.contains("may conflict"), "libfoo.so.1 is on the command line: {stderr}");

    let stderr = case.link(&["m.o", "libA.so", "d2/libfoo.so.2", "-o", "missing"]);
    assert!(stderr.contains("libfoo.so.1, needed by libA.so, not found"), "{stderr}");
    assert!(!stderr.contains("may conflict"), "libfoo.so.1 was not found: {stderr}");

    let stderr = case.link(&["mab.o", "libA.so", "libB.so", "d2/libfoo.so.2", "-rpath-link", "d1", "-o", "twice"]);
    assert_eq!(
        stderr.matches("may conflict").count(),
        1,
        "GNU warns once, for the first library needing libfoo.so.1: {stderr}"
    );
    assert!(stderr.contains("libfoo.so.1, needed by libA.so, may conflict with libfoo.so.2"), "{stderr}");
}

/// Severity: wrong-diagnostic (spurious warning under weak/common
/// definitions; a missing one for a kept --as-needed library).
///
/// Reference: GNU ld 2.44 and 2.42 warn "type of symbol `foo' changed from
/// 2 to 1 in c.o" when a regular definition replaces a shared one of
/// another type, but `_bfd_elf_merge_symbol` sets `type_change_ok` when
/// either definition is weak, and a common takes over a library's function
/// silently; an --as-needed library counts once the link keeps it (its
/// symbols stay loaded). Repro (x86-64, library `foo` FUNC, object `foo`
/// OBJECT): `ld m.o libf.so cw.o` (weak object definition), `ld m.o libf.so
/// cc.o` (`.comm foo`), `ld m.o libw.so co.o` (the library's `foo` weak):
/// GNU silent, bald warns; `ld mb.o --as-needed libl2.so co.o` (mb.o needs
/// libl2.so's `bar`): GNU warns, bald silent. Incomplete A34-DSOIN-11 repair
/// (`c21096a366`). Offending code: `crates/bald-resolve-dso-types/src/lib.rs`
/// `apply` (`conflict(kind, symbol.sym_type) && !libraries[provider].as_needed`:
/// no rank or weakness test, every --as-needed library skipped).
#[test]
fn gnu_shared_type_change_warning_follows_weakness_and_kept_as_needed_libraries() {
    let case = Case::new();
    let definition = |name: &str, bind: &str, kind: &str, extra: &str| {
        case.assemble(name, &format!(" .data\n .{bind} foo\n .type foo,@{kind}\n .size foo,8\n{extra}foo: .quad 1\n"));
    };
    definition("lf.o", "globl", "function", "");
    definition("lw.o", "weak", "function", "");
    definition("l2.o", "globl", "function", " .globl bar\n .type bar,@object\nbar: .quad 2\n");
    definition("co.o", "globl", "object", "");
    definition("cw.o", "weak", "object", "");
    case.assemble("cc.o", " .comm foo,8,8\n");
    case.assemble("m.o", ".globl _start\n_start: ret\n");
    case.assemble("mb.o", ".globl _start\n_start: mov bar@GOTPCREL(%rip), %rax\n");
    for (input, library) in [("lf.o", "libf.so"), ("lw.o", "libw.so"), ("l2.o", "libl2.so")] {
        case.link(&["-shared", input, "-o", library]);
    }
    // The repaired case still warns.
    let stderr = case.link(&["m.o", "libf.so", "co.o", "-o", "plain"]);
    assert!(stderr.contains("type of symbol `foo' changed from 2 to 1 in co.o"), "{stderr}");
    for inputs in [["m.o", "libf.so", "cw.o"], ["m.o", "libf.so", "cc.o"], ["m.o", "libw.so", "co.o"]] {
        let mut args = inputs.to_vec();
        args.extend(["-o", "silent"]);
        let stderr = case.link(&args);
        assert!(!stderr.contains("type of symbol"), "{inputs:?}: GNU ld does not warn: {stderr}");
    }
    let stderr = case.link(&["mb.o", "--as-needed", "libl2.so", "co.o", "-o", "kept"]);
    assert!(
        stderr.contains("type of symbol `foo' changed from 2 to 1 in co.o"),
        "the kept --as-needed library's FUNC foo is replaced: {stderr}"
    );
}

/// Severity: rejection (ppc64: valid GNU link refused) / wrong-diagnostic
/// (ARM: missing warning).
///
/// Reference: GNU ld 2.44 (2.42 too for ppc64) treats a weak library object
/// `wv` whose strong alias `pv` at the same address is protected as it
/// treats `pv` itself, per back end: x86-64, i386 and AArch64 refuse "copy
/// relocation against non-copyable protected symbol"; ARM, RISC-V, s390x and
/// SPARC64 copy `pv` with "copy reloc against protected `pv' is dangerous";
/// ppc64 and ppc32 keep dynamic text relocations (`R_PPC64_ADDR16_HA/_LO`
/// against `wv`) and no copy. Bald does each of those for a direct reference
/// to `pv`, but for `wv` it refuses on ppc64 (and m68k, LoongArch), copies
/// `wv` without the warning on ARM/RISC-V/s390x/SPARC64 and copies it on
/// ppc32. Repro: ppc64le `lis 3,wv@ha; lwz 3,wv@l(3)` against the library,
/// `ld -no-pie`: GNU links, bald fails; ARM `movw/movt r0, wv`: GNU warns,
/// bald silent. Incomplete A34-DSOIN-13 repair (`bf9c68a376`, x86/AArch64
/// rule applied without the per-arch `protected::gnu` back end policy).
/// Offending code: `crates/bald-layout-dyn-info/src/aliases.rs`
/// `build_copy_aliases`.
#[test]
fn gnu_weak_alias_of_a_protected_library_object_follows_the_back_end() {
    let case = Case::new();
    let library = " .data\n .globl pv\n .protected pv\n .weak wv\n .type pv,%object\n .type wv,%object\n \
                   .size pv,4\n .size wv,4\npv:\nwv: .long 5\n";

    case.assemble_for("powerpc64le-linux-gnu", "ppc-lib.o", library);
    case.link(&["-shared", "ppc-lib.o", "-o", "libppc.so"]);
    case.assemble_for(
        "powerpc64le-linux-gnu",
        "ppc.o",
        " .text\n.globl _start\n_start: lis 3, wv@ha\n lwz 3, wv@l(3)\n",
    );
    let out = case.run(&["-no-pie", "ppc.o", "libppc.so", "-o", "ppc"]);
    assert!(
        out.status.success(),
        "GNU ld 2.44 keeps R_PPC64_ADDR16_HA/LO against wv: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let relocations = case.tool("readelf", &["-rW", "ppc"]);
    assert!(!relocations.contains("R_PPC64_COPY"), "{relocations}");

    case.assemble_for("armv7a-linux-gnueabihf", "arm-lib.o", library);
    case.link(&["-shared", "arm-lib.o", "-o", "libarm.so"]);
    case.assemble_for(
        "armv7a-linux-gnueabihf",
        "arm.o",
        " .text\n.globl _start\n_start: movw r0, #:lower16:wv\n movt r0, #:upper16:wv\n",
    );
    let stderr = case.link(&["arm.o", "libarm.so", "-o", "arm"]);
    assert!(
        stderr.contains("copy reloc against protected") && stderr.contains("is dangerous"),
        "GNU ld 2.44 warns as for a direct reference to pv: {stderr}"
    );
}
