#![cfg(target_os = "linux")]
//! Round-30 audit of the GNU LTO post-plugin rescan repairs (25c096b47,
//! 0bace1689, 78cde9b62, f6bfae5c1): neighbouring archive layouts,
//! reduced and checked against GNU ld 2.44.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// A scratch directory with `bald/ld` and, when installed, `ref/ld` (GNU ld
/// 2.44), for `gcc -B<dir>/`.
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for sub in ["bald", "ref"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::os::unix::fs::symlink(bald_executable(), dir.join("bald").join("ld")).unwrap();
        if gnu_ld().is_file() {
            std::os::unix::fs::symlink(gnu_ld(), dir.join("ref").join("ld")).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn write(&self, file: &str, text: &str) {
        std::fs::write(self.dir.join(file), text).unwrap();
    }

    /// Write `file` and compile it with `gcc -O1 <flags> -c`.
    fn compile(&self, flags: &[&str], file: &str, text: &str) {
        self.write(file, text);
        ok(Command::new("gcc").arg("-O1").args(flags).args(["-c", file]).current_dir(&self.dir), "gcc");
    }

    /// `gcc -shared <object> -o <library>` with the system linker.
    fn shared(&self, object: &str, library: &str) {
        ok(
            Command::new("gcc")
                .args(["-shared", object, &format!("-Wl,-soname,{library}"), "-o", library])
                .current_dir(&self.dir),
            "gcc -shared",
        );
    }

    fn ar(&self, archive: &str, members: &[&str]) {
        ok(Command::new("ar").arg("rcs").arg(archive).args(members).current_dir(&self.dir), "ar");
    }

    /// Link `args` with `gcc -B<linker>/ -o <out>`.
    fn link(&self, linker: &str, out: &str, args: &[&str]) {
        ok(
            Command::new("gcc")
                .arg(format!("-B{}/", self.dir.join(linker).display()))
                .args(["-o", out])
                .args(args)
                .env("BALD_CACHE", "0")
                .current_dir(&self.dir),
            &format!("{linker} link of {out}"),
        );
    }

    /// Run `program` (in the case directory, finding its libraries there).
    fn run(&self, program: &str) -> String {
        let out = Command::new(self.dir.join(program))
            .env("LD_LIBRARY_PATH", &self.dir)
            .current_dir(&self.dir)
            .output()
            .unwrap();
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    }

    /// The `libL*.so` entries of `out`'s `DT_NEEDED`, in order.
    fn needed(&self, out: &str) -> Vec<String> {
        let dynamic = ok(Command::new("readelf").args(["-dW", out]).current_dir(&self.dir), "readelf -d");
        String::from_utf8_lossy(&dynamic.stdout)
            .lines()
            .filter(|line| line.contains("(NEEDED)"))
            .filter_map(|line| line.split('[').nth(1)?.split(']').next().map(str::to_owned))
            .filter(|name| name.starts_with("libL"))
            .collect()
    }

    fn reference(&self) -> bool {
        gnu_ld().is_file()
    }
}

fn have_gcc_lto(dir: &Path) -> bool {
    std::fs::write(dir.join("probe.c"), "int probe(void) { return 0; }\n").unwrap();
    let ok = Command::new("gcc")
        .args(["-flto", "-c", "probe.c", "-o", "probe.o"])
        .current_dir(dir)
        .output()
        .is_ok_and(|out| out.status.success());
    if !ok {
        eprintln!("skipping: gcc -flto unavailable");
    }
    ok
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// using a static library whose extracted member has an optional (weak)
/// hook that a later member of the same archive and a later shared library
/// both define; neighbour of the 0bace1689/25c096b47 repair of
/// `audit26_seeds::gnu_post_plugin_rescan_extracts_a_member_for_a_weak_reference_to_a_shared_definition`).
///
/// GNU ld's post-plugin rescan extracts a member for a weak reference that a
/// later shared library defines only when that member was read before the
/// weakly referencing member: with `libA.a` = `h.o`, `g.o` it extracts `h.o`
/// (the repaired case), with `libA.a` = `g.o`, `h.o` it does not, exactly as
/// with `h.o` in a separate archive after `libA.a` (`-lA -lH -lL`, which
/// bald already matches). For `gcc -flto m.o -L. -lA -lL` with
/// `libA.a` = `g.o h.o`, GNU ld 2.44 prints `ctor g`, `L:h` and leaves `h`
/// an undefined weak import. bald's GNU personality now extracts `h.o`
/// too (`ctor g`, `ctor h`, `A:h`, `h` defined and exported): an extra
/// member's constructor runs and the library's hook is overridden.
/// The same happens for `h.o` in a later archive of the same group
/// (`--start-group -lA -lH --end-group -lL`, also with `-lL` inside the
/// group, where GNU ld leaves `h.o` out as well), `-shared`, thin
/// archives, a fat `h.o`, clang's LLVMgold, AArch64 and RISC-V.
/// Likely: crates/bald-lto-rescan/src/lib.rs (`weak_member_references`
/// compares the candidate member's archive rank with the referrer's,
/// `member.rank <= rank`, so every member of the referrer's own archive
/// qualifies whatever its position; 25c096b47 introduced read positions
/// only for the DSO side).
#[test]
fn gnu_post_plugin_rescan_weak_reference_skips_a_later_member_of_the_same_archive() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &["-fPIC"],
        "l.c",
        "const char *h(void) { return \"L:h\"; }\nconst char *k(void) { return \"L:k\"; }\n",
    );
    case.shared("l.o", "libL.so");
    case.compile(
        &[],
        "h.c",
        "#include <stdio.h>\nconst char *h(void) { return \"A:h\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor h\"); }\n",
    );
    case.compile(
        &[],
        "g.c",
        "#include <stdio.h>\nextern const char *h(void) __attribute__((weak));\nconst char *k(void);\n\
         const char *g(void) { return h ? h() : k(); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor g\"); }\n",
    );
    case.ar("libA.a", &["g.o", "h.o"]);
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *g(void);\nint main(void) { puts(g()); return 0; }\n",
    );
    let args = ["-no-pie", "-flto", "m.o", "-L.", "-lA", "-lL"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "ctor g\nL:h\n", "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "ctor g\nL:h\n", "h.o follows g.o in libA.a: the rescan leaves it out");
    case.ar("libBefore.a", &["h.o", "g.o"]);
    case.ar("libAfter.a", &["g.o", "h.o"]);
    case.ar("libH.a", &["h.o"]);
    case.ar("libG.a", &["g.o"]);
    for (libraries, expected) in [
        (vec!["-lBefore", "-lL"], "ctor g\nctor h\nA:h\n"),
        (vec!["-lAfter", "-lL"], "ctor g\nL:h\n"),
        (vec!["-Wl,--start-group", "-lH", "-lG", "-Wl,--end-group", "-lL"], "ctor g\nctor h\nA:h\n"),
        (vec!["-Wl,--start-group", "-lG", "-lH", "-Wl,--end-group", "-lL"], "ctor g\nL:h\n"),
    ] {
        let mut args = vec!["-no-pie", "-flto", "m.o", "-L."];
        args.extend(libraries);
        if case.reference() {
            case.link("ref", "control-ref", &args);
            assert_eq!(case.run("control-ref"), expected, "{args:?}");
        }
        case.link("bald", "control", &args);
        assert_eq!(case.run("control"), expected, "{args:?}");
    }
}

/// The common inputs of the weak-hook cases: `libL.so` defines `h` and `k`,
/// `g.o` (native, constructor `ctor g`) weakly references `h` and calls
/// `k`, `h.c` defines `h` (constructor `ctor h`), IR `m.o` calls `g`.
fn weak_hook_inputs(case: &Case) {
    case.compile(
        &["-fPIC"],
        "l.c",
        "const char *h(void) { return \"L:h\"; }\nconst char *k(void) { return \"L:k\"; }\n",
    );
    case.shared("l.o", "libL.so");
    case.write(
        "h.c",
        "#include <stdio.h>\nconst char *h(void) { return \"A:h\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor h\"); }\n",
    );
    case.compile(
        &[],
        "g.c",
        "#include <stdio.h>\nextern const char *h(void) __attribute__((weak));\nconst char *k(void);\n\
         const char *g(void) { return h ? h() : k(); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor g\"); }\n",
    );
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *g(void);\nint main(void) { puts(g()); return 0; }\n",
    );
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// linking a static library with `--whole-archive` whose member has an
/// optional (weak) hook that an earlier static library and a later shared
/// library both define; neighbour of the 0bace1689 repair, found by the
/// round-30 rescan probe matrix).
///
/// GNU ld's post-plugin rescan treats a weak reference from a
/// `--whole-archive` member like one from a member extracted for a
/// reference: in `gcc -flto m.o -L. -lH -Wl,--whole-archive -lA
/// -Wl,--no-whole-archive -lL` (`libH.a` = `h.o`, `libA.a` = `g.o`) GNU
/// ld 2.44 extracts `h.o` and prints `ctor g`, `ctor h`, `A:h`, exactly as
/// without `--whole-archive` (which bald matches). bald's GNU personality
/// leaves `h.o` out (`ctor g`, `L:h`): the hook binds to the library and
/// the static library's constructor never runs. Also with `-shared`, a fat
/// `h.o`, and `libH.a` repeated after `libL.so`.
/// Likely: crates/bald-lto-resolution/src/lib.rs (`record_symbols` records
/// `rescan_weak` only for `object.origin.extraction_order() != 0`, which
/// leaves out `--whole-archive` members, so
/// `bald_lto_rescan::weak_member_references` never sees the referrer).
#[test]
fn gnu_post_plugin_rescan_honours_a_weak_reference_from_a_whole_archive_member() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    weak_hook_inputs(&case);
    case.compile(&[], "h.c", &std::fs::read_to_string(case.dir.join("h.c")).unwrap());
    case.ar("libH.a", &["h.o"]);
    case.ar("libA.a", &["g.o"]);
    let plain = ["-flto", "m.o", "-L.", "-lH", "-lA", "-lL"];
    let whole = ["-flto", "m.o", "-L.", "-lH", "-Wl,--whole-archive", "-lA", "-Wl,--no-whole-archive", "-lL"];
    if case.reference() {
        case.link("ref", "plain-ref.out", &plain);
        assert_eq!(case.run("plain-ref.out"), "ctor g\nctor h\nA:h\n", "GNU ld 2.44");
        case.link("ref", "ref.out", &whole);
        assert_eq!(case.run("ref.out"), "ctor g\nctor h\nA:h\n", "GNU ld 2.44 --whole-archive");
    }
    case.link("bald", "plain.out", &plain);
    assert_eq!(case.run("plain.out"), "ctor g\nctor h\nA:h\n", "the repaired extracted-member case");
    case.link("bald", "bald.out", &whole);
    assert_eq!(case.run("bald.out"), "ctor g\nctor h\nA:h\n", "a --whole-archive member's weak reference counts too");
    for args in [
        vec!["-pie", "-flto", "m.o", "-L.", "-lH", "-Wl,--whole-archive", "-lA", "-Wl,--no-whole-archive", "-lL"],
        vec![
            "-no-pie",
            "-flto",
            "m.o",
            "-L.",
            "-lH",
            "-Wl,--whole-archive",
            "-lA",
            "-Wl,--no-whole-archive",
            "-lL",
            "-lH",
        ],
    ] {
        if case.reference() {
            case.link("ref", "control-ref", &args);
            let expected = case.run("control-ref");
            case.link("bald", "control", &args);
            assert_eq!(case.run("control"), expected, "{args:?}");
        }
    }
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// whose static libraries were built with `-ffat-lto-objects`, as
/// distributions do for LTO-built archives; a member has an optional
/// (weak) hook that an earlier fat member and a later shared library both
/// define; neighbour of the 0bace1689 and 78cde9b62 repairs, found by the
/// round-30 rescan probe matrix).
///
/// A fat LTO member that only GNU ld's post-plugin rescan extracts is
/// linked from its native code (the 78cde9b62 rule), and the rescan
/// extracts it for a shared-defined weak reference just as a plain native
/// member: with `libH.a` = fat `h.o`, `libA.a` = `g.o`, `gcc -flto m.o -L.
/// -lH -lA -lL` (also `libA.a` = fat `h.o`, `g.o`), GNU ld 2.44 prints
/// `ctor g`, `ctor h`, `A:h`, as with a non-fat `h.o` (which bald
/// matches). bald's GNU personality leaves the fat `h.o` out (`ctor g`,
/// `L:h`). `-no-pie`, `-pie`, thin archives, `--whole-archive` `-lA` and
/// AArch64 behave the same; with `-shared` both linkers extract it.
/// Likely: crates/bald-lto-rescan/src/lib.rs (`weak_member_references`
/// considers only unread native `RawInput::Member`s with plain
/// definitions; a fat member's symbols are summarised as an LTO unit and
/// never offered as a provider).
#[test]
fn gnu_post_plugin_rescan_extracts_a_fat_lto_member_for_a_weak_reference_to_a_shared_definition() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    weak_hook_inputs(&case);
    case.compile(&["-flto", "-ffat-lto-objects"], "h.c", &std::fs::read_to_string(case.dir.join("h.c")).unwrap());
    case.ar("libH.a", &["h.o"]);
    case.ar("libA.a", &["g.o"]);
    let args = ["-no-pie", "-flto", "m.o", "-L.", "-lH", "-lA", "-lL"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "ctor g\nctor h\nA:h\n", "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "ctor g\nctor h\nA:h\n", "the fat h.o is extracted on the rescan");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// linking `--start-group` static libraries and the shared library that
/// defines an optional (weak) hook, as projects do to resolve mutual
/// dependencies; the hook's static definition is an LTO (`-flto`) member;
/// neighbour of the 25c096b47 group repair, found by the round-30 rescan
/// probe matrix).
///
/// Inside a group GNU ld also extracts an LTO member for the weak hook a
/// later group member's shared library defines, and claims it as IR, so
/// its code joins the LTO output before the native members: with
/// `libH.a` = IR `h.o`, `libA.a` = native `g.o`, `gcc -flto m.o -L.
/// -Wl,--start-group -lH -lA -lL -Wl,--end-group`, GNU ld 2.44 prints
/// `ctor h`, `ctor g`, `A:h` (a native `h.o` is extracted as well, which
/// bald matches; without the group GNU leaves an IR-only `h.o` out, as
/// bald does). bald's GNU personality leaves the IR `h.o` out (`ctor g`,
/// `L:h`). Also with `-shared`, `libH.a` repeated after the group's
/// archives, and a fat `h.o` (bald extracts the fat member for `-shared`
/// but places it after `g.o`), AArch64 and RISC-V.
/// Likely: crates/bald-lto-rescan/src/lib.rs / crates/bald-link-lto
/// (the weak shared-definition demand is only applied after code
/// generation, to native members, so an IR provider in the group is
/// never offered to the plugin).
#[test]
fn gnu_group_extracts_an_ir_member_for_a_weak_reference_to_a_shared_definition() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    weak_hook_inputs(&case);
    case.compile(&["-flto"], "h.c", &std::fs::read_to_string(case.dir.join("h.c")).unwrap());
    case.ar("libH.a", &["h.o"]);
    case.ar("libA.a", &["g.o"]);
    let args = ["-flto", "m.o", "-L.", "-Wl,--start-group", "-lH", "-lA", "-lL", "-Wl,--end-group"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "ctor h\nctor g\nA:h\n", "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "ctor h\nctor g\nA:h\n", "the group supplies the IR h.o for the weak hook");
    for (tag, libraries) in [("later-member", ["-lA", "-lH", "-lL"]), ("earlier-shared", ["-lL", "-lH", "-lA"])] {
        let args =
            ["-flto", "m.o", "-L.", "-Wl,--start-group", libraries[0], libraries[1], libraries[2], "-Wl,--end-group"];
        let reference = format!("{tag}-ref.out");
        let actual = format!("{tag}-bald.out");
        if case.reference() {
            case.link("ref", &reference, &args);
            assert_eq!(case.run(&reference), "ctor g\nL:h\n", "GNU ld 2.44: {tag}");
        }
        case.link("bald", &actual, &args);
        assert_eq!(case.run(&actual), "ctor g\nL:h\n", "a passed weak hook does not claim IR: {tag}");
    }
    let ungrouped = ["-flto", "m.o", "-L.", "-lH", "-lA", "-lL"];
    if case.reference() {
        case.link("ref", "ungrouped-ref.out", &ungrouped);
        assert_eq!(case.run("ungrouped-ref.out"), "ctor g\nL:h\n");
    }
    case.link("bald", "ungrouped-bald.out", &ungrouped);
    assert_eq!(case.run("ungrouped-bald.out"), "ctor g\nL:h\n", "ungrouped IR stays lazy");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// whose static libraries are listed in dependency-violating order, so
/// two members of the first library are needed only by a member of the
/// second one; fat-LTO probe matrix around the 78cde9b62 repair, which
/// shows the same order for plain native members).
///
/// GNU ld's post-plugin rescan walks an archive's symbol map in member
/// order, so the members it extracts there are laid out in archive order:
/// with IR `o0.o` calling `m_a01` and `m_a20`, `libL2.a` = `a22.o`,
/// `a21.o`, `a20.o` (each with a constructor) and `libL0.a` = `a01.o`
/// (calls `m_a21` then `m_a22`), `gcc -flto o0.o libL2.a libL0.a` prints
/// `ctor a20`, `ctor a22`, `ctor a21`, `ctor a01` with GNU ld 2.44.
/// bald's GNU personality lays the two rescanned members out in the order
/// `a01.o` references them (`ctor a21` before `ctor a22`); with `a01.o`
/// calling `m_a22` first both agree. Also without `a20.o`, with fat or IR
/// `a20.o`/`a21.o`/`a22.o`, thin archives, `--whole-archive` `libL0.a`,
/// and on AArch64.
/// Likely: crates/bald-elf-archive-prepare / crates/bald-lto-extraction-history
/// (rescan members are recorded in extraction (demand) order rather than
/// the archive's member order).
#[test]
fn gnu_post_plugin_rescan_members_follow_archive_order() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    for name in ["a20", "a21", "a22"] {
        case.compile(
            &[],
            &format!("{name}.c"),
            &format!(
                "#include <stdio.h>\nvoid m_{name}(void) {{}}\n\
                 __attribute__((constructor)) static void c(void) {{ puts(\"ctor {name}\"); }}\n"
            ),
        );
    }
    case.compile(
        &[],
        "a01.c",
        "#include <stdio.h>\nvoid m_a21(void);\nvoid m_a22(void);\nvoid m_a01(void) { m_a21(); m_a22(); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a01\"); }\n",
    );
    case.compile(
        &["-flto"],
        "o0.c",
        "void m_a01(void);\nvoid m_a20(void);\nint main(void) { m_a01(); m_a20(); return 0; }\n",
    );
    case.ar("libL2.a", &["a22.o", "a21.o", "a20.o"]);
    case.ar("libL0.a", &["a01.o"]);
    let args = ["-flto", "o0.o", "libL2.a", "libL0.a"];
    let expected = "ctor a20\nctor a22\nctor a21\nctor a01\n";
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), expected, "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), expected, "rescanned members keep libL2.a's member order");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -O1 -flto` program
/// listing a `-ffat-lto-objects` static library before an IR object whose
/// unused function is the only user of that library; round-30
/// archive-chronology fuzzer seeds 300484 (x86-64, a later archive's
/// duplicate definition makes bald reject the link) and 300387 (AArch64,
/// the fat member's own unresolved reference makes bald reject it with
/// `undefined symbol`), reduced).
///
/// GNU ld scans an archive only for references read before it, and the
/// post-plugin rescan only for references left in the LTO output: with
/// `libA0.a` = fat `a00.o` (defines `f6` and `v1`, constructor `ctor a00`)
/// and IR `n0.o` whose unused `m_n0` uses `f6` and `v1`, `gcc -flto main.o
/// -L. -lA0 n0.o` leaves `a00.o` out (GNU ld 2.44 prints `ctor main`, `ctor
/// n0`), exactly as with a native or slim IR `a00.o` (which bald matches).
/// bald's GNU personality extracts the fat `a00.o` (`ctor a00` runs too);
/// with `-lA1` after `n0.o` (`libA1.a` = native `a10.o`, which also defines
/// `f6` and which GNU extracts for `n0.o`'s IR reference) bald rejects the
/// link with `duplicate symbol: f6` where GNU ld links it.
/// Likely: crates/bald-link-lto/src/lib.rs /
/// crates/bald-lto-extraction-history/src/reads.rs (the fat member
/// selected for the IR reference, perhaps through the documented
/// backward-reference fallback, keeps its native code after code
/// generation drops the reference; 78cde9b62 retains unclaimed fat
/// placeholders in this history).
#[test]
fn gnu_fat_lto_member_of_an_earlier_archive_stays_out_for_a_dead_ir_reference() {
    if !have(&["gcc", "gcc-ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &[],
        "main.c",
        "#include <stdio.h>\n__attribute__((constructor)) static void c(void) { puts(\"ctor main\"); }\n\
         int main(void) { return 0; }\n",
    );
    case.compile(
        &["-flto", "-ffat-lto-objects"],
        "a00.c",
        "#include <stdio.h>\nconst char *f6(void) { return \"a00\"; }\nint v1 = 193;\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a00\"); }\n",
    );
    case.compile(
        &[],
        "a10.c",
        "#include <stdio.h>\nconst char *f6(void) { return \"a10\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a10\"); }\n",
    );
    case.compile(
        &["-flto"],
        "n0.c",
        "#include <stdio.h>\nextern const char *f6(void);\nextern int v1;\n\
         void m_n0(void) { printf(\"%s %d\\n\", f6(), v1); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor n0\"); }\n",
    );
    ok(Command::new("gcc-ar").args(["rcs", "libA0.a", "a00.o"]).current_dir(&case.dir), "gcc-ar");
    case.ar("libA1.a", &["a10.o"]);
    let alone = ["-flto", "main.o", "-L.", "-lA0", "n0.o"];
    let later = ["-flto", "main.o", "-L.", "-lA0", "n0.o", "-lA1"];
    if case.reference() {
        case.link("ref", "alone-ref.out", &alone);
        assert_eq!(case.run("alone-ref.out"), "ctor main\nctor n0\n", "GNU ld 2.44");
        case.link("ref", "later-ref.out", &later);
        assert_eq!(case.run("later-ref.out"), "ctor main\nctor n0\nctor a10\n", "GNU ld 2.44 with libA1.a");
    }
    case.link("bald", "alone.out", &alone);
    assert_eq!(case.run("alone.out"), "ctor main\nctor n0\n", "the fat a00.o stays out");
    case.link("bald", "later.out", &later);
    assert_eq!(case.run("later.out"), "ctor main\nctor n0\nctor a10\n", "libA1.a supplies f6 alone");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// whose function is forced with `-Wl,-u,<name>` (or
/// `--require-defined`) and defined both by an unversioned `--as-needed`
/// shared library (Ubuntu's gcc default) and by a native member of a later
/// static library; neighbour of the f6bfae5c1 repair of
/// `audit26_seeds::gnu_undefined_root_beside_ir_reference_drops_an_unversioned_library_for_a_later_ir_definition`,
/// found by the round-30 rooted-demand probe matrix).
///
/// The repaired rule drops the library only when the later definition is
/// IR; a native definition read at its original position keeps it needed
/// (the repair's own native-object check). The same holds for a native
/// archive member: in `gcc -flto -Wl,-u,f m.o -L. -Wl,--as-needed -lL
/// libN.a -Wl,--no-as-needed` (IR `m.o` calls `f`; `libL.so` defines `f`
/// beside a constructor; `libN.a` = native `n.o` defining `f`) GNU ld 2.44
/// keeps `NEEDED libL.so`, runs `ctor L`, exports `f` and prints `N`.
/// bald's GNU personality drops `libL.so` (prints only `N`, no `ctor L`,
/// `f` not exported). With `n.o` as a command-line object bald agrees.
/// Also `--require-defined=f`, a script `EXTERN(f)`, `-pie`, `-shared`, a
/// fat `m.o` and AArch64; with a symbol-versioned `libL.so` both agree.
/// Likely: crates/bald-lto-rescan/src/lib.rs (`omit_root_ir_references`
/// keeps a root name's library demand only for definitions in live
/// `RawInput::Object`s; an extracted native member's definition is not
/// considered).
#[test]
fn gnu_undefined_root_keeps_an_unversioned_library_for_a_later_native_member_definition() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &["-fPIC"],
        "l.c",
        "#include <stdio.h>\nconst char *f(void) { return \"L\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor L\"); }\n",
    );
    case.shared("l.o", "libL.so");
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *f(void);\nint main(void) { puts(f()); return 0; }\n",
    );
    case.compile(&[], "n.c", "const char *f(void) { return \"N\"; }\n");
    case.ar("libN.a", &["n.o"]);
    let args = ["-flto", "-Wl,-u,f", "m.o", "-L.", "-Wl,--as-needed", "-lL", "libN.a", "-Wl,--no-as-needed"];
    let expected = ("ctor L\nN\n".to_owned(), vec!["libL.so".to_owned()]);
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), case.needed("ref.out")), expected, "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), case.needed("bald.out")),
        expected,
        "the native libN.a(n.o) keeps libL.so needed for the -u root"
    );
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// linked with Ubuntu's default `--as-needed` against a shared library it
/// never calls, while an LTO object implements that library's callback,
/// which in turn calls into the library; round-30 archive-chronology
/// fuzzer seed 300534 (AArch64, the IR object in a `--whole-archive`
/// library), reduced; the x86-64 and `--whole-archive` forms behave the
/// same, and seed 300505 shows the same root cause through an extra
/// archive member pulled in for the kept callback's call).
///
/// GNU ld reads `--as-needed libL2.so` before any reference to its
/// definitions, so its own undefined reference to `f1` does not make the IR
/// definition of `f1` live; LTO drops `f1` with its call to `libL2.so`'s
/// `f6`, and the library stays unneeded: `gcc -flto main.o -L.
/// -Wl,--as-needed -lL2 a00.o -Wl,--no-as-needed` (IR `main.o` prints
/// `main`; `libL2.so` defines `f6`, references `f1`, constructor `ctor L2`;
/// IR `a00.o` defines `f1` calling `f6`, constructor `ctor a00`) writes no
/// `NEEDED libL2.so` and prints `ctor a00`, `main` with GNU ld 2.44. bald's
/// GNU personality keeps `f1` for the library's reference, so `f6` binds to
/// `libL2.so`: it records `NEEDED libL2.so`, exports `f1` and `f6`, and
/// `ctor L2` runs first. With a native `a00.o` both linkers keep the
/// library.
/// Likely: crates/bald-link-lto / crates/bald-lto-symbols (the plugin
/// resolution counts the undefined references of an `--as-needed` library
/// that is not yet needed as dynamic references, a self-sustaining cycle
/// GNU ld does not form).
#[test]
fn gnu_unneeded_as_needed_library_reference_does_not_keep_an_ir_callback() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &["-fPIC"],
        "l2.c",
        "#include <stdio.h>\nconst char *f1(void);\nconst char *f6(void) { return \"L2:f6\"; }\n\
         void use(void) { puts(f1()); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor L2\"); }\n",
    );
    case.shared("l2.o", "libL2.so");
    case.compile(
        &["-flto"],
        "a00.c",
        "#include <stdio.h>\nconst char *f6(void);\nconst char *f1(void) { return f6(); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a00\"); }\n",
    );
    case.compile(&["-flto"], "main.c", "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n");
    let args = ["-flto", "main.o", "-L.", "-Wl,--as-needed", "-lL2", "a00.o", "-Wl,--no-as-needed"];
    let expected = ("ctor a00\nmain\n".to_owned(), Vec::<String>::new());
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), case.needed("ref.out")), expected, "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!((case.run("bald.out"), case.needed("bald.out")), expected, "libL2.so stays unneeded");
    // A real root keeps the callback independently of the library's own
    // reference, so its f6 call must still retain the earlier provider.
    let mut rooted = args.to_vec();
    rooted.insert(0, "-Wl,-u,f1");
    let expected = ("ctor L2\nctor a00\nmain\n".to_owned(), vec!["libL2.so".to_owned()]);
    case.compile(&["-fPIC"], "l3.c", "const char *f1(void); const char *other(void) { return f1(); }\n");
    case.shared("l3.o", "libL3.so");
    let mut later = args.to_vec();
    later.insert(later.len() - 1, "-lL3");
    for (name, args) in [("rooted", rooted), ("later-callback", later)] {
        for linker in ["ref", "bald"] {
            if linker == "ref" && !case.reference() {
                continue;
            }
            let image = format!("{name}-{linker}.out");
            case.link(linker, &image, &args);
            assert_eq!((case.run(&image), case.needed(&image)), expected, "{linker}: {name}");
        }
    }
    // An unselected lazy IR definition cannot acquire callback demand.
    case.ar("libA.a", &["a00.o"]);
    let lazy = ["-flto", "main.o", "-L.", "-Wl,--as-needed", "-lL2", "libA.a", "-Wl,--no-as-needed"];
    for linker in ["ref", "bald"] {
        if linker == "ref" && !case.reference() {
            continue;
        }
        let image = format!("lazy-{linker}.out");
        case.link(linker, &image, &lazy);
        assert_eq!(
            (case.run(&image), case.needed(&image)),
            ("main\n".to_owned(), Vec::<String>::new()),
            "{linker}: lazy callback"
        );
    }
}

#[test]
fn gnu_conditional_library_callbacks_follow_the_original_ir_read_order() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        eprintln!("skipping GNU callback chronology: GCC LTO unavailable");
        return;
    }
    if !case.reference() {
        eprintln!("skipping GNU callback chronology: GNU reference linker unavailable");
        return;
    }
    eprintln!("running 23 GNU callback chronology cases against Bald and GNU");
    case.compile(&["-fPIC"], "l2.c", "#include <stdio.h>\nconst char *f1(void); const char *f6(void){return \"L2:f6\";} void use(void){puts(f1());} __attribute__((constructor)) static void c(void){puts(\"ctor L2\");puts(f1());}\n");
    case.shared("l2.o", "libL2.so");
    let callback = "#include <stdio.h>\nconst char *f6(void); const char *f1(void){return f6();} int keep(void){return 1;} __attribute__((constructor)) static void c(void){puts(\"ctor a00\");}\n";
    case.compile(&["-flto"], "a00.c", callback);
    case.compile(&["-flto"], "same.c", &format!("{callback}\nint main(void){{puts(\"main\");f1();return 0;}}\n"));
    case.compile(&[], "native.c", callback);
    case.compile(
        &["-flto"],
        "missing.c",
        &callback.replace(
            "return f6();",
            "extern const char *missing_callback_helper(void); return missing_callback_helper();",
        ),
    );
    case.ar("libA.a", &["a00.o"]);
    case.compile(&[], "force.c", "int keep(void); int (*force)(void)=keep;\n");
    for (name, body) in [
        ("main", "return 0;"),
        ("main_keep", "return keep()!=1;"),
        ("main_f1", "f1();return 0;"),
        ("main_f6", "f6();return 0;"),
    ] {
        case.compile(&["-flto"], &format!("{name}.c"), &format!("#include <stdio.h>\nint keep(void);const char *f1(void),*f6(void);int main(void){{puts(\"main\");{body}}}\n"));
    }
    case.compile(&["-flto"], "dead_global.c", "#include <stdio.h>\nconst char *f1(void); void dead(void){puts(f1());} int main(void){puts(\"main\");return 0;}\n");
    case.compile(&["-flto"], "dead_local.c", "#include <stdio.h>\nconst char *f1(void); static void dead(void){puts(f1());} int main(void){puts(\"main\");return 0;}\n");
    case.write("version.map", "V1 {};\n");
    for (name, version) in [("default", "@@"), ("nondefault", "@")] {
        case.compile(&["-flto"], &format!("{name}.c"), &format!("#include <stdio.h>\nconst char *f6(void); __attribute__((symver(\"f1{version}V1\"))) const char *f1_impl(void){{return f6();}} __attribute__((constructor)) static void c(void){{puts(\"ctor a00\");}}\n"));
    }
    // None requires a reference-supported failure: a nondefault callback cannot
    // answer unversioned demand; a same-module call does not retain an earlier
    // library for f6. Successful cases require exact ctor/runtime and metadata.
    let cases: &[(&str, &[&str], Option<bool>)] = &[
        ("early", &["main.o", "--as-needed", "-lL2", "a00.o"], Some(false)),
        ("late", &["main.o", "--as-needed", "a00.o", "-lL2"], Some(true)),
        ("same_module_early", &["--as-needed", "-lL2", "same.o"], None),
        ("same_module_late", &["--as-needed", "same.o", "-lL2"], Some(true)),
        ("dead_global", &["dead_global.o", "--as-needed", "-lL2", "a00.o"], Some(true)),
        ("dead_local", &["dead_local.o", "--as-needed", "-lL2", "a00.o"], Some(false)),
        (
            "whole_early",
            &["main.o", "--as-needed", "-lL2", "--whole-archive", "libA.a", "--no-whole-archive"],
            Some(false),
        ),
        (
            "whole_late",
            &["main.o", "--as-needed", "--whole-archive", "libA.a", "--no-whole-archive", "-lL2"],
            Some(true),
        ),
        ("archive_early", &["main_keep.o", "--as-needed", "-lL2", "libA.a"], Some(false)),
        ("archive_late", &["main_keep.o", "--as-needed", "libA.a", "-lL2"], Some(true)),
        ("group", &["main.o", "--as-needed", "--start-group", "libA.a", "-lL2", "force.o", "--end-group"], Some(true)),
        ("duplicate", &["main.o", "--as-needed", "-lL2", "a00.o", "-lL2"], Some(true)),
        ("toggle", &["main.o", "--as-needed", "-lL2", "a00.o", "--no-as-needed", "-lL2"], Some(true)),
        ("unconditional", &["main.o", "--no-as-needed", "-lL2", "a00.o"], Some(true)),
        ("forced", &["main.o", "--as-needed", "-u", "f1", "-lL2", "a00.o"], Some(true)),
        ("native", &["main.o", "--as-needed", "-lL2", "native.o"], Some(true)),
        ("live_f1", &["main_f1.o", "--as-needed", "-lL2", "a00.o"], Some(true)),
        ("live_f6", &["main_f6.o", "--as-needed", "-lL2", "a00.o"], Some(true)),
        ("default_early", &["main.o", "--as-needed", "-lL2", "default.o", "--version-script=version.map"], Some(true)),
        ("default_late", &["main.o", "--as-needed", "default.o", "-lL2", "--version-script=version.map"], Some(true)),
        ("nondefault_early", &["main.o", "--as-needed", "-lL2", "nondefault.o", "--version-script=version.map"], None),
        ("nondefault_late", &["main.o", "--as-needed", "nondefault.o", "-lL2", "--version-script=version.map"], None),
        ("dead_missing", &["main.o", "--as-needed", "-lL2", "missing.o"], Some(false)),
    ];
    for &(name, arguments, needed) in cases {
        for linker in ["ref", "bald"] {
            let image = format!("{name}-{linker}");
            let mut command = Command::new("gcc");
            command.arg(format!("-B{}/", case.dir.join(linker).display())).args(["-flto", "-L.", "-o", &image]);
            for &argument in arguments {
                if argument.starts_with("--") || argument == "-u" || argument == "f1" {
                    command.arg(format!("-Wl,{argument}"));
                } else {
                    command.arg(argument);
                }
            }
            let out = command
                .arg("-Wl,--no-as-needed")
                .env("BALD_CACHE", "0")
                .env("BALD_PERSONALITY", "gnu")
                .current_dir(&case.dir)
                .output()
                .unwrap();
            let Some(needed) = needed else {
                assert!(!out.status.success(), "{name}/{linker}: nondefault definition answered unversioned demand");
                let missing = if name == "same_module_early" { "f6" } else { "f1" };
                let error = String::from_utf8_lossy(&out.stderr);
                let reference = format!("undefined reference to `{missing}'");
                let bald = format!("undefined symbol: {missing} ");
                assert!(
                    error.contains(&reference) || (linker == "bald" && error.contains(&bald)),
                    "{name}/{linker}: {error}"
                );
                continue;
            };
            assert!(out.status.success(), "{name}/{linker}: {}", String::from_utf8_lossy(&out.stderr));
            let ran = Command::new(case.dir.join(&image)).env("LD_LIBRARY_PATH", &case.dir).output().unwrap();
            assert_eq!(ran.status.code(), Some(0), "{name}/{linker}: {}", String::from_utf8_lossy(&ran.stderr));
            assert!(ran.stderr.is_empty(), "{name}/{linker}");
            assert_eq!(
                String::from_utf8_lossy(&ran.stdout),
                if needed { "ctor L2\nL2:f6\nctor a00\nmain\n" } else { "ctor a00\nmain\n" },
                "{name}/{linker}"
            );
            assert_eq!(
                case.needed(&image),
                if needed { vec!["libL2.so".to_owned()] } else { vec![] },
                "{name}/{linker}"
            );
            for dynamic in [false, true] {
                let table = ok(
                    Command::new("readelf")
                        .args([if dynamic { "--dyn-syms" } else { "--syms" }, "-W", &image])
                        .current_dir(&case.dir),
                    "callback symbols",
                );
                let symbols = String::from_utf8_lossy(&table.stdout);
                let rows: Vec<_> = symbols
                    .lines()
                    .filter_map(|line| {
                        let f: Vec<_> = line.split_whitespace().collect();
                        (f.len() >= 8 && (f[7] == "f1" || f[7] == "f1@@V1") && f[6] != "UND").then_some(f)
                    })
                    .collect();
                assert_eq!(!rows.is_empty(), needed, "{name}/{linker}/dynamic={dynamic}: {symbols}");
                for fields in rows {
                    assert_eq!(
                        (&fields[3], &fields[4], &fields[5]),
                        (&"FUNC", &"GLOBAL", &"DEFAULT"),
                        "{name}/{linker}: {fields:?}"
                    );
                    assert!(
                        u64::from_str_radix(fields[1], 16).unwrap() > 0 && fields[2].parse::<u64>().unwrap() > 0,
                        "{name}/{linker}: {fields:?}"
                    );
                }
            }
        }
    }
    eprintln!("completed {} GNU callback chronology cases / {} linker comparisons", cases.len(), cases.len() * 2);
}
