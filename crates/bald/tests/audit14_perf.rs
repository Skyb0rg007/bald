#![cfg(target_os = "linux")]
//! Round-14 differential tests around the shared-library symbol-table,
//! extraction/resolution and GNU scan-order drain rewrites: generated sets
//! of objects, archives, `--as-needed` shared libraries, `--start-group` and
//! script `GROUP`/`INPUT` runs linked by gcc through bald (GNU personality)
//! and GNU ld 2.44; constructors print their member and functions return
//! which definition they are, so extraction and resolution are observable.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::Command;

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
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(bald_executable(), bin.join("ld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    fn gcc(&self, args: &[&str], what: &str) {
        let out = Command::new("gcc").env("BALD_CACHE", "0").args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// `gcc -c -O1 name.c`.
    fn cc(&self, name: &str, source: &str) {
        self.write(&format!("{name}.c"), source);
        self.gcc(&["-c", "-O1", &format!("{name}.c")], name);
    }

    /// `lib<name>.so` from `source`, built with the system linker.
    fn shared(&self, name: &str, source: &str) {
        self.write(&format!("{name}.c"), source);
        self.gcc(
            &["-shared", "-fPIC", "-O1", "-o", &format!("lib{name}.so"), &format!("{name}.c"), "-fuse-ld=bfd"],
            name,
        );
    }

    fn ar(&self, name: &str, members: &[&str]) {
        let out = Command::new("ar").arg("rcs").arg(name).args(members).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "ar {name}");
    }

    /// Link with gcc driving bald as GNU ld and run the program.
    fn link_run(&self, args: &[&str]) -> String {
        let out = Command::new("gcc")
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}", self.dir.join("bin").display()))
            .args(["-o", "prog", "-L."])
            .args(args)
            .arg("-Wl,-rpath,$ORIGIN")
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "bald link of {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
        let run = Command::new(self.dir.join("prog")).current_dir(&self.dir).output().unwrap();
        String::from_utf8_lossy(&run.stdout).into_owned()
    }
}

/// Severity: runtime. Input: compiler-generated.
///
/// GNU ld scans an archive only at its position. `a.o libearly.a main.o
/// --as-needed -ld late.o`: `a.o` pulls `libearly.a(m0.o)` for `g0`, while
/// nothing references `f3` or `f1` yet, so `m1.o` (defining both) stays out.
/// `main.o` then calls `f3`, which makes `libd.so` (defining `f3` and `f1`)
/// needed, and `late.o`'s reference to `f1` finds it defined by `libd.so`.
/// GNU ld 2.44 prints `2 2`. bald's backward fallback ("take lld's choice
/// only where GNU would report the symbol undefined") does not count the
/// needed `--as-needed` library's definition for a reference read after it
/// and extracts `libearly.a(m1.o)`, whose constructor runs and whose `f3`
/// and `f1` interpose the library's: bald prints `m1 linked` / `1 1` and
/// drops `libd.so` from DT_NEEDED. With `--no-as-needed` bald agrees. The
/// same happens when the later reference comes from an archive member that
/// the library's own undefined reference extracted (fuzzer seed 3: `liba0.a
/// main.o -ld0 liba1.a`), and from a script `INPUT(libd1.so libd0.so)`
/// (seeds 6822, 7280). Related to F2233 (a shared library's own reference),
/// a separate path. Found by round-14 GNU archive/DSO resolution fuzzing.
#[test]
fn needed_as_needed_definition_settles_a_later_reference_without_an_earlier_archive() {
    if !have("gcc") || !have("ar") {
        eprintln!("skipping: needs gcc and ar");
        return;
    }
    let t = Case::new();
    t.cc("m0", "int g0(void) { return 0; }\n");
    t.cc(
        "m1",
        "#include <stdio.h>\nint f3(void) { return 1; }\nint f1(void) { return 1; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"m1 linked\"); }\n",
    );
    t.cc("a", "extern int g0(void);\nint use_g0(void) { return g0(); }\n");
    t.cc("late", "extern int f1(void);\nint use_f1(void) { return f1(); }\n");
    t.cc(
        "main",
        "#include <stdio.h>\nextern int f3(void);\nextern int use_f1(void);\n\
         int main(void) { printf(\"%d %d\\n\", f3(), use_f1()); return 0; }\n",
    );
    t.shared("d", "int f3(void) { return 2; }\nint f1(void) { return 2; }\n");
    t.ar("libearly.a", &["m0.o", "m1.o"]);
    let output = t.link_run(&["a.o", "libearly.a", "main.o", "-Wl,--as-needed", "-ld", "late.o"]);
    assert_eq!(output, "2 2\n", "GNU ld 2.44 binds f3 and f1 to libd.so and never extracts libearly.a(m1.o)");
}

/// Severity: rejection. Input: compiler-generated.
///
/// GNU ld drops an `--as-needed` library that nothing needs at its position
/// together with its symbols and references, and rescans a group only when
/// a pass added new undefined symbols. `--as-needed -learly main.o
/// --start-group libgrp.a -luser --end-group`: `libearly.so` defines `f1`
/// but nothing references it yet, so it is dropped; `main.o` calls `f3`,
/// which makes `libuser.so` needed; `libuser.so`'s `f1` (and `puts`) are new
/// undefined symbols, so GNU's next pass over the group extracts
/// `libgrp.a(m3.o)`, which defines `f1`. GNU ld 2.44 links (`user: f1 from
/// m3`, `m3 linked`, `f3=103`; no DT_NEEDED `libearly.so`). bald refuses the
/// link: "libuser.so: undefined reference to `f1'" — its group-pass check
/// counts the dropped library's definition of `f1` and its reference to
/// `puts` as already known, finds nothing new and never rescans. With a
/// name in `libuser.so` that nothing earlier mentions, with `libuser.so`
/// before `libgrp.a`, without the group, or with `libearly.so`
/// `--no-as-needed`, bald agrees. The same root shows with an object as the
/// referrer (`-ld main.o --start-group libg.a x.o --end-group`, `x.o`
/// calling `f4` that the dropped `libd.so` and `libg.a` define plus a name
/// `main.o` also calls: "undefined reference to `f4'", seed 7154) and with
/// a script `GROUP(libgrp.a libuser.so)`. Found by round-14 GNU archive/DSO
/// resolution fuzzing (seed 6080).
#[test]
fn dropped_as_needed_library_does_not_stop_a_group_rescan_for_a_shared_reference() {
    if !have("gcc") || !have("ar") {
        eprintln!("skipping: needs gcc and ar");
        return;
    }
    let t = Case::new();
    t.shared(
        "early",
        "#include <stdio.h>\nint f1(void) { return 104; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"early linked\"); }\n",
    );
    t.shared(
        "user",
        "#include <stdio.h>\nextern int f1(void);\nint f3(void) { return 103; }\n\
         __attribute__((constructor)) static void c(void) { puts(f1() == 101 ? \"user: f1 from m3\" : \"user: other f1\"); }\n",
    );
    t.cc(
        "m3",
        "#include <stdio.h>\nint f1(void) { return 101; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"m3 linked\"); }\n",
    );
    t.cc(
        "main",
        "#include <stdio.h>\nextern int f3(void);\nint main(void) { printf(\"f3=%d\\n\", f3()); return 0; }\n",
    );
    t.ar("libgrp.a", &["m3.o"]);
    let output = t.link_run(&[
        "-Wl,--as-needed",
        "-learly",
        "main.o",
        "-Wl,--start-group",
        "libgrp.a",
        "-luser",
        "-Wl,--end-group",
    ]);
    assert_eq!(
        output, "user: f1 from m3\nm3 linked\nf3=103\n",
        "GNU ld 2.44 extracts libgrp.a(m3.o) on the group rescan"
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// GNU ld decides an `--as-needed` library when it reads it, also inside a
/// group, and rescans a group's archives (and not-yet-needed libraries) in
/// order. `--as-needed --start-group libg.a -ld main.o --end-group`: on the
/// first pass nothing references `f2` when `libd.so` is read, so it is not
/// needed and `main.o`'s `f2` stays undefined; the second pass extracts
/// `libg.a(m3.o)`, which defines `f2` and calls `f1`, and only then does
/// `libd.so` become needed, for `f1`. GNU ld 2.44 prints `m3 linked f1=2` and
/// `1` (the regular `f2`). bald binds `main.o`'s `f2` to `libd.so` and never
/// extracts `m3.o`: it prints `2`. With `--no-as-needed`, or without `m3.o`'s
/// reference to `f1` (the library then stays unneeded), bald agrees; the
/// script form `GROUP(libg.a libd.so main.o)` diverges the same way. Found by
/// round-14 GNU archive/DSO resolution fuzzing (seed 6954).
#[test]
fn group_rescan_member_beats_an_as_needed_library_needed_only_later() {
    if !have("gcc") || !have("ar") {
        eprintln!("skipping: needs gcc and ar");
        return;
    }
    let t = Case::new();
    t.cc(
        "m3",
        "#include <stdio.h>\nextern int f1(void);\nint f2(void) { return 1; }\n\
         __attribute__((constructor)) static void c(void) { printf(\"m3 linked f1=%d\\n\", f1()); }\n",
    );
    t.shared("d", "int f2(void) { return 2; }\nint f1(void) { return 2; }\n");
    t.cc("main", "#include <stdio.h>\nextern int f2(void);\nint main(void) { printf(\"%d\\n\", f2()); return 0; }\n");
    t.ar("libg.a", &["m3.o"]);
    let output = t.link_run(&["-Wl,--as-needed", "-Wl,--start-group", "libg.a", "-ld", "main.o", "-Wl,--end-group"]);
    assert_eq!(output, "m3 linked f1=2\n1\n", "GNU ld 2.44 extracts libg.a(m3.o) on the group's second pass");
}
