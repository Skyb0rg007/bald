#![cfg(not(windows))]

//! ELF end-to-end tests: the re-placing patch (`docs/elf-incremental.md`).

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_elf::elf_harness::{assert_success, driver};
use std::process::Command;

const MAIN: &str = r#"
#include <stdio.h>
#include <string.h>
#include <execinfo.h>
int value(int x);
const char *greet(void);
int main(int argc, char **argv) {
    void *frames[4];
    if (argc > 5) { backtrace(frames, 4); puts(argv[0]); }
    printf("%s %d\n", greet(), value(argc));
    return 0;
}
"#;

const FLAGS: &[&str] = &[
    "-O1",
    "-fPIE",
    "-fasynchronous-unwind-tables",
    "-ffunction-sections",
    "-fdata-sections",
];

const LINK: &[&str] = &[
    "-pie",
    "-Wl,--incremental",
    "-Wl,--gc-sections",
    "-Wl,--stats",
    "-Wl,--no-fork",
];

/// Link the objects (cached, or cold), returning the image and stderr.
fn link(t: &TestDir, inputs: &[std::path::PathBuf], cold: bool) -> (std::path::PathBuf, String) {
    let image = t.path(if cold { "fresh" } else { "out" });
    let mut command = driver(t, "cc");
    command.args(LINK).arg("-o").arg(&image).args(inputs);
    command.env(
        "BALD_CACHE",
        if cold { "0".into() } else { t.path("cache") },
    );
    let out = command.output().unwrap();
    assert_success(&out);
    (image, String::from_utf8_lossy(&out.stderr).into_owned())
}

fn stdout(image: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new(image).args(args).output().unwrap();
    assert!(out.status.success(), "{} failed", image.display());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn route(log: &str) -> &'static str {
    if log.contains("replace-link") {
        "replace"
    } else if log.contains("patch-link") {
        "patch"
    } else if log.contains("null-link") {
        "null"
    } else {
        "full"
    }
}

/// Each edit's relink must run as a fresh link of the same objects does.
#[track_caller]
fn assert_runs_like_fresh(t: &TestDir, inputs: &[std::path::PathBuf], log: &str, verdict: &str) {
    assert_eq!(route(log), verdict, "{log}");
    let (fresh, _) = link(t, inputs, true);
    for args in [&[][..], &["a", "b"]] {
        assert_eq!(stdout(&t.path("out"), args), stdout(&fresh, args));
    }
}

#[test]
fn edits_that_change_shape_are_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let edits = [
        // Grows past its slot, so it moves; a new static function calls
        // existing imports, walks its own frames, and returns a new string.
        r#"#include <stdio.h>
#include <execinfo.h>
__attribute__((noinline)) static int deep(int x) {
    void *frames[32];
    printf("frames %d\n", backtrace(frames, 32));
    puts("deep");
    return x * 7;
}
int value(int x) { return deep(x) + 1; }
const char *greet(void) { return "hello there"; }
"#,
        // A pointer table needs new relative relocations, and a counter
        // lives in new writable data.
        r#"#include <stdio.h>
static const char *const names[] = {"zero", "one", "two", "three", "four"};
static int calls;
__attribute__((noinline)) static int deep(int x) {
    calls++;
    printf("name %s calls %d\n", names[x % 5], calls);
    return x * 9;
}
int value(int x) { return deep(x) + deep(x + 1); }
const char *greet(void) { return names[2]; }
"#,
        "int value(int x) { return x * 3 + 1; }\nconst char *greet(void) { return \"hello\"; }\n",
    ];
    let lib = t.obj("lib.c", edits[2], FLAGS);
    let inputs = [main, lib];
    let (_, log) = link(&t, &inputs, false);
    assert_eq!(route(&log), "full");
    for edit in edits.iter().cycle().take(5) {
        t.obj("lib.c", edit, FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
    // Nothing changed: the patched output is the cached one.
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "null");
}

#[test]
fn edits_a_re_placing_patch_cannot_place_link_in_full() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let spare = "__attribute__((noinline)) int spare(int x) { return x; }\n";
    let greet = "const char *greet(void) { return \"hi\"; }\n";
    let base = format!("{spare}int value(int x) {{ return spare(x) + 1; }}\n{greet}");
    let lib = t.obj("lib.c", &base, FLAGS);
    let inputs = [main, lib];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    let debug = [FLAGS, &["-g"]].concat();
    // Each refused edit links in full; each return to the base adds back
    // what it took away, which a patch can.
    for (edit, flags, verdict) in [
        // A live global goes away: something else may use it.
        (
            format!("int value(int x) {{ return x + 2; }}\n{greet}"),
            FLAGS,
            "full",
        ),
        (base.clone(), FLAGS, "replace"),
        // A new import needs a full link's dynamic symbols.
        (
            format!(
                "#include <stdlib.h>\n{spare}int value(int x) {{ return spare(x) + (getenv(\"BALD_UNSET\") != 0); }}\n{greet}"
            ),
            FLAGS,
            "full",
        ),
        (base.clone(), FLAGS, "replace"),
        // Debug sections are not re-placed.
        (base.clone(), &debug[..], "full"),
    ] {
        t.obj("lib.c", &edit, flags);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, verdict);
    }
}

#[test]
fn edited_archive_members_are_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    t.obj("other.c", "int other(int x) { return x - 1; }\n", FLAGS);
    let archive = t.path("liblib.a");
    let pack = |t: &TestDir| {
        let _ = std::fs::remove_file(&archive);
        output_ok(
            Command::new("ar")
                .arg("rcs")
                .arg(&archive)
                .arg(t.path("lib.o"))
                .arg(t.path("other.o")),
            "pack archive",
        );
    };
    let inputs = [main, archive.clone()];
    for (n, body) in ["x * 3 + 1", "x * 5 + 2 + (x > 1 ? 7 : 0)", "x * 3 + 1"]
        .iter()
        .enumerate()
    {
        t.obj(
            "lib.c",
            &format!(
                "#include <stdio.h>\nint value(int x) {{ printf(\"v\\n\"); return {body}; }}\nconst char *greet(void) {{ return \"hey {n}\"; }}\n"
            ),
            FLAGS,
        );
        pack(&t);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, if n == 0 { "full" } else { "replace" });
    }
    let _ = run;
}
