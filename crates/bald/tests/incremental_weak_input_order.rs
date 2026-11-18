#![cfg(target_os = "linux")]
//! Input order picks among weak definitions, and a re-placing patch does
//! not know it: an edit that gives an earlier object a weak copy the image
//! cannot prove identical relinks in full, so the patched program agrees
//! with a fresh link (and GNU ld) on which copy runs.
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::Command;

fn run(dir: &Path, program: &str, cache: &str, args: &[&str]) -> String {
    let output = Command::new(program).current_dir(dir).env("BALD_CACHE", cache).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Links `objects` incrementally, recompiles each `(file, flags)` edit,
/// relinks incrementally and fresh, and returns both programs' output.
fn relink(dir: &Path, objects: &[&str], edits: &[(&str, &[&str])]) -> (String, String) {
    let bin = format!("-B{}", dir.display());
    let cache = dir.join("cache");
    let link = |out: &str, cache: &str, extra: &[&str]| {
        let mut args = vec![bin.as_str(), "-pie", "-o", out];
        args.extend_from_slice(objects);
        args.extend_from_slice(extra);
        run(dir, "gcc", cache, &args);
    };
    link("out", cache.to_str().unwrap(), &["-Wl,--incremental,--no-fork"]);
    for (file, flags) in edits {
        let mut args = vec!["-O1", "-fpie", "-c", file];
        args.extend_from_slice(flags);
        run(dir, "gcc", "0", &args);
    }
    link("out", cache.to_str().unwrap(), &["-Wl,--incremental,--no-fork"]);
    link("fresh", "0", &[]);
    (run(dir, "./out", "0", &[]), run(dir, "./fresh", "0", &[]))
}

fn scratch(files: &[(&str, &str)]) -> Option<tempfile::TempDir> {
    if !Command::new("gcc").arg("--version").output().is_ok_and(|output| output.status.success()) {
        eprintln!("skipping: no gcc");
        return None;
    }
    let temp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(bald_executable(), temp.path().join("ld")).unwrap();
    for (name, text) in files {
        std::fs::write(temp.path().join(name), text).unwrap();
    }
    Some(temp)
}

const MAIN: &str = "#include <stdio.h>\nint which(void);\nint b_use(int);\nint main() { printf(\"which=%d b=%d\\n\", which(), b_use(0)); return 0; }\n";

/// Two weak copies with no `.size` compare as zero bytes: equal, though
/// their code differs.
#[test]
fn an_earlier_unsized_weak_copy_wins_after_a_patch() {
    let b = "#ifdef USE\n__asm__(\".text\\n.weak which\\n.type which,@function\\nwhich:\\n movl $2, %eax\\n ret\\n\");\n#endif\nint b_use(int x) { return x + 7; }\n";
    let a = ".text\n.weak which\n.type which,@function\nwhich:\n movl $1, %eax\n ret\n.section .note.GNU-stack,\"\",@progbits\n";
    let Some(temp) = scratch(&[("m.c", MAIN), ("b.c", b), ("a.s", a)]) else { return };
    let dir = temp.path();
    run(dir, "gcc", "0", &["-O1", "-fpie", "-c", "m.c", "b.c", "a.s"]);
    let (patched, fresh) = relink(dir, &["b.o", "a.o", "m.o"], &[("b.c", &["-DUSE"])]);
    assert!(fresh.contains("which=2"), "{fresh}");
    assert_eq!(patched, fresh);
}

/// Both objects change, and the earlier gains a weak copy the later one's
/// weak definition held.
#[test]
fn an_earlier_changed_objects_new_weak_copy_wins_after_a_patch() {
    let b = "#ifdef USE\n__attribute__((weak)) int which(void) { return 2; }\n#endif\nint b_use(int x) { return x + KB; }\n";
    let c = "__attribute__((weak)) int which(void) { return 3; }\nint c_use(int x) { return x + KC; }\n";
    let Some(temp) = scratch(&[("m.c", MAIN), ("b.c", b), ("c.c", c)]) else { return };
    let dir = temp.path();
    run(dir, "gcc", "0", &["-O1", "-fpie", "-c", "m.c"]);
    run(dir, "gcc", "0", &["-O1", "-fpie", "-c", "-DKB=1", "b.c"]);
    run(dir, "gcc", "0", &["-O1", "-fpie", "-c", "-DKC=1", "c.c"]);
    let (patched, fresh) = relink(dir, &["m.o", "b.o", "c.o"], &[("b.c", &["-DKB=2", "-DUSE"]), ("c.c", &["-DKC=2"])]);
    assert!(fresh.contains("which=2"), "{fresh}");
    assert_eq!(patched, fresh);
}
