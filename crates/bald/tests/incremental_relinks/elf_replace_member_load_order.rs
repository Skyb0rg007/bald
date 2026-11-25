#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// Runs `program` in `dir` with `args` and relink cache `cache`; returns
/// stderr.
fn checked(dir: &Path, program: &str, cache: &str, args: &[&str]) -> String {
    let output = Command::new(program).current_dir(dir).env("BALD_CACHE", cache).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Runs `program`; returns its stdout.
fn stdout_of(program: &Path) -> String {
    let output = Command::new(program).output().unwrap();
    assert!(output.status.success(), "{}: {}", program.display(), String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn scratch() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(bald_executable(), temp.path().join("ld")).unwrap();
    std::os::unix::fs::symlink(bald_executable(), temp.path().join("ld.lld")).unwrap();
    temp
}

/// GNU ld and LLD load archive members in the order the link comes to need
/// them, and that order is the order of their `.init_array` entries, so of
/// their constructors. `libreg.a` holds `m1.o` (defines `f1`, a constructor)
/// before `m2.o` (defines `f2`, which calls `f1`, a constructor).
#[test]
fn patch_follows_the_archive_member_load_order_an_edit_changes() {
    if !tool_available("gcc") || !tool_available("ar") {
        eprintln!("skipping: gcc or ar not available");
        return;
    }
    for (personality, driver, flags) in
        [("GNU", "gcc", vec!["-B"]), ("ld.lld", "clang", vec!["-fuse-ld=lld", "--ld-path="])]
    {
        if !tool_available(driver) {
            eprintln!("skipping {personality}: {driver} not available");
            continue;
        }
        let temp = scratch();
        let dir = temp.path();
        let flags: Vec<String> = (flags.iter())
            .map(|flag| match *flag {
                "-B" => format!("-B{}", dir.display()),
                "--ld-path=" => format!("--ld-path={}", dir.join("ld.lld").display()),
                other => other.to_owned(),
            })
            .collect();
        let cache = dir.join("cache");
        let cache = cache.to_str().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
        write(
            "m1.c",
            "#include <stdio.h>\nint f1(int x) { return x + 1; }\n\
             __attribute__((constructor)) static void init1(void) { puts(\"init m1\"); }\n",
        );
        write(
            "m2.c",
            "#include <stdio.h>\nint f1(int);\nint f2(int x) { return f1(x) + 2; }\n\
             __attribute__((constructor)) static void init2(void) { puts(\"init m2\"); }\n",
        );
        write(
            "main.c",
            "#include <stdio.h>\nint f1(int), f2(int);\nint main(void) { printf(\"%d %d\\n\", f1(1), f2(2)); return 0; }\n",
        );
        checked(dir, "gcc", "0", &["-O1", "-c", "m1.c", "m2.c", "main.c"]);
        checked(dir, "ar", "0", &["rcs", "libreg.a", "m1.o", "m2.o"]);
        let link = |out: &str, cache: &str, extra: &str| {
            let mut args: Vec<&str> = flags.iter().map(String::as_str).collect();
            args.extend(["main.o", "libreg.a", "-o", out, extra]);
            checked(dir, driver, cache, &args)
        };
        link("prog", cache, "-Wl,--incremental,--no-fork");
        assert_eq!(stdout_of(&dir.join("prog")), "init m1\ninit m2\n2 5\n");
        // The edit: main no longer calls f1 itself, and grows.
        write(
            "main.c",
            "#include <stdio.h>\nint f2(int);\nint main(void) { volatile int s = 0;\n\
             for (int i = 0; i < 9; i++) s += i;\nprintf(\"%d %d\\n\", s, f2(2)); return 0; }\n",
        );
        checked(dir, "gcc", "0", &["-O1", "-c", "main.c"]);
        let stats = link("prog", cache, "-Wl,--incremental,--no-fork,--stats");
        link("fresh", "0", "-Wl,--no-fork");
        assert_eq!(stdout_of(&dir.join("fresh")), "init m2\ninit m1\n36 5\n", "{personality}: the fresh link");
        assert_eq!(
            stdout_of(&dir.join("prog")),
            "init m2\ninit m1\n36 5\n",
            "{personality}: the patched program keeps the old member order\n{stats}"
        );
    }
}

/// b.c keeps a pointer to `five` in a constant table (`.data.rel.ro`), and the
/// changed a.o names the folded `other`: the unchanged b.o's table must follow
/// `five`'s new body.
#[test]
fn lld_icf_patch_repoints_a_table_at_a_changed_function_others_were_folded_into() {
    if !tool_available("gcc") || !tool_available("clang") {
        eprintln!("skipping: gcc or clang not available");
        return;
    }
    let temp = scratch();
    let dir = temp.path();
    let cache = dir.join("cache");
    let cache = cache.to_str().unwrap();
    let ld_path = format!("--ld-path={}", dir.join("ld.lld").display());
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    let a = |body: &str| {
        format!("int five(int x) {{ return {body}; }}\nint other(int);\nint run_a(int x) {{ return other(x); }}\n")
    };
    write("a.c", &a("x * 5 + 2"));
    write(
        "b.c",
        "int other(int x) { return x * 5 + 2; }\nint five(int);\n\
         int (*const table[])(int) = { five };\nint run_b(int x) { return table[0](x); }\n",
    );
    write(
        "main.c",
        "#include <stdio.h>\nint run_a(int), run_b(int);\n\
         int main(void) { printf(\"%d %d\\n\", run_a(4), run_b(4)); return 0; }\n",
    );
    checked(dir, "gcc", "0", &["-O1", "-fPIE", "-ffunction-sections", "-c", "a.c", "b.c", "main.c"]);
    let link = |out: &str, cache: &str, extra: &str| {
        checked(
            dir,
            "clang",
            cache,
            &["-fuse-ld=lld", &ld_path, "main.o", "a.o", "b.o", "-Wl,--icf=all", "-o", out, extra],
        )
    };
    link("prog", cache, "-Wl,--incremental,--no-fork");
    assert_eq!(stdout_of(&dir.join("prog")), "22 22\n");
    write("a.c", &a("x * 3 + 1"));
    checked(dir, "gcc", "0", &["-O1", "-fPIE", "-ffunction-sections", "-c", "a.c"]);
    let stats = link("prog", cache, "-Wl,--incremental,--no-fork,--stats");
    link("fresh", "0", "-Wl,--no-fork");
    assert_eq!(stdout_of(&dir.join("fresh")), "22 13\n", "the fresh link");
    assert_eq!(
        stdout_of(&dir.join("prog")),
        "22 13\n",
        "the patched program calls the old body of five through b.o's table\n{stats}"
    );
}
