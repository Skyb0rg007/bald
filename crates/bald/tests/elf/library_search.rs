use bald_test_support_base::elf_tools::{available, readelf};
use bald_test_support_lld::{Flavor, reference_lld, reference_lld_path};
use std::{path::Path, process::Command};

fn success(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn indirect_search_paths_and_dynamic_tags() {
    if !["clang", readelf()].into_iter().all(available) {
        eprintln!("skipping: ELF LLVM tools unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for directory in ["good", "bad"] {
        std::fs::create_dir(root.join(directory)).unwrap();
    }
    let compile = |name: &str, source: &str| compile_pic(root, name, source);
    let child = compile("child", "int child(void) { return 42; }");
    let wrong = compile("wrong", "int wrong(void) { return 1; }");
    let parent = compile(
        "parent",
        "int child(void); int parent(void) { return child(); }",
    );
    let main = compile("main", "int parent(void); void _start(void) { parent(); }");
    for (directory, object) in [("good", &child), ("bad", &wrong)] {
        success(
            reference_lld(Flavor::LdLld)
                .args(["-shared", "-soname", "libchild.so", "-o"])
                .arg(root.join(directory).join("libchild.so"))
                .arg(object),
        );
    }
    let library = root.join("libparent.so");
    success(
        reference_lld(Flavor::LdLld)
            .args(["-shared", "-soname", "libparent.so", "-o"])
            .arg(&library)
            .arg(parent)
            .arg(root.join("good/libchild.so")),
    );
    let link = |linker: &Path, extra: &[String]| {
        let mut command = Command::new(linker);
        command
            .args(["-m", "elf_x86_64", "--no-allow-shlib-undefined"])
            .arg("-o")
            .arg(root.join("out"))
            .arg(&main)
            .arg(&library)
            .args(extra);
        command
    };
    let good = root.join("good").display().to_string();
    let bad = root.join("bad").display().to_string();
    let lld = reference_lld_path(Flavor::LdLld);
    let mut linkers = vec![Path::new(env!("CARGO_BIN_EXE_bald")), &lld];
    if cfg!(target_os = "linux") && Command::new("ld.bfd").arg("--version").output().is_ok() {
        linkers.push(Path::new("ld.bfd"));
    }
    for linker in linkers {
        // Mold/LLD compatibility: unavailable dependencies leave the closure
        // incomplete. GNU ld alone rejects this baseline.
        if linker == Path::new("ld.bfd") {
            assert!(
                !link(linker, &[]).output().unwrap().status.success(),
                "baseline unexpectedly passed: {linker:?}"
            );
        }
        for flags in [
            vec!["-rpath-link".into(), good.clone()],
            vec![format!(
                "--rpath-link={}:{good}",
                root.join("missing").display()
            )],
            vec![
                "--rpath-link".into(),
                root.join("missing").display().to_string(),
                format!("-rpath-link={good}"),
            ],
        ] {
            success(&mut link(linker, &flags));
            let tags = success(Command::new(readelf()).arg("-d").arg(root.join("out")));
            assert!(tags.contains("libparent.so"));
            assert!(
                !tags.contains("libchild.so")
                    && !tags.contains("RPATH")
                    && !tags.contains("RUNPATH"),
                "{tags}"
            );
        }
        // The first existing dependency wins; a later directory must not
        // replace it merely because it would satisfy more symbols.
        if linker != lld {
            assert!(
                !link(linker, &[format!("-rpath-link={bad}:{good}")])
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        }
        assert!(
            !link(linker, &[format!("-rpath-link={good}"), "-lchild".into()])
                .output()
                .unwrap()
                .status
                .success()
        );
        for (flags, expected, absent) in [
            (vec!["--disable-new-dtags"], "(RPATH)", "(RUNPATH)"),
            (vec!["--enable-new-dtags"], "(RUNPATH)", "(RPATH)"),
            (
                vec!["--enable-new-dtags", "--disable-new-dtags"],
                "(RPATH)",
                "(RUNPATH)",
            ),
            (
                vec!["--disable-new-dtags", "--enable-new-dtags"],
                "(RUNPATH)",
                "(RPATH)",
            ),
        ] {
            let mut flags: Vec<String> = flags.into_iter().map(str::to_owned).collect();
            flags.extend([
                format!("-rpath-link={good}"),
                "-rpath=$ORIGIN/runtime".into(),
            ]);
            success(&mut link(linker, &flags));
            let tags = success(Command::new(readelf()).arg("-d").arg(root.join("out")));
            assert!(
                tags.contains(expected)
                    && !tags.contains(absent)
                    && tags.contains("$ORIGIN/runtime"),
                "{tags}"
            );
        }
    }
    // A reproducer must use the archived dependency search tree, even after
    // the original libraries disappear.
    let archive = root.join("repro.tar");
    success(&mut link(
        Path::new(env!("CARGO_BIN_EXE_bald")),
        &[
            format!("-rpath-link={good}"),
            format!("--reproduce={}", archive.display()),
        ],
    ));
    success(
        Command::new("tar")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(root),
    );
    std::fs::rename(root.join("good"), root.join("original-good")).unwrap();
    std::fs::rename(&library, root.join("original-parent.so")).unwrap();
    success(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(root.join("repro"))
            .arg("@response.txt"),
    );
}

/// As in GNU ld, `-l` passes over a library built for another target (an
/// archive by its first object) and keeps searching.
#[test]
fn search_skips_incompatible_libraries() {
    if !["clang", "llvm-ar"].into_iter().all(available) {
        eprintln!("skipping: ELF LLVM tools unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let compile = |name: &str, target: &str, source: &str| {
        let src = root.join(format!("{name}.c"));
        let obj = root.join(format!("{name}.o"));
        std::fs::write(&src, source).unwrap();
        success(
            Command::new("clang")
                .arg(format!("--target={target}"))
                .args(["-fPIC", "-c"])
                .arg(src)
                .arg("-o")
                .arg(&obj),
        );
        obj
    };
    let main = "int foo(void); void _start(void) { foo(); }";
    let foo = "int foo(void) { return 1; }";
    let (main32, main64) = (
        compile("main32", "i386-linux-gnu", main),
        compile("main64", "x86_64-linux-gnu", main),
    );
    let (foo32, foo64) = (
        compile("foo32", "i386-linux-gnu", foo),
        compile("foo64", "x86_64-linux-gnu", foo),
    );
    // l32 holds both kinds of 32-bit library, l64 a 64-bit archive only.
    for directory in ["l32", "l64"] {
        std::fs::create_dir(root.join(directory)).unwrap();
    }
    success(
        reference_lld(Flavor::LdLld)
            .args(["-m", "elf_i386", "-shared", "-o"])
            .arg(root.join("l32/libfoo.so"))
            .arg(&foo32),
    );
    for (archive, object) in [("l32/libfoo.a", &foo32), ("l64/libfoo.a", &foo64)] {
        success(
            Command::new("llvm-ar")
                .arg("rcs")
                .arg(root.join(archive))
                .arg(object),
        );
    }
    let (l32, l64) = (root.join("l32"), root.join("l64"));
    for (main, dirs, library, skipped) in [
        (
            &main64,
            [&l32, &l64],
            "-lfoo",
            &["l32/libfoo.so", "l32/libfoo.a"][..],
        ),
        (&main64, [&l32, &l64], "-l:libfoo.a", &["l32/libfoo.a"]),
        (&main32, [&l64, &l32], "-lfoo", &["l64/libfoo.a"]),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(root.join("out"))
            .arg(main)
            .args(dirs.map(|dir| format!("-L{}", dir.display())))
            .arg(library)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{library}: {stderr}");
        for skipped in skipped {
            let path = root.join(skipped);
            assert!(
                stderr.contains(&format!(
                    "skipping incompatible {} when searching for {library}",
                    path.display()
                )),
                "{stderr}"
            );
        }
    }
}

/// A shared library named directly, or by a script, under a positional
/// `-Bstatic` is refused as GNU ld and lld refuse it, not linked dynamically.
#[test]
fn bstatic_refuses_a_named_shared_library() {
    if !["clang", readelf()].into_iter().all(available) {
        eprintln!("skipping: ELF LLVM tools unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let compile = |name: &str, source: &str| compile_pic(root, name, source);
    let main = compile("main", "int foo(void); void _start(void) { foo(); }");
    let foo = compile("foo", "int foo(void) { return 1; }");
    let library = root.join("libfoo.so");
    success(
        reference_lld(Flavor::LdLld)
            .args(["-shared", "-o"])
            .arg(&library)
            .arg(&foo),
    );
    let script = root.join("foo.ld");
    std::fs::write(&script, format!("INPUT({})\n", library.display())).unwrap();
    let link = |flags: &[&str], input: &Path| {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(root.join("out"))
            .arg(&main)
            .args(flags)
            .arg(input)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap()
    };
    for input in [&library, &script] {
        let output = link(&["-Bstatic"], input);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success()
                && stderr.contains(&format!(
                    "attempted static link of dynamic object `{}`",
                    library.display()
                )),
            "{input:?}: {stderr}"
        );
        let output = link(&["-Bstatic", "-Bdynamic"], input);
        assert!(output.status.success(), "{input:?}");
        // After an input, GNU ld's -static is a positional -Bstatic too:
        // refused under it, linked dynamically after a -Bdynamic ends it.
        let output = link(&["-static"], input);
        assert!(!output.status.success(), "{input:?}");
        let output = link(&["-static", "-Bdynamic"], input);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{input:?}: {stderr}");
        let dynamic = success(Command::new(readelf()).arg("-dW").arg(root.join("out")));
        assert!(dynamic.contains("libfoo.so"), "{input:?}: {dynamic}");
        // Ahead of every input it makes the whole link static, as in GNU ld.
        let output = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(root.join("out"))
            .arg("-static")
            .arg(&main)
            .arg("-Bdynamic")
            .arg(input)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(!output.status.success(), "{input:?}");
    }
}

/// A script's `INPUT(-lfoo)` is searched like the command line's: under the
/// `-Bstatic` in force where the script is read it takes the archive, and a
/// shared library without DT_SONAME is recorded as `libfoo.so`, as GNU ld
/// records it, not by the path the search found.
#[test]
fn script_library_follows_bstatic_and_records_its_name() {
    if !["clang", "llvm-ar", readelf()].into_iter().all(available) {
        eprintln!("skipping: ELF LLVM tools unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let lib = root.join("lib");
    std::fs::create_dir(&lib).unwrap();
    let compile = |name: &str, source: &str| compile_pic(root, name, source);
    let main = compile("main", "int real(void); void _start(void) { real(); }");
    let real = compile("real", "int real(void) { return 1; }");
    success(
        reference_lld(Flavor::LdLld)
            .args(["-shared", "-o"])
            .arg(lib.join("libreal.so"))
            .arg(&real),
    );
    success(
        Command::new("llvm-ar")
            .arg("rcs")
            .arg(lib.join("libreal.a"))
            .arg(&real),
    );
    let script = root.join("real.ld");
    std::fs::write(&script, "INPUT(-lreal)\n").unwrap();
    for (flags, needed) in [(&[][..], Some("[libreal.so]")), (&["-Bstatic"], None)] {
        let out = root.join("out");
        let output = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(&out)
            .arg(&main)
            .arg(format!("-L{}", lib.display()))
            .args(flags)
            .arg(&script)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{flags:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let tags = success(Command::new(readelf()).arg("-d").arg(&out));
        let recorded = tags
            .lines()
            .find(|line| line.contains("(NEEDED)"))
            .and_then(|line| line.split_whitespace().last());
        assert_eq!(recorded, needed, "{flags:?}: {tags}");
    }
}

fn compile_pic(root: &Path, name: &str, source: &str) -> std::path::PathBuf {
    let src = root.join(format!("{name}.c"));
    let obj = root.join(format!("{name}.o"));
    std::fs::write(&src, source).unwrap();
    success(
        Command::new("clang")
            .args(["--target=x86_64-linux-gnu", "-fPIC", "-c"])
            .arg(src)
            .arg("-o")
            .arg(&obj),
    );
    obj
}

/// Run as GNU ld, `LD_RUN_PATH` is the run path of an output with no
/// `-rpath`, as written (checked against ld.bfd 2.42);
/// ld.lld ignores it. A cached relink under another value sees the change.
/// bald wrote no run path.
#[test]
fn ld_run_path_is_the_run_path_without_rpath() {
    if !["clang", readelf()].into_iter().all(available) {
        eprintln!("skipping: ELF LLVM tools unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let object = compile_pic(root, "f", "int f(void) { return 1; }");
    let lld = root.join("ld.lld");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_bald"), &lld).unwrap();
    let tags = |linker: &Path, run_path: Option<&str>, flags: &[&str]| {
        let mut command = Command::new(linker);
        command.env_remove("LD_RUN_PATH").current_dir(root);
        if let Some(value) = run_path {
            command.env("LD_RUN_PATH", value);
        }
        success(
            command
                .args(["-shared", "-o", "g.so"])
                .arg(&object)
                .args(flags),
        );
        success(Command::new(readelf()).arg("-d").arg(root.join("g.so")))
    };
    let bald = Path::new(env!("CARGO_BIN_EXE_bald"));
    let mut linkers = vec![bald];
    if cfg!(target_os = "linux") && Command::new("ld.bfd").arg("--version").output().is_ok() {
        linkers.push(Path::new("ld.bfd"));
    }
    for linker in linkers {
        let run_path = tags(linker, Some("/xx:$ORIGIN/yy"), &[]);
        assert!(
            run_path.contains("(RUNPATH)") && run_path.contains("[/xx:$ORIGIN/yy]"),
            "{run_path}"
        );
        // The relink cache is not fooled by the changed variable.
        let run_path = tags(linker, Some("/zz"), &[]);
        assert!(
            run_path.contains("[/zz]") && !run_path.contains("/xx"),
            "{run_path}"
        );
        let rpath = tags(linker, Some("/xx"), &["--disable-new-dtags"]);
        assert!(
            rpath.contains("(RPATH)") && rpath.contains("[/xx]"),
            "{rpath}"
        );
        let option = tags(linker, Some("/xx"), &["-rpath", "/opt"]);
        assert!(
            option.contains("[/opt]") && !option.contains("/xx"),
            "{option}"
        );
        let none = tags(linker, None, &[]);
        assert!(
            !none.contains("RUNPATH") && !none.contains("RPATH"),
            "{none}"
        );
    }
    let lld_tags = tags(&lld, Some("/xx"), &[]);
    assert!(
        !lld_tags.contains("RUNPATH") && !lld_tags.contains("/xx"),
        "{lld_tags}"
    );
}
