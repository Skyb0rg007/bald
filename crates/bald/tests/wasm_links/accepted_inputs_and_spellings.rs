//! WebAssembly links that wasm-ld accepts: unusual inputs and spellings.
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::{Command, Output};

fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) {
    std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
    let output = Command::new("clang")
        .current_dir(dir)
        .args(["--target=wasm32-unknown-unknown", "-O1", "-c"])
        .args(flags)
        .arg(format!("{name}.c"))
        .args(["-o", &format!("{name}.o")])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

fn bald(dir: &Path, args: &[&str]) -> Output {
    Command::new(bald_executable()).current_dir(dir).args(["-flavor", "wasm"]).args(args).output().unwrap()
}

fn linked(dir: &Path, args: &[&str]) -> String {
    let output = bald(dir, args);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{args:?}: {stderr}");
    stderr
}

#[test]
fn universal_linker_infers_wasm_from_objects_and_archives() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "from_wasm", "int f(void) { return 42; }", &[]);
    let run = |args: &[&str]| {
        Command::new(bald_executable()).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
    };
    let check = |args: &[&str]| {
        let output = run(args);
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        assert!(std::fs::read(dir.join("out.wasm")).unwrap().starts_with(b"\0asm"));
    };
    check(&["-r", "from_wasm.o", "-o", "out.wasm"]);
    check(&["--no-entry", "--export=f", "from_wasm.o", "-o", "out.wasm"]);
    let expected = std::fs::read(dir.join("out.wasm")).unwrap();
    for mode in ["rcs", "rcsT"] {
        let archive = format!("{mode}.a");
        let status = Command::new("llvm-ar")
            .current_dir(dir)
            .args(["--format=gnu", mode, &archive, "from_wasm.o"])
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::write(dir.join("link.rsp"), format!("--no-entry --export=f {archive} -o out.wasm")).unwrap();
        check(&["@link.rsp"]);
        assert_eq!(std::fs::read(dir.join("out.wasm")).unwrap(), expected);
    }
    let detailed = run(&["--help-all"]);
    assert!(detailed.status.success());
    let help = String::from_utf8(detailed.stdout).unwrap();
    assert!(help.contains("--import-memory") && help.contains("--export-table"));
    assert!(help.contains("--dependency-file=FILE") && !help.contains("-run <cmd>"));
    assert!(help.contains("--cache=0|PATH"));
    let wasm_help = run(&["-flavor", "wasm", "--help-all"]);
    let hidden = run(&["-flavor", "wasm", "--help-hidden"]);
    assert!(wasm_help.status.success() && hidden.status.success());
    assert_eq!(hidden.stdout, wasm_help.stdout);
    assert!(!run(&["--wasm", "-r", "from_wasm.o", "-o", "out.wasm"]).status.success());
    check(&["-m", "wasm32", "-r", "from_wasm.o", "-o", "out.wasm"]);
}

#[test]
fn universal_linker_infers_wasm_from_library_search() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "entry", "int f(void) { return 42; }", &[]);
    std::fs::create_dir(dir.join("libs")).unwrap();
    for (mode, archive) in [("rcs", "libregular.a"), ("rcsT", "libthin.a")] {
        assert!(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["--format=gnu", mode, &format!("libs/{archive}"), "entry.o"])
                .status()
                .unwrap()
                .success()
        );
    }
    let run = |args: &[&str]| {
        Command::new(bald_executable()).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
    };
    std::fs::write(dir.join("imports.stub"), "#STUB\nunused: f\n").unwrap();
    for name in ["-lregular", "-l:libthin.a"] {
        for flags in [&["--no-entry", "--export=f"][..], &["-r", "--whole-archive"]] {
            for inputs in [&[][..], &["imports.stub"]] {
                let args = [flags, inputs, &["-Llibs", name, "-o", "out.wasm"]].concat();
                let output = run(&args);
                assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
                assert!(std::fs::read(dir.join("out.wasm")).unwrap().starts_with(b"\0asm"));
            }
        }
    }
    let output = run(&["--no-entry", "--bad-wasm-flag", "-Llibs", "-lregular", "-o", "out.wasm"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && stderr.contains("unsupported WebAssembly option: --bad-wasm-flag"), "{stderr}");

    let elf = Command::new("clang")
        .current_dir(dir)
        .args(["--target=x86_64-unknown-linux-gnu", "-fPIC", "-c", "entry.c", "-o", "elf.o"])
        .output()
        .unwrap();
    assert!(elf.status.success(), "{}", String::from_utf8_lossy(&elf.stderr));
    for args in
        [&["-shared", "elf.o", "-o", "libs/libregular.so"][..], &["-e", "0", "-Llibs", "-lregular", "-o", "native.elf"]]
    {
        let output = run(args);
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    }
    assert!(std::fs::read(dir.join("native.elf")).unwrap().starts_with(b"\x7fELF"));
}

#[test]
fn universal_wasm_link_accepts_perf_and_repro_aliases() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "entry", "int f(void) { return 42; }", &[]);
    let run = |extra: &[&str]| {
        Command::new(bald_executable())
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .env_remove("LLD_REPRODUCE")
            .args(["--no-entry", "--export=f"])
            .args(extra)
            .args(["entry.o", "-o", "out.wasm"])
            .output()
            .unwrap()
    };
    let unsupported = run(&["--bad-wasm-flag"]);
    let stderr = String::from_utf8_lossy(&unsupported.stderr);
    assert!(
        !unsupported.status.success() && stderr.contains("unsupported WebAssembly option: --bad-wasm-flag"),
        "{stderr}"
    );

    let output = run(&["--perf", "--repro"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success() && stderr.contains("wasm-inputs:"), "{stderr}");
    let archive = dir.join("out.wasm.repro.tar");
    assert!(archive.is_file());
    std::fs::remove_file(&archive).unwrap();

    let output = run(&["-perf", "--reproduce=custom.tar", "-repro"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success() && stderr.contains("wasm-inputs:"), "{stderr}");
    assert!(dir.join("custom.tar").is_file());
    assert!(!archive.exists());
}

#[test]
fn autodetected_wasm_reports_the_selected_backend_and_parse_errors() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "entry", "int f(void) { return 42; }", &[]);
    let run = |args: &[&str]| {
        Command::new(bald_executable()).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
    };
    let version = run(&["-v", "-r", "entry.o", "-o", "out.wasm"]);
    assert!(version.status.success());
    let banner = String::from_utf8(version.stdout).unwrap();
    assert!(banner.contains("LLD") && banner.lines().count() == 1, "{banner}");
    let streamed = run(&["-v", "-r", "entry.o", "-o", "-"]);
    assert!(streamed.status.success() && streamed.stdout.starts_with(b"\0asm"));
    assert_eq!(streamed.stderr, banner.as_bytes());

    for (extra, message) in [("missing.o", "cannot open missing.o"), ("--threads=5000", "got 5000")] {
        let output = run(&["--no-entry", extra, "entry.o", "-o", "out.wasm"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && stderr.contains(message), "{stderr}");
    }
}

#[test]
fn wasm_reports_preserve_input_output_and_stdout() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "entry", "int f(void) { return 42; }", &[]);
    let object = std::fs::read(dir.join("entry.o")).unwrap();
    let run = |output: &str, flags: &[&str]| bald(dir, &[&["--no-entry", "entry.o", "-o", output][..], flags].concat());
    for flag in ["--Map", "--why-extract", "--dependency-file", "--time-trace", "--reproduce"] {
        for path in ["entry.o", "./out.wasm"] {
            let output = run("out.wasm", &[&format!("{flag}={path}")]);
            assert!(!output.status.success(), "{flag}={path}");
            assert_eq!(std::fs::read(dir.join("entry.o")).unwrap(), object);
            assert!(!dir.join("out.wasm").exists());
        }
    }
    assert!(!run("out.wasm", &["--Map=shared.txt", "--why-extract=./shared.txt"]).status.success());
    assert!(!dir.join("shared.txt").exists());
    let default_trace = dir.join("out.wasm.time-trace.json");
    std::fs::write(&default_trace, &object).unwrap();
    let output = bald(dir, &["--no-entry", "out.wasm.time-trace.json", "-o", "out.wasm", "--time-trace"]);
    assert!(!output.status.success());
    assert_eq!(std::fs::read(&default_trace).unwrap(), object);
    assert!(!dir.join("out.wasm").exists());
    std::fs::write(dir.join("out.wasm"), b"previous result").unwrap();
    std::fs::write(dir.join("map.txt"), b"previous map").unwrap();
    assert!(!run("out.wasm", &["--Map=map.txt", "--time-trace=missing/trace.json"]).status.success());
    assert_eq!(std::fs::read(dir.join("out.wasm")).unwrap(), b"previous result");
    assert_eq!(std::fs::read(dir.join("map.txt")).unwrap(), b"previous map");
    for flag in ["--trace", "--print-map", "--Map=-", "--why-extract=-", "--dependency-file=-", "--print-gc-sections"] {
        let output = run("-", &[flag]);
        assert!(!output.status.success() && output.stdout.is_empty(), "{flag}");
    }

    assert!(
        Command::new("llvm-ar")
            .current_dir(dir)
            .args(["--format=gnu", "rcsT", "thin.a", "entry.o"])
            .status()
            .unwrap()
            .success()
    );
    let output = bald(dir, &["--no-entry", "--export=f", "thin.a", "-o", "out.wasm", "--Map=entry.o"]);
    assert!(!output.status.success());
    assert_eq!(std::fs::read(dir.join("entry.o")).unwrap(), object);
    assert_eq!(std::fs::read(dir.join("out.wasm")).unwrap(), b"previous result");
}

#[test]
fn wasm_thinlto_side_outputs_cannot_replace_inputs_or_reports() {
    if !crate::harness::lto_helper() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "entry", "int f(void) { return 42; }", &["-flto=thin"]);
    let input = dir.join("entry.o");
    let bytes = std::fs::read(&input).unwrap();
    let run = |cache: &str, flags: &[&str]| {
        bald(dir, &[&[cache, "--no-entry", "--export=f", "entry.o", "-o", "out.wasm"][..], flags].concat())
    };
    let index = dir.join("entry.o.thinlto.bc");
    let imports = dir.join("entry.o.imports");
    for (cache, args, expected) in [
        ("--cache=0", &["--thinlto-index-only=entry.o"][..], "would replace input"),
        ("--cache=0", &["--thinlto-emit-index-files", "--Map=./entry.o.thinlto.bc"], "used more than once (ThinLTO)"),
        (
            "--cache=0",
            &["--thinlto-emit-index-files", "--thinlto-emit-imports-files", "--Map=entry.o.imports"],
            "used more than once (ThinLTO)",
        ),
        ("--cache=entry.o.thinlto.bc", &["--thinlto-emit-index-files"], "BALD_CACHE namespace conflicts"),
    ] {
        let output = run(cache, args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && stderr.contains(expected), "{args:?}: {stderr}");
        assert_eq!(std::fs::read(&input).unwrap(), bytes);
        assert!(!index.exists() && !imports.exists() && !dir.join("out.wasm").exists());
    }
    let output = run("--cache=0", &["--thinlto-emit-index-files", "--thinlto-emit-imports-files", "--Map=out.map"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(std::fs::read(&index).unwrap().starts_with(b"BC\xc0\xde"));
    assert!(imports.exists() && dir.join("out.map").exists());

    std::fs::write(&index, b"previous index").unwrap();
    std::fs::remove_file(&imports).unwrap();
    let module = std::fs::read(dir.join("out.wasm")).unwrap();
    let failed = bald(
        dir,
        &[
            "--cache=0",
            "--no-entry",
            "--export=missing",
            "--thinlto-emit-index-files",
            "--thinlto-emit-imports-files",
            "entry.o",
            "-o",
            "out.wasm",
        ],
    );
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(!failed.status.success() && stderr.contains("symbol exported via --export not found"), "{stderr}");
    assert_eq!(std::fs::read(&index).unwrap(), b"previous index");
    assert!(!imports.exists());
    assert_eq!(std::fs::read(dir.join("out.wasm")).unwrap(), module);

    let stage = dir.join("out.wasm.0.0.preopt.bc");
    let failed = run("--cache=0", &["--save-temps", "--thinlto-index-only=out.wasm.0.0.preopt.bc"]);
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(!failed.status.success() && stderr.contains("used more than once (--save-temps)"), "{stderr}");
    assert!(!stage.exists() && !imports.exists());
    assert_eq!(std::fs::read(&index).unwrap(), b"previous index");
    assert_eq!(std::fs::read(dir.join("out.wasm")).unwrap(), module);
    let output = run("--cache=0", &["--save-temps", "--thinlto-index-only=listing"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(std::fs::read(&stage).unwrap().starts_with(b"BC\xc0\xde"));
    assert_eq!(std::fs::read_to_string(dir.join("listing")).unwrap().trim(), "entry.o");
    assert_eq!(std::fs::read(dir.join("out.wasm")).unwrap(), module);

    compile(dir, "second", "int g(void) { return 7; }", &["-flto=thin"]);
    let output = run("--cache=task1", &["--lto-obj-path=task", "--export=g", "second.o"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && stderr.contains("BALD_CACHE namespace conflicts"), "{stderr}");
    assert!(!dir.join("task").exists() && !dir.join("task1").exists());
    assert_eq!(std::fs::read(dir.join("out.wasm")).unwrap(), module);
}

#[test]
fn wasm_save_temps_cannot_replace_a_report() {
    if !crate::harness::lto_helper() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "entry", "int f(void) { return 42; }", &["-flto=full"]);
    let flags = ["--no-entry", "--export=f", "--save-temps", "entry.o", "-o", "out.wasm"];
    linked(dir, &[&flags[..], &["--Map=out.map"]].concat());
    let stage = dir.join("out.wasm.0.0.preopt.bc");
    assert!(std::fs::read(&stage).unwrap().starts_with(b"BC\xc0\xde"));
    assert!(std::fs::read_to_string(dir.join("out.map")).unwrap().contains("FUNC"));
    std::fs::write(&stage, b"previous report").unwrap();
    std::fs::write(dir.join("out.wasm"), b"previous module").unwrap();

    let output = bald(dir, &[&flags[..], &["--Map=./out.wasm.0.0.preopt.bc"]].concat());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && stderr.contains("used more than once (--save-temps)"), "{stderr}");
    assert_eq!(std::fs::read(&stage).unwrap(), b"previous report");
    assert_eq!(std::fs::read(dir.join("out.wasm")).unwrap(), b"previous module");

    compile(dir, "other", "int g(void) { return 7; }", &[]);
    let input = std::fs::read(dir.join("other.o")).unwrap();
    std::fs::write(&stage, &input).unwrap();
    let output = bald(dir, &[&flags[..], &["--cache=0", "out.wasm.0.0.preopt.bc"]].concat());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && stderr.contains("would replace input"), "{stderr}");
    assert_eq!(std::fs::read(&stage).unwrap(), input);
    assert_eq!(std::fs::read(dir.join("out.wasm")).unwrap(), b"previous module");

    std::fs::remove_file(&stage).unwrap();
    let output = bald(dir, &[&flags[..], &["--cache=out.wasm.0.0.preopt.bc"]].concat());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && stderr.contains("BALD_CACHE namespace conflicts"), "{stderr}");
    assert!(!stage.exists());
    assert_eq!(std::fs::read(dir.join("out.wasm")).unwrap(), b"previous module");
}

#[test]
fn wasm_dependency_file_tracks_thin_archive_members_and_replays() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "z-entry", "int helper(void); int f(void) { return helper(); }", &[]);
    compile(dir, "a-member", "int helper(void) { return 42; }", &[]);
    assert!(
        Command::new("llvm-ar")
            .current_dir(dir)
            .args(["--format=gnu", "rcsT", "libhelper.a", "a-member.o"])
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(dir.join("allowed.txt"), "").unwrap();
    let flags = ["--no-entry", "--export=f", "--allow-undefined-file=allowed.txt", "z-entry.o", "-L.", "-lhelper"];
    let run_with_cache = |cache: Option<&str>, extra: &[&str]| {
        Command::new(bald_executable())
            .current_dir(dir)
            .env_remove("BALD_CACHE")
            .args(cache)
            .args(["--incremental", "--stats", "--no-fork"])
            .args(flags)
            .args(extra)
            .output()
            .unwrap()
    };
    let run = |extra: &[&str]| run_with_cache(Some("--cache=cache"), extra);
    let depfile = dir.join("out.d");
    let normal = ["--dependency-file", "out.d", "-o", "out file.wasm"];
    let first = run(&normal);
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let expected = std::fs::read_to_string(&depfile).unwrap();
    assert!(expected.starts_with("out\\ file.wasm: "), "{expected}");
    assert!(expected.contains("z-entry.o:\n"), "{expected}");
    assert!(expected.contains("libhelper.a:\n"), "{expected}");
    assert!(expected.contains("a-member.o:\n"), "{expected}");
    assert!(expected.contains("allowed.txt:\n"), "{expected}");
    std::fs::remove_file(&depfile).unwrap();
    let replay = run(&normal);
    let stderr = String::from_utf8_lossy(&replay.stderr);
    assert!(replay.status.success() && stderr.contains("null-link:"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&depfile).unwrap(), expected);

    let collision = run(&["--dependency-file=./out file.wasm", "-o", "out file.wasm"]);
    assert!(!collision.status.success());
    assert!(std::fs::read(dir.join("out file.wasm")).unwrap().starts_with(b"\0asm"));
    let cache_collision = run_with_cache(
        None,
        &["--dependency-file=default.wasm.bald-cache.d/default.wasm.bald-cache.d", "-o", "default.wasm"],
    );
    assert!(!cache_collision.status.success());
    assert!(String::from_utf8_lossy(&cache_collision.stderr).contains("BALD_CACHE namespace conflicts"));

    std::fs::create_dir(dir.join("directory.wasm")).unwrap();
    let failed_link = run(&["--dependency-file=out.d", "-o", "directory.wasm"]);
    assert!(!failed_link.status.success());
    assert_eq!(std::fs::read_to_string(&depfile).unwrap(), expected);
}

#[test]
fn wasm_fork_controls_share_the_incremental_cache() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "entry", "int f(void) { return 42; }", &[]);
    let run = |flags: &[&str]| {
        let result = Command::new(bald_executable())
            .current_dir(dir)
            .env("BALD_CACHE", dir.join("cache"))
            .args(flags)
            .args(["--incremental", "--stats", "--no-entry", "--export=f", "entry.o", "-o", "out.wasm"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        assert!(result.status.success(), "{flags:?}: {stderr}");
        stderr
    };
    run(&["--no-fork"]);
    let expected = std::fs::read(dir.join("out.wasm")).unwrap();
    for flags in [&[][..], &["-flavor", "wasm", "--fork"], &["--fork", "--no-fork"]] {
        let stderr = run(flags);
        assert!(stderr.contains("null-link:"), "{flags:?}: {stderr}");
        assert_eq!(std::fs::read(dir.join("out.wasm")).unwrap(), expected);
    }
}

/// A weak undefined function taken only by address has no function index;
/// `--emit-relocs` and the link map leave it out instead of panicking.
#[test]
fn address_taken_weak_undefined_functions_need_no_index() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(
        dir,
        "wf",
        "extern __attribute__((weak)) int w(void);\n\
         unsigned long get(void) { return (unsigned long)&w; }\n",
        &[],
    );
    let base = ["wf.o", "--no-entry", "--export=get", "-o", "out.wasm"];
    for extra in [&["--emit-relocs"][..], &["--Map=out.map"], &["--print-map"]] {
        let args: Vec<&str> = base.iter().copied().chain(extra.iter().copied()).collect();
        linked(dir, &args);
    }
}

/// wasm-ld's boolean options take one dash as well as two.
#[test]
fn single_dash_stack_first_spellings_are_accepted() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "m", "int m(void) { return 3; }\n", &[]);
    for option in ["-stack-first", "-no-stack-first"] {
        linked(dir, &["m.o", option, "--no-entry", "--export=m", "-o", "out.wasm"]);
    }
}

/// A lazy archive member that is neither Wasm nor bitcode is skipped with
/// wasm-ld's warning; under `--whole-archive` it is still an error.
#[test]
fn foreign_archive_members_are_skipped_with_a_warning() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "x", "int x(void) { return 5; }\n", &[]);
    compile(dir, "m", "int x(void);\nint m(void) { return x() + 7; }\n", &[]);
    std::fs::write(dir.join("junk.txt"), "hello\n").unwrap();
    // Keep the fixture identical on hosts where llvm-ar defaults to Darwin.
    let output = Command::new("llvm-ar")
        .current_dir(dir)
        .args(["--format=gnu", "rc", "junk.a", "junk.txt", "x.o"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = linked(dir, &["m.o", "junk.a", "--no-entry", "--export=m", "-o", "out.wasm"]);
    assert!(stderr.contains("is neither Wasm object file nor LLVM bitcode"), "{stderr}");
    let whole = bald(dir, &["m.o", "--whole-archive", "junk.a", "--no-entry", "--export=m", "-o", "out.wasm"]);
    assert!(!whole.status.success());
}

/// A name only a linked shared library defines is defined to wasm-ld 23:
/// `--export` of it links, and exports nothing (the name stays an import).
#[test]
fn exports_of_shared_library_definitions_link() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let pic = ["-fPIC", "-fvisibility=default"];
    compile(dir, "so", "int so_data = 5;\nint so_fn(int x) { return x + so_data; }\n", &pic);
    compile(dir, "mn", "int so_fn(int);\nint mymain(void) { return so_fn(1); }\n", &pic);
    linked(dir, &["--shared", "so.o", "-o", "libso.so"]);
    let base = ["mn.o", "libso.so", "--pie", "--no-entry", "--export=mymain"];
    linked(dir, &[&base[..], &["-o", "plain.wasm"]].concat());
    for name in ["so_fn", "so_data"] {
        let export = format!("--export={name}");
        linked(dir, &[&base[..], &[export.as_str(), "-o", "plain.wasm"]].concat());
    }
}

/// A `-r` patch relink rewrites the content-derived build ID too: the
/// output equals a cold link's.
#[test]
fn relocatable_patch_relinks_refresh_the_build_id() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("cold")).unwrap();
    compile(dir, "a", "int helper(int);\nint foo(int x) { return x * 3 + helper(x); }\n", &[]);
    for id in ["--build-id=sha1", "--build-id=fast"] {
        let _ = std::fs::remove_file(dir.join("out.wasm"));
        compile(dir, "b", "int helper(int x) { return x + 7; }\n", &[]);
        let args = ["--incremental", "--stats", "--dependency-file=out.d", id, "-r", "a.o", "b.o", "-o"];
        linked(dir, &[&args[..], &["out.wasm"]].concat());
        let depfile = dir.join("out.d");
        let dependencies = std::fs::read(&depfile).unwrap();
        std::fs::remove_file(&depfile).unwrap();
        compile(dir, "b", "int helper(int x) { return x + 9; }\n", &[]);
        let log = linked(dir, &[&args[..], &["out.wasm"]].concat());
        assert!(log.contains("patch-link:"), "{log}");
        assert_eq!(std::fs::read(&depfile).unwrap(), dependencies);
        let cold = Command::new(bald_executable())
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .args(["-flavor", "wasm"])
            .args(args)
            .arg("cold/out.wasm")
            .output()
            .unwrap();
        assert!(cold.status.success());
        assert!(
            std::fs::read(dir.join("out.wasm")).unwrap() == std::fs::read(dir.join("cold/out.wasm")).unwrap(),
            "{id}: the patched output differs from a cold link"
        );
    }
}

fn tool(dir: &Path, program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).current_dir(dir).args(args).output().ok()?;
    assert!(output.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run(dir: &Path, file: &str) -> Option<String> {
    let script = "const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));\
                  console.log(new WebAssembly.Instance(m,{}).exports.f())";
    tool(dir, "node", &["-e", script, file]).map(|out| out.trim().to_owned())
}

fn locations(dir: &Path, file: &str) -> Option<Vec<(String, String)>> {
    let dump = tool(dir, "llvm-dwarfdump", &["--debug-info", file])?;
    let mut name = None;
    let mut found = Vec::new();
    for line in dump.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("DW_AT_name\t(\"") {
            name = rest.strip_suffix("\")").map(str::to_owned);
        } else if let Some(rest) = line.strip_prefix("DW_AT_location\t(")
            && let Some(name) = name.take()
        {
            found.push((name, rest.trim_end_matches(')').to_owned()));
        }
    }
    Some(found)
}

/// As in wasm-ld 23, `__start_SEC`/`__stop_SEC` keep no segment alive: they
/// bound the live `SEC` segments, and are undefined when none is live.
#[test]
fn section_bounds_keep_no_segment_alive() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "kept", "__attribute__((section(\"mysec\"), used)) int a = 10;\n", &[]);
    compile(dir, "dead", "__attribute__((section(\"mysec\"))) int a = 10;\n", &[]);
    compile(
        dir,
        "sum",
        "__attribute__((section(\"mysec\"))) int b = 30;\n\
         extern int __start_mysec[], __stop_mysec[];\n\
         int f(void) { int s = 0; for (int *p = __start_mysec; p < __stop_mysec; p++) s += *p; return s; }\n",
        &[],
    );
    compile(
        dir,
        "weak",
        "__attribute__((weak)) extern int __start_mysec[];\n\
         int f(void) { return __start_mysec ? 1 : 2; }\n",
        &[],
    );
    let base = ["--no-entry", "--export=f", "-o", "out.wasm"];
    for (inputs, extra, expected) in [
        (["kept.o", "sum.o"], None, "10"),
        (["kept.o", "sum.o"], Some("--no-gc-sections"), "40"),
        (["dead.o", "weak.o"], None, "2"),
    ] {
        let args: Vec<&str> = (inputs.iter().copied()).chain(extra).chain(base).collect();
        linked(dir, &args);
        if let Some(result) = run(dir, "out.wasm") {
            assert_eq!(result, expected, "{args:?}");
        }
    }
    let output = bald(dir, &[&["dead.o", "sum.o"][..], &base].concat());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("sum.o: undefined symbol: __start_mysec")
            && stderr.contains("sum.o: undefined symbol: __stop_mysec"),
        "{stderr}"
    );
}

/// As in wasm-ld, debug info locates a symbol nothing references by its
/// address or function index when its segment or function is emitted.
#[test]
fn debug_info_locates_emitted_unreferenced_symbols() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(
        dir,
        "nd",
        "__attribute__((section(\"grp\"))) int used_data = 1;\n\
         __attribute__((section(\"grp\"))) int unref_data = 42;\n\
         int unused_data = 7;\n\
         int f(void) { return used_data; }\n",
        &["-g"],
    );
    for (extra, emitted) in [
        (None, &["used_data", "unref_data"][..]),
        (Some("--no-gc-sections"), &["used_data", "unref_data", "unused_data"]),
    ] {
        let args: Vec<&str> = ["nd.o", "--no-entry", "--export=f", "-o", "out.wasm"].into_iter().chain(extra).collect();
        linked(dir, &args);
        let Some(found) = locations(dir, "out.wasm") else {
            return;
        };
        let address = |name: &str| {
            let (_, location) = found.iter().find(|(n, _)| n == name).unwrap();
            let hex = location.strip_prefix("DW_OP_addr 0x").unwrap();
            u64::from_str_radix(hex, 16).unwrap()
        };
        for name in emitted {
            assert!(address(name) < 0x2_0000, "{extra:?} {name}: {found:?}");
        }
        assert_eq!(address("unref_data"), address("used_data") + 4, "{found:?}");
        if extra.is_none() {
            assert_eq!(address("unused_data"), 0xffff_ffff, "{found:?}");
        }
    }
}

/// As in wasm-ld, debug info locates TLS variables relative to __tls_base
/// without shared memory too, but not in PIC output without it.
#[test]
fn debug_info_locates_tls_relative_to_the_block() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let source = "int g = 7;\n_Thread_local int tv = 42;\n_Thread_local int tz;\n\
                  int f(void) { return g + tv + tz++; }\n";
    let flags = ["-g", "-matomics", "-mbulk-memory"];
    compile(dir, "tls", source, &flags);
    compile(dir, "tlspic", source, &[&flags[..], &["-fPIC"]].concat());
    for (input, extra, relative) in [
        ("tls.o", &[][..], true),
        ("tls.o", &["--shared-memory", "--import-memory", "--max-memory=131072"], true),
        ("tlspic.o", &["--pie"], false),
    ] {
        let args: Vec<&str> =
            [input, "--no-entry", "--export=f", "-o", "out.wasm"].into_iter().chain(extra.iter().copied()).collect();
        linked(dir, &args);
        let Some(found) = locations(dir, "out.wasm") else {
            return;
        };
        let (_, tv) = found.iter().find(|(n, _)| n == "tv").unwrap();
        assert_eq!(tv.contains("DW_OP_addr 0x0,"), relative, "{args:?}: {found:?}");
    }
}

/// As in wasm-ld 23, `-v` and `-V` print the version and still link (only
/// `--version` stops), so a stale output is replaced; `-v` alone exits 0.
#[test]
fn short_version_flags_print_and_link() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "m", "int m(void) { return 3; }\n", &[]);
    for flag in ["-v", "-V"] {
        std::fs::write(dir.join("out.wasm"), b"stale").unwrap();
        let output = bald(dir, &[flag, "m.o", "--no-entry", "--export=m", "-o", "out.wasm"]);
        assert!(output.status.success(), "{flag}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("bald LLD"));
        assert!(std::fs::read(dir.join("out.wasm")).unwrap().starts_with(b"\0asm"));
        let alone = bald(dir, &[flag]);
        assert!(alone.status.success(), "{flag}: {alone:?}");
    }
}

/// Like wasm-ld's llvm::demangle, Rust v0, Microsoft and extra-underscore
/// Itanium names are demangled in diagnostics and the name section.
#[test]
fn rust_v0_microsoft_and_underscored_itanium_names_are_demangled() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(
        dir,
        "d",
        "int rv0(int) __asm__(\"_RNvNtCs5eVMdFnYaF2_3dep4util6helper\");\n\
         int ms(int) __asm__(\"?foo@@YAHH@Z\");\n\
         int ex(int) __asm__(\"__Z3bazi\");\n\
         int call(int x) { return rv0(x) + ms(x) + ex(x); }\n",
        &[],
    );
    let base = ["d.o", "--no-entry", "--export=call", "-o", "out.wasm"];
    let names = ["dep::util::helper", "int __cdecl foo(int)", "baz(int)"];
    let output = bald(dir, &base);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    for name in names {
        assert!(stderr.contains(&format!("undefined symbol: {name}")), "{stderr}");
    }
    linked(dir, &[&base[..], &["--allow-undefined"]].concat());
    let bytes = std::fs::read(dir.join("out.wasm")).unwrap();
    for name in names {
        assert!(bytes.windows(name.len()).any(|w| w == name.as_bytes()), "{name}");
    }
}

/// As in wasm-ld 23, an object that names `__indirect_function_table`
/// through a symbol keeps the table only while live code uses it; an MVP
/// object that imports it without a table symbol still keeps it.
#[test]
fn table_used_only_by_dead_code_is_dropped() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let source = "int live(int x) { return x; }\n\
                  int dead(int (*f)(int), int x) { return f(x); }\n";
    compile(dir, "sym", source, &["-mreference-types"]);
    compile(dir, "mvp", source, &["-mcpu=mvp"]);
    let table = b"__indirect_function_table";
    for (input, extra, kept) in [("sym.o", &[][..], false), ("sym.o", &["--export=dead"], true), ("mvp.o", &[], true)] {
        let args: Vec<&str> = [input, "--no-entry", "--export=live", "--import-table"]
            .into_iter()
            .chain(extra.iter().copied())
            .chain(["-o", "out.wasm"])
            .collect();
        linked(dir, &args);
        let bytes = std::fs::read(dir.join("out.wasm")).unwrap();
        assert_eq!(bytes.windows(table.len()).any(|w| w == table), kept, "{args:?}");
    }
}
