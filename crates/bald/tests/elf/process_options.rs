#![cfg(not(windows))]

//! ELF end-to-end tests: mold's process and tooling options (`--chroot`,
//! `--repro`, `-run`, `--perf`, `--quick-exit`, `--fork`, `--detach`).

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_dynamic::driver::assert_success;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BALD: &str = env!("CARGO_BIN_EXE_bald");

/// `_start` exits with `bar()`, which a separate archive member defines.
const START: &str =
    ".text\n.globl _start\n_start:\n call bar\n mov %eax, %edi\n mov $60, %eax\n syscall\n";
const BAR: &str = ".text\n.globl bar\nbar:\n mov $7, %eax\n ret\n";

fn bald(dir: &Path, args: &[&str]) -> Output {
    Command::new(BALD)
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run bald")
}

fn untar(tar: &Path, into: &Path) {
    std::fs::create_dir_all(into).unwrap();
    output_ok(
        Command::new("tar").arg("xf").arg(tar).arg("-C").arg(into),
        "tar",
    );
}

/// A root holding `/src/start.o`, `/libs/libbar.a` and `/src/exports.map`.
fn chroot_tree(t: &mut TestDir) -> PathBuf {
    let root = t.path("root");
    for dir in ["src", "libs", "out"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    let start = t.obj("start.s", START, &[]);
    let bar = t.obj("bar.s", BAR, &[]);
    std::fs::rename(&start, root.join("src/start.o")).unwrap();
    output_ok(
        Command::new("ar")
            .arg("crs")
            .arg(root.join("libs/libbar.a"))
            .arg(&bar),
        "ar",
    );
    std::fs::write(root.join("src/exports.map"), "V1 { global: *; };\n").unwrap();
    root
}

/// mold's --chroot rebases every absolute path the link touches: direct
/// inputs, -L directories, parser-read scripts and the outputs. Relative names
/// stay in the working directory, and the option works wherever it appears.
#[test]
fn chroot_resolves_absolute_paths_under_the_root() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let root = chroot_tree(&mut t);
    let link = [
        "/src/start.o",
        "-L/libs",
        "-lbar",
        "--version-script",
        "/src/exports.map",
        "-o",
        "/out/prog",
        "--dependency-file",
        "/out/prog.d",
    ];
    // Absent from the host, the same names fail without a root.
    let out = bald(t.dir.path(), &link);
    assert!(!out.status.success(), "linked without --chroot");

    for (spelling, dir) in [
        (format!("--chroot={}", root.display()), t.dir.path()),
        ("-chroot=.".to_string(), root.as_path()),
    ] {
        let _ = std::fs::remove_file(root.join("out/prog"));
        let mut args = link.to_vec();
        // Last on the line: the version script before it is still rooted.
        args.push(&spelling);
        assert_success(&bald(dir, &args));
        let status = Command::new(root.join("out/prog")).status().unwrap();
        assert_eq!(status.code(), Some(7), "{spelling}");
        // Inputs are recorded by their logical names, as mold records them;
        // the rule's target is the output where it was written.
        let deps = std::fs::read_to_string(root.join("out/prog.d")).unwrap();
        let (target, inputs) = deps.split_once(':').unwrap();
        assert!(target.ends_with("out/prog"), "{deps}");
        assert!(inputs.contains(" /src/start.o"), "{deps}");
        assert!(inputs.contains(" /libs/libbar.a"), "{deps}");
        assert!(!inputs.contains(&*root.to_string_lossy()), "{deps}");
    }
}

/// mold's --repro writes `<output>.repro.tar`; its response file replays the
/// link to the same bytes, including a --chroot link, whose archive holds the
/// files at their logical paths so the replay needs no root.
#[test]
fn repro_writes_a_reproducer_beside_the_output() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let root = chroot_tree(&mut t);
    let chroot = format!("--chroot={}", root.display());
    for (args, output, tar) in [
        (
            vec!["src/start.o", "-Llibs", "-lbar", "-o", "prog", "--repro"],
            root.join("prog"),
            root.join("prog.repro.tar"),
        ),
        (
            vec![
                "-repro",
                "/src/start.o",
                "-L/libs",
                "-lbar",
                "-o",
                "/out/prog",
                &chroot,
            ],
            root.join("out/prog"),
            root.join("out/prog.repro.tar"),
        ),
    ] {
        assert_success(&bald(&root, &args));
        let unpacked = t.path("unpacked");
        let _ = std::fs::remove_dir_all(&unpacked);
        untar(&tar, &unpacked);
        let replay = unpacked.join("prog.repro");
        let response = std::fs::read_to_string(replay.join("response.txt")).unwrap();
        assert!(!response.contains("repro\""), "{response}");
        // Only ld.lld's own `--chroot .`, at the start: the original root is
        // not where the replay finds the files.
        assert!(response.starts_with("\"--chroot\"\n\".\"\n"), "{response}");
        assert!(!response.contains("--chroot="), "{response}");
        assert_success(&bald(&replay, &["@response.txt", "-o", "again"]));
        assert_eq!(
            std::fs::read(&output).unwrap(),
            std::fs::read(replay.join("again")).unwrap(),
            "{args:?}: the replay is a different binary"
        );
    }
}

/// A reproduction replays from its tar alone, as ld.lld 23's does: its
/// response file starts with `--chroot .`, so the absolute paths in a GROUP
/// script (libc.so's) find their copies in the tar rather than the host's
/// files, and `-Map` and `-o` keep only their file names. bald kept both
/// absolute and left the GROUP's paths to the host.
#[test]
fn reproduce_replays_absolute_script_paths_from_the_tar() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let start = t.obj("start.s", START, &[]);
    let bar = t.obj("bar.s", BAR, &[]);
    let dir = std::fs::canonicalize(t.path("")).unwrap();
    std::fs::create_dir_all(dir.join("lib")).unwrap();
    std::fs::create_dir_all(dir.join("out")).unwrap();
    output_ok(
        Command::new("ar")
            .arg("rcs")
            .arg(dir.join("lib/libbar.a"))
            .arg(&bar),
        "ar",
    );
    let group = format!("GROUP({})\n", dir.join("lib/libbar.a").display());
    std::fs::write(dir.join("libscript.so"), group).unwrap();
    let map = format!("-Map={}", dir.join("out/prog.map").display());
    let output = dir.join("out/prog");
    let mut responses = Vec::new();
    let reference = bald_test_support_lld::reference_lld_path(bald_test_support_lld::Flavor::LdLld);
    for (name, linker) in [("bald", PathBuf::from(BALD)), ("lld", reference)] {
        let tar = dir.join(format!("{name}.tar"));
        let link = Command::new(linker)
            .current_dir(&dir)
            .arg(&start)
            .args(["-L.", "-lscript", &map, "-o"])
            .arg(&output)
            .arg(format!("--reproduce={}", tar.display()))
            .output()
            .unwrap();
        assert_success(&link);
        std::fs::copy(&output, dir.join(format!("{name}.out"))).unwrap();
        untar(&tar, &dir.join("unpacked"));
        let text = std::fs::read_to_string(dir.join(format!("unpacked/{name}/response.txt")));
        // One token per line, quoted by bald; lld writes an option and its
        // value on one line.
        let tokens: Vec<String> = (text.unwrap().split_whitespace())
            .map(|token| {
                token
                    .trim_matches('"')
                    .trim_start_matches("--Map")
                    .to_owned()
            })
            .collect();
        responses.push(tokens);
    }
    for tokens in &responses {
        assert_eq!(tokens[..2], ["--chroot", "."], "{tokens:?}");
        let o = tokens.iter().position(|token| token == "-o").unwrap();
        assert_eq!(tokens[o + 1], "prog", "{tokens:?}");
        assert!(
            tokens
                .iter()
                .any(|token| token.trim_start_matches("-Map=") == "prog.map"),
            "{tokens:?}"
        );
    }
    // The replay reads the archive from the tar: the host's is gone.
    std::fs::rename(dir.join("lib"), dir.join("moved")).unwrap();
    let replay = dir.join("unpacked/bald");
    assert_success(&bald(&replay, &["@response.txt"]));
    assert_eq!(
        std::fs::read(dir.join("bald.out")).unwrap(),
        std::fs::read(replay.join("prog")).unwrap()
    );
    assert!(replay.join("prog.map").exists());
}

/// The replay `bald @response.txt` tokenizes in bald's default mode, so a
/// link run with `--rsp-quoting=windows` must not write a Windows-quoted
/// response file: GNU rules would drop the backslash in this soname.
#[test]
fn repro_response_quoting_matches_the_replay() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let bar = t.obj("bar.s", BAR, &[]);
    let dir = t.dir.path().to_owned();
    let args = ["-shared", "-soname", r"lib\bar.so", bar.to_str().unwrap()];
    let tar = dir.join("q.tar");
    let mut first = vec!["--rsp-quoting=windows", "-o", "first.so"];
    first.extend(args);
    let reproduce = format!("--reproduce={}", tar.display());
    first.push(&reproduce);
    assert_success(&bald(&dir, &first));
    let unpacked = dir.join("unpacked");
    untar(&tar, &unpacked);
    let replay = unpacked.join("q");
    assert_success(&bald(&replay, &["@response.txt", "-o", "again.so"]));
    assert_eq!(
        std::fs::read(dir.join("first.so")).unwrap(),
        std::fs::read(replay.join("again.so")).unwrap(),
        "the replay is a different library"
    );
}

/// `bald -run CMD`: a compiler driver's exec of its linker runs bald. The
/// proof is bald's own answers — its version banner and its --perf phases,
/// which the GNU linker would reject.
#[test]
fn run_substitutes_bald_for_the_linker_a_driver_executes() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("prog.c"),
        "#include <stdio.h>\nint main(void){puts(\"linked\");return 0;}\n",
    )
    .unwrap();
    let mut drivers = 0;
    for driver in ["gcc", "clang"] {
        if Command::new(driver).arg("--version").output().is_err() {
            eprintln!("note: {driver} not installed");
            continue;
        }
        drivers += 1;
        let out = bald(t.dir.path(), &["-run", driver, "-Wl,--version", "prog.c"]);
        assert_success(&out);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("bald "), "{driver}: {stdout}");

        let exe = format!("prog-{driver}");
        let out = bald(
            t.dir.path(),
            &["--run", driver, "-Wl,--perf", "-o", &exe, "prog.c"],
        );
        assert_success(&out);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("bald:") && stderr.contains("write:"),
            "{stderr}"
        );
        let linked = run(&t.path(&exe));
        assert_eq!(String::from_utf8_lossy(&linked.stdout), "linked\n");
    }
    assert!(drivers > 0, "no compiler driver to test with");
    // Naming the linker itself runs bald directly, as mold does.
    let out = bald(t.dir.path(), &["-run", "ld.lld", "--version"]);
    assert_success(&out);
    let banner = String::from_utf8_lossy(&out.stdout);
    assert!(banner.contains("bald "), "{banner}");
    let out = bald(t.dir.path(), &["-run"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("-run: argument missing"));
}

/// --fork/--quick-exit/--detach choose how the process ends, never what it
/// writes; --perf is the phase timing --stats prints.
#[test]
fn process_lifetime_options_do_not_change_the_output() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("start.s", START, &[]);
    t.compile("bar.s", BAR, &["-g"]);
    let baseline = std::fs::read(t.link_ok(&["--separate-debug-file"])).unwrap();
    let debug = std::fs::read(t.path("out.dbg")).unwrap();
    for flag in [
        "--fork",
        "-fork",
        "--no-fork",
        "--quick-exit",
        "--no-quick-exit",
        "-no-quick-exit",
        "--detach",
        "--no-detach",
        "-detach",
    ] {
        let exe = t.link_ok(&[flag, "--separate-debug-file"]);
        assert_eq!(std::fs::read(exe).unwrap(), baseline, "{flag}");
        assert_eq!(std::fs::read(t.path("out.dbg")).unwrap(), debug, "{flag}");
    }
    for flag in ["--perf", "-perf"] {
        let (_, out) = t.link(&[flag]);
        assert_success(&out);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("write:"), "{flag}: {stderr}");
    }
}

/// --no-quick-exit leaves through `exit`, so exit handlers run: here a
/// preloaded library's destructor, which is how profilers and coverage
/// runtimes write their data.
#[test]
fn no_quick_exit_runs_exit_handlers() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("start.s", START, &[]);
    t.compile("bar.s", BAR, &[]);
    let src = t.path("marker.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\n#include <stdlib.h>\n\
         __attribute__((destructor)) static void done(void){\n\
           const char *p = getenv(\"MARKER\"); FILE *f = p ? fopen(p, \"w\") : 0; if (f) fclose(f);\n\
         }\n",
    )
    .unwrap();
    let shim = t.path("marker.so");
    output_ok(
        Command::new("cc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&shim)
            .arg(&src),
        "cc",
    );
    let marker = t.path("marker");
    let out = Command::new(BALD)
        .env("LD_PRELOAD", &shim)
        .env("MARKER", &marker)
        .args(["--no-fork", "--no-quick-exit", "-o"])
        .arg(t.path("out"))
        .args(&t.objects)
        .output()
        .unwrap();
    assert_success(&out);
    assert!(marker.exists(), "exit handlers did not run");
}

/// `-o` naming something that is not a regular file, such as `/dev/null` or a
/// FIFO, is written through rather than replaced.
#[test]
fn outputs_that_are_not_regular_files_are_written_through() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        "void _start(void) { __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }",
        &["-ffreestanding", "-fno-pic"],
    );
    let regular = t.link_ok(&[]);
    let expected = std::fs::read(&regular).unwrap();
    let fifo = t.path("pipe");
    let made = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .is_ok_and(|status| status.success());
    if !made {
        eprintln!("skipping: mkfifo unavailable");
        return;
    }
    let reader = {
        let fifo = fifo.clone();
        std::thread::spawn(move || std::fs::read(fifo).unwrap())
    };
    let (_, output) = t.link(&["-o", fifo.to_str().unwrap()]);
    assert_success(&output);
    let received = reader.join().unwrap();
    assert!(
        std::fs::symlink_metadata(&fifo)
            .unwrap()
            .file_type()
            .is_fifo()
    );
    // A static executable has no path-dependent bytes to differ in.
    assert_eq!(received.len(), expected.len());
    assert_eq!(received, expected);
}

/// A FIFO where the relink cache would go beside the output, named directly
/// or through a symbolic link to it, holds no cache: the link runs without
/// one and leaves the FIFO alone. Opening it for the cache waited forever
/// for a writer. ld.lld and GNU ld keep no cache, so they finish too.
#[test]
fn a_fifo_beside_the_output_holds_no_relink_cache() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        "void _start(void) { __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }",
        &["-ffreestanding", "-fno-pic"],
    );
    std::os::unix::fs::symlink("target.bin", t.path("link")).unwrap();
    for (output, fifo) in [("out", "out.bald-cache"), ("link", "link.bald-cache")] {
        let made = Command::new("mkfifo")
            .arg(t.path(fifo))
            .status()
            .is_ok_and(|status| status.success());
        if !made {
            eprintln!("skipping: mkfifo unavailable");
            return;
        }
        let mut child = Command::new(BALD)
            .arg("-o")
            .arg(t.path(output))
            .args(&t.objects)
            .env_remove("BALD_CACHE")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let status =
            bald_test_support_base::wait_child(&mut child, std::time::Duration::from_secs(60));
        assert!(
            status.is_some_and(|status| status.success()),
            "-o {output} with a FIFO at {fifo}: {status:?}"
        );
        let file_type = std::fs::symlink_metadata(t.path(fifo)).unwrap().file_type();
        assert!(file_type.is_fifo(), "{fifo} was replaced");
    }
}

/// An output that is a symbolic link to `/proc/self/fd/1` (what
/// `/dev/stdout` names) is written through, as GNU ld does: the bytes reach
/// the linker's standard output, even when that is a regular file. bald
/// replaced the link with a regular file, which done to `/dev/stdout`
/// clobbered the system's. A link to a regular file is replaced by the
/// output and its target left alone, as ld.bfd 2.42, gold and ld.lld do;
/// bald wrote through it. A link to no file is written through: it stays,
/// and the file it names is created, as in ld.bfd and gold.
#[test]
fn symbolic_link_outputs_are_written_through() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        "void _start(void) { __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }",
        &["-ffreestanding", "-fno-pic"],
    );
    let expected = std::fs::read(t.link_ok(&[])).unwrap();
    let is_link = |path: &Path| {
        std::fs::symlink_metadata(path)
            .unwrap()
            .file_type()
            .is_symlink()
    };

    let stdout = t.path("stdout");
    std::os::unix::fs::symlink("/proc/self/fd/1", &stdout).unwrap();
    let captured = t.path("captured.bin");
    let output = Command::new(BALD)
        .arg("-o")
        .arg(&stdout)
        .args(&t.objects)
        .stdout(std::fs::File::create(&captured).unwrap())
        .output()
        .unwrap();
    assert_success(&output);
    assert!(is_link(&stdout));
    assert_eq!(std::fs::read(&captured).unwrap(), expected);

    let target = t.path("target.bin");
    std::fs::write(&target, b"previous output").unwrap();
    let link = t.path("link");
    std::os::unix::fs::symlink("target.bin", &link).unwrap();
    let (_, output) = t.link(&["-o", link.to_str().unwrap()]);
    assert_success(&output);
    assert!(!is_link(&link));
    assert_eq!(std::fs::read(&link).unwrap(), expected);
    assert_eq!(std::fs::read(&target).unwrap(), b"previous output");

    let dangling = t.path("dangling");
    std::os::unix::fs::symlink("created.bin", &dangling).unwrap();
    let (_, output) = t.link(&["-o", dangling.to_str().unwrap()]);
    assert_success(&output);
    assert!(is_link(&dangling));
    assert_eq!(std::fs::read(t.path("created.bin")).unwrap(), expected);
}

/// Run as ld.lld, bald replaces an output's symbolic link with the output,
/// as ld.lld does (18.1.3 and 23.1.1), a loop included; the GNU drivers
/// refuse a loop.
#[test]
fn ld_lld_replaces_a_symbolic_link_output() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        "void _start(void) { __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }",
        &["-ffreestanding", "-fno-pic"],
    );
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(BALD, &lld).unwrap();
    std::fs::write(t.path("target.bin"), b"previous output").unwrap();
    std::os::unix::fs::symlink("target.bin", t.path("link")).unwrap();
    std::os::unix::fs::symlink("lb", t.path("la")).unwrap();
    std::os::unix::fs::symlink("la", t.path("lb")).unwrap();
    for name in ["link", "la"] {
        let output = Command::new(&lld)
            .arg("-o")
            .arg(t.path(name))
            .args(&t.objects)
            .output()
            .unwrap();
        assert_success(&output);
        let metadata = std::fs::symlink_metadata(t.path(name)).unwrap();
        assert!(metadata.is_file(), "{name} is still a link");
    }
    assert_eq!(
        std::fs::read(t.path("target.bin")).unwrap(),
        b"previous output"
    );
}

/// Symbolic links that never end are an error, as GNU ld's open reports
/// them; bald stopped following and replaced the first link with the
/// output. And `/dev/fd/3` is a link in `/proc` though its own directory is
/// not: GNU ld writes through the descriptor, keeping the file's inode and
/// its hard links, where bald followed the link and replaced the file.
#[test]
fn symbolic_link_loops_and_descriptor_outputs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        "void _start(void) { __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }",
        &["-ffreestanding", "-fno-pic"],
    );
    let expected = std::fs::read(t.link_ok(&[])).unwrap();
    std::os::unix::fs::symlink("lb", t.path("la")).unwrap();
    std::os::unix::fs::symlink("la", t.path("lb")).unwrap();
    let (_, output) = t.link(&["-o", t.path("la").to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Too many levels of symbolic links"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        std::fs::symlink_metadata(t.path("la"))
            .unwrap()
            .is_symlink()
    );

    std::fs::write(t.path("f"), b"previous output").unwrap();
    std::fs::hard_link(t.path("f"), t.path("f2")).unwrap();
    let script = format!("exec \"$0\" -o /dev/fd/3 {} 3>f", t.objects[0].display());
    let output = Command::new("sh")
        .current_dir(t.path(""))
        .args(["-c", &script, BALD])
        .output()
        .unwrap();
    assert_success(&output);
    assert_eq!(std::fs::read(t.path("f2")).unwrap(), expected);

    // The file reached is made executable as GNU ld makes it: its mode
    // gains the execute bits the umask allows (0600 becomes 0711 under
    // umask 022); a -r link's object keeps its mode.
    use std::os::unix::fs::PermissionsExt;
    for (args, mode) in [("", 0o711), ("-r", 0o600)] {
        std::fs::write(t.path("g"), b"previous output").unwrap();
        std::fs::set_permissions(t.path("g"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let script = format!(
            "umask 022; exec \"$0\" {args} -o /dev/fd/3 {} 3>g",
            t.objects[0].display()
        );
        let output = Command::new("sh")
            .current_dir(t.path(""))
            .args(["-c", &script, BALD])
            .output()
            .unwrap();
        assert_success(&output);
        let actual = std::fs::metadata(t.path("g")).unwrap().permissions().mode() & 0o777;
        assert_eq!(actual, mode, "{args:?}: {actual:o}");
    }
}

/// An output reached through a symbolic link is still called by the name
/// the command line gave: GNU ld (and ld.lld) write `link.out:` as the
/// `--dependency-file` rule's target, which is what ninja checks for.
/// bald named the link's target, and kept its relink cache beside it.
#[test]
fn symbolic_link_outputs_keep_their_name() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        "void _start(void) { __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }",
        &["-ffreestanding", "-fno-pic"],
    );
    std::fs::create_dir_all(t.path("real")).unwrap();
    std::os::unix::fs::symlink("real/target.out", t.path("link.out")).unwrap();
    let mut args = vec!["-o", "link.out", "--dependency-file=dep.d"];
    let objects: Vec<String> = t.objects.iter().map(|o| o.display().to_string()).collect();
    args.extend(objects.iter().map(String::as_str));
    let output = bald(&t.path(""), &args);
    assert_success(&output);
    let rule = std::fs::read_to_string(t.path("dep.d")).unwrap();
    assert!(rule.starts_with("link.out:"), "{rule}");
    assert!(t.path("real/target.out").is_file());
    assert!(!t.path("real/target.out.bald-cache").exists());
}

/// An input that is the output file itself is refused, as GNU ld refuses it
/// ("input file 'a.o' is the same as output file"): named directly, through
/// an output that is a symbolic link to it, through an input's own symbolic
/// link of any name, from a `-T` linker script, or in a relocatable link
/// (checked against ld.bfd 2.42). bald overwrote the input with the output. Like GNU ld,
/// a hard link to an input and a `-l` search are not checked: the output
/// replaces the name, and the input keeps its bytes.
#[test]
fn inputs_that_are_the_output_file_are_refused() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "start.s",
        ".globl _start\n_start:\n mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );
    let original = std::fs::read(&object).unwrap();
    let dir = t.path("");
    std::fs::write(t.path("in.ld"), "INPUT(start.o)\n").unwrap();
    std::fs::copy(&object, t.path("copy.o")).unwrap();
    std::os::unix::fs::symlink("start.o", t.path("link.out")).unwrap();
    for args in [
        &["start.o", "-o", "start.o"][..],
        &["start.o", "-o", "./start.o"],
        &["start.o", "-o", "link.out"],
        &["-r", "start.o", "-o", "link.out"],
        &["-T", "in.ld", "-o", "start.o"],
        &["copy.o", "--just-symbols=start.o", "-o", "start.o"],
    ] {
        let output = bald(&dir, args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}");
        assert!(
            stderr.contains("input file 'start.o' is the same as output file"),
            "{args:?}: {stderr}"
        );
        assert_eq!(std::fs::read(&object).unwrap(), original, "{args:?}");
    }
    // Through an input's own symbolic link of another name, which bald
    // skipped by its name; ld.bfd compares real paths.
    std::os::unix::fs::symlink("start.o", t.path("alias")).unwrap();
    std::fs::create_dir(t.path("sub")).unwrap();
    std::os::unix::fs::symlink("..", t.path("sub/up")).unwrap();
    std::fs::write(t.path("alias.ld"), "GROUP(alias)\n").unwrap();
    for (args, name) in [
        (&["alias", "-o", "start.o"][..], "alias"),
        (&["-r", "sub/up/alias", "-o", "start.o"], "sub/up/alias"),
        (
            &["copy.o", "--just-symbols=alias", "-o", "start.o"],
            "alias",
        ),
        (&["-T", "alias.ld", "-o", "start.o"], "alias"),
    ] {
        let output = bald(&dir, args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}");
        assert!(
            stderr.contains(&format!("input file '{name}' is the same as output file")),
            "{args:?}: {stderr}"
        );
        // The invocation's fault, though the link finds it opening inputs.
        assert!(
            stderr.contains("error[invalid-invocation]"),
            "{args:?}: {stderr}"
        );
        assert_eq!(std::fs::read(&object).unwrap(), original, "{args:?}");
    }
    std::fs::hard_link(&object, t.path("peer.o")).unwrap();
    assert_success(&bald(&dir, &["start.o", "-o", "peer.o"]));
    assert_eq!(std::fs::read(&object).unwrap(), original);
    output_ok(
        Command::new("ar")
            .current_dir(&dir)
            .args(["rcs", "libstart.a", "start.o"]),
        "ar",
    );
    assert_success(&bald(
        &dir,
        &["-u", "_start", "-L.", "-lstart", "-o", "libstart.a"],
    ));
    // A script that is an input is read after GNU ld opens the output, so
    // ld.bfd links its INPUT and GROUP entries though one is the output,
    // as bald now does; the output replaces the name.
    std::fs::write(t.path("group.ld"), "GROUP(alias)\n").unwrap();
    for script in ["in.ld", "group.ld"] {
        for linker in [PathBuf::from(BALD), PathBuf::from("ld.bfd")] {
            std::fs::write(&object, &original).unwrap();
            let output = Command::new(&linker)
                .current_dir(&dir)
                .args([script, "-o", "start.o"])
                .output()
                .unwrap();
            assert_success(&output);
            assert_eq!(
                std::fs::read(&object).unwrap()[16],
                2,
                "{linker:?} {script}"
            );
        }
    }
    std::fs::write(&object, &original).unwrap();
    // An archive through a symbolic link.
    output_ok(
        Command::new("ar")
            .current_dir(&dir)
            .args(["rcs", "libpeer.a", "copy.o"]),
        "ar",
    );
    std::os::unix::fs::symlink("libpeer.a", t.path("archive")).unwrap();
    let output = bald(&dir, &["-u", "_start", "archive", "-o", "libpeer.a"]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("input file 'archive' is the same as output file")
    );
}

/// Run as ld.lld, bald links an input that is the output, as ld.lld 23
/// does: it reads its inputs before replacing the output, in a `-r` link of
/// a file onto itself too, and an output's symbolic link to an input is
/// replaced, leaving the input alone. Only the GNU drivers refuse these.
#[test]
fn ld_lld_links_an_input_that_is_the_output() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "start.s",
        ".globl _start\n_start:\n mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );
    let original = std::fs::read(&object).unwrap();
    let dir = t.path("");
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(BALD, &lld).unwrap();
    let reference = bald_test_support_lld::reference_lld_path(bald_test_support_lld::Flavor::LdLld);
    let mut outputs = Vec::new();
    for linker in [&lld, &reference] {
        let mut kinds = Vec::new();
        for args in [&["-r", "x.o", "-o", "x.o"][..], &["x.o", "-o", "x.o"]] {
            std::fs::write(t.path("x.o"), &original).unwrap();
            let output = Command::new(linker).current_dir(&dir).args(args).output();
            assert_success(&output.unwrap());
            kinds.push(std::fs::read(t.path("x.o")).unwrap()[16]);
        }
        std::fs::write(t.path("a.o"), &original).unwrap();
        let _ = std::fs::remove_file(t.path("out"));
        std::os::unix::fs::symlink("a.o", t.path("out")).unwrap();
        let output = Command::new(linker)
            .current_dir(&dir)
            .args(["a.o", "-o", "out"])
            .output();
        assert_success(&output.unwrap());
        assert!(std::fs::symlink_metadata(t.path("out")).unwrap().is_file());
        assert_eq!(std::fs::read(t.path("a.o")).unwrap(), original);
        outputs.push(kinds);
    }
    // ET_REL from the -r link, ET_EXEC from the other.
    assert_eq!(outputs[0], [1, 2]);
    assert_eq!(outputs[0], outputs[1]);
}

#[test]
fn fork_reports_a_link_process_killed_by_a_signal() {
    // A 4 MiB output under a 100 KiB file-size limit: the forked link process
    // dies to SIGXFSZ. The parent once turned that into a silent exit 1 and
    // left the half-written output where make takes it for an up-to-date one.
    let mut t = TestDir::new();
    let obj = t.compile("big.c", "int big[1 << 20] = {1};\n", &["-fPIC"]);
    let link = |limit: Option<libc::rlim_t>| {
        let mut command = Command::new(BALD);
        command
            .env("BALD_CACHE", "0")
            .args(["--fork", "-shared", "-o"])
            .arg(t.path("big.so"))
            .arg(&obj);
        if let Some(limit) = limit {
            // SAFETY: setrlimit is async-signal-safe.
            unsafe {
                use std::os::unix::process::CommandExt as _;
                command.pre_exec(move || {
                    let limit = libc::rlimit {
                        rlim_cur: limit,
                        rlim_max: limit,
                    };
                    libc::setrlimit(libc::RLIMIT_FSIZE, &limit);
                    Ok(())
                });
            }
        }
        command.output().unwrap()
    };
    let killed = |out: &Output| {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(128 + libc::SIGXFSZ),
            "stderr={stderr}"
        );
        assert!(stderr.contains("killed by signal"), "stderr={stderr}");
    };

    killed(&link(Some(100 << 10)));
    assert!(!t.path("big.so").exists(), "partial output left behind");

    // An earlier output a process has loaded is moved aside for a new file,
    // and the killed link puts it back.
    assert!(link(None).status.success());
    let good = std::fs::read(t.path("big.so")).unwrap();
    let file = std::fs::File::open(t.path("big.so")).unwrap();
    // SAFETY: a read-only view of a file this test owns.
    let _loaded = unsafe { memmap2::Mmap::map(&file) }.unwrap();
    drop(file);
    killed(&link(Some(100 << 10)));
    assert_eq!(std::fs::read(t.path("big.so")).unwrap(), good);
}

#[test]
fn a_link_killed_outright_never_leaves_a_torn_output() {
    if !elf_x86_64_host() {
        eprintln!("skipping: requires x86-64 Linux execution");
        return;
    }
    // SIGKILL to the whole process group (a CI timeout) leaves no chance to
    // clean up. Outputs are written under a working name and renamed into
    // place complete, so the path holds the old output, the new one, or
    // (when the old file's storage was being reused) nothing; never a mix.
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        ".globl _start\n.text\n_start: mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );
    let mut data = |name: &str, fill: u8| {
        t.compile(
            &format!("{name}.s"),
            &format!(".data\n.fill {}, 1, {fill}\n", 96 << 20),
            &[],
        )
    };
    let (old, new) = (data("old", 7), data("new", 9));
    let link = |data: &Path| {
        let mut command = Command::new(BALD);
        command
            .env("BALD_CACHE", "0")
            .arg("-o")
            .arg(t.path("out"))
            .arg(t.path("start.o"))
            .arg(data);
        command
    };
    assert!(link(&new).status().unwrap().success());
    let complete_new = std::fs::read(t.path("out")).unwrap();
    for delay_ms in [2, 5, 10, 15, 20, 30, 40, 60, 80, 120, 160, 240, 320, 480] {
        assert!(link(&old).status().unwrap().success());
        let complete_old = std::fs::read(t.path("out")).unwrap();
        let mut racing = link(&new);
        // SAFETY: setpgid is async-signal-safe.
        unsafe {
            use std::os::unix::process::CommandExt as _;
            racing.pre_exec(|| {
                libc::setpgid(0, 0);
                Ok(())
            });
        }
        let mut child = racing.spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        let _ = child.wait();
        std::thread::sleep(std::time::Duration::from_millis(200));
        if let Ok(bytes) = std::fs::read(t.path("out")) {
            assert!(
                bytes == complete_old || bytes == complete_new,
                "a link killed after {delay_ms} ms left a torn output"
            );
        }
    }
}

/// Hidden working files (`.<name>.bald-…`) in `directory`.
fn working_files(directory: &Path) -> Vec<String> {
    std::fs::read_dir(directory)
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.starts_with('.') && name.contains(".bald-"))
        .collect()
}

#[test]
fn an_interrupted_link_removes_its_working_file() {
    if !elf_x86_64_host() {
        eprintln!("skipping: requires x86-64 Linux execution");
        return;
    }
    // SIGTERM to a --no-fork link (no parent to clean up after it): the
    // link process removes its own working file before it dies.
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        ".globl _start\n.text\n_start: mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );
    t.compile("big.s", &format!(".data\n.fill {}, 1, 7\n", 96 << 20), &[]);
    for delay_ms in [5, 10, 20, 40, 60, 80, 120, 160] {
        let mut child = Command::new(BALD)
            .env("BALD_CACHE", "0")
            .args(["--no-fork", "-o"])
            .arg(t.path("out"))
            .arg(t.path("start.o"))
            .arg(t.path("big.o"))
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        let _ = child.wait();
        assert_eq!(
            working_files(&t.path("")),
            Vec::<String>::new(),
            "after a SIGTERM at {delay_ms} ms"
        );
    }
}

#[test]
fn a_link_sweeps_working_files_of_dead_links() {
    if !elf_x86_64_host() {
        eprintln!("skipping: requires x86-64 Linux execution");
        return;
    }
    // A link killed with its parent leaves its working file and, mid-publish,
    // the previous output moved aside. The next link of that output removes
    // a dead process's leftovers and keeps a live one's.
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        ".globl _start\n.text\n_start: mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );
    let dead = {
        let mut child = Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    };
    let live = std::process::id();
    // Untouched for an hour: past the sweep's staleness guard.
    let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    for name in [
        format!(".out.bald-{dead}"),
        format!(".out.bald-old-{dead}"),
        format!(".out.bald-{live}"),
    ] {
        std::fs::write(t.path(&name), b"leftover").unwrap();
        std::fs::File::options()
            .write(true)
            .open(t.path(&name))
            .unwrap()
            .set_modified(hour_ago)
            .unwrap();
    }
    let out = Command::new(BALD)
        .env("BALD_CACHE", "0")
        .arg("-o")
        .arg(t.path("out"))
        .arg(t.path("start.o"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The sweep runs in the forked teardown child, after the parent returns.
    let expected = vec![format!(".out.bald-{live}")];
    for _ in 0..100 {
        if working_files(&t.path("")) == expected {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(working_files(&t.path("")), expected);
    assert_ne!(std::fs::read(t.path("out")).unwrap(), b"leftover");
}
