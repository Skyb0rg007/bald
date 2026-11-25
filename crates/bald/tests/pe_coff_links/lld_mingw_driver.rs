#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, readobj};
use std::path::Path;
use std::process::Command;

fn tools(extra: &[&str]) -> bool {
    for tool in ["clang", "llvm-readobj"].iter().chain(extra) {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn bald_ld_lld(t: &P) -> Command {
    let link = t.path("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0").current_dir(t.dir.path());
    command
}

fn reference(t: &P) -> Command {
    let mut command = Command::new(reference_lld_path(Flavor::LdLld));
    command.current_dir(t.dir.path());
    command
}

fn run(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn compile(t: &P, name: &str, source: &str, extra: &[&str]) {
    std::fs::write(t.path(&format!("{name}.c")), source).unwrap();
    run(Command::new("clang")
        .current_dir(t.dir.path())
        .args(["--target=x86_64-w64-mingw32", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
        .args(extra));
}

fn export_names(image: &Path) -> Vec<String> {
    readobj(&["--coff-exports"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(str::to_string)
        .collect()
}

fn section_names(image: &Path) -> Vec<String> {
    readobj(&["--sections"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(|name| name.split_whitespace().next().unwrap_or("").to_string())
        .collect()
}

/// Same on i686 (`-m i386pe`) and with any pattern, even a literal name.
#[test]
fn undefined_glob_extracts_archive_members_in_mingw_mode() {
    if !tools(&["llvm-ar"]) {
        return;
    }
    let t = P::new();
    compile(&t, "main", "int user(void) { return 0; }\n", &[]);
    compile(&t, "plugin", "int plugin_init_one(void) { return 1; }\n", &[]);
    run(Command::new("llvm-ar").current_dir(t.dir.path()).args(["rcs", "libplugins.a", "plugin.o"]));
    let link = |mut command: Command, out: &str| {
        run(command.args([
            "-m",
            "i386pep",
            "--dll",
            "--entry=",
            "-o",
            out,
            "main.o",
            "libplugins.a",
            "--undefined-glob=plugin_init_*",
        ]));
        export_names(&t.path(out))
    };
    let expected = link(reference(&t), "ref.dll");
    assert!(expected.iter().any(|name| name == "plugin_init_one"), "LLD 23 extracts the member: {expected:?}");
    let ours = link(bald_ld_lld(&t), "bald.dll");
    assert_eq!(ours, expected, "--undefined-glob extracted nothing in MinGW mode");
}

/// LLD 23's MinGW driver appends every `--Xlink=` argument after the lld-link
/// options it translates (including its implicit `-debug:dwarf`), so an
/// `--Xlink` option overrides them wherever it appears on the command line.
#[test]
fn xlink_options_come_after_translated_mingw_options() {
    if !tools(&[]) {
        return;
    }
    let t = P::new();
    compile(&t, "dbg", "int f(int x) { return x + 1; }\nint g(int y) { return f(y) * 2; }\n", &["-g"]);
    let link = |mut command: Command, out: &str, options: &[&str]| {
        run(command.args(["-m", "i386pep", "--dll", "--entry=", "-o", out, "dbg.o"]).args(options));
        let debug = section_names(&t.path(out)).iter().filter(|name| name.starts_with(".debug_")).count();
        let heva = readobj(&["--file-headers"], &t.path(out)).contains("HIGH_ENTROPY_VA");
        (debug, heva)
    };
    for options in [
        &["--Xlink=-debug:none"][..],
        &["-S", "--Xlink=-debug:dwarf"],
        &["--Xlink=-highentropyva:no", "--high-entropy-va"],
    ] {
        let expected = link(reference(&t), "ref.dll", options);
        let ours = link(bald_ld_lld(&t), "bald.dll", options);
        assert_eq!(ours, expected, "{options:?}: (debug sections, HIGH_ENTROPY_VA) differ from LLD 23");
    }
}
