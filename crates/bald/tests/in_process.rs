#![cfg(target_os = "linux")]

//! Links run in one process through the `bald` library, side by side and in
//! turn, write what separate `bald` processes write: no link sees another's
//! `--chroot`, output redirect, section-GC policy, staged outputs or reuse
//! policy.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::os::unix::fs::FileTypeExt as _;
use std::path::PathBuf;
use std::process::Command;

const BALD: &str = env!("CARGO_BIN_EXE_bald");

/// `_start` exits with `bar()`, which an archive member defines; `unused`
/// is what `--gc-sections` drops.
const START: &str = ".text\n.globl _start\n_start:\n call bar\n mov %eax, %edi\n mov $60, %eax\n \
     syscall\n.section .text.unused,\"ax\"\n.globl unused\nunused:\n ret\n";
const BAR: &str = ".text\n.globl bar\nbar:\n mov $7, %eax\n ret\n";

struct Inputs {
    dir: PathBuf,
    root: PathBuf,
}

impl Inputs {
    fn new(t: &mut TestDir) -> Self {
        let dir = t.dir.path().to_path_buf();
        let start = t.obj("start.s", START, &[]);
        let bar = t.obj("bar.s", BAR, &[]);
        output_ok(
            Command::new("ar")
                .arg("crs")
                .arg(dir.join("libbar.a"))
                .arg(&bar),
            "ar",
        );
        // The same files again, at their logical paths under a --chroot root.
        let root = dir.join("root");
        for sub in ["src", "libs"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
        }
        std::fs::copy(&start, root.join("src/start.o")).unwrap();
        std::fs::copy(dir.join("libbar.a"), root.join("libs/libbar.a")).unwrap();
        std::fs::write(root.join("src/exports.map"), "V1 { global: *; };\n").unwrap();
        Self { dir, root }
    }

    /// The links of one round, `tag`, each with the host path of its output
    /// (`None` for `-o /dev/null`).
    fn links(&self, tag: &str) -> Vec<(Vec<String>, Option<PathBuf>)> {
        let out = self.dir.join(tag);
        std::fs::create_dir_all(&out).unwrap();
        std::fs::create_dir_all(self.root.join("out").join(tag)).unwrap();
        let dir = self.dir.display().to_string();
        let start = format!("{dir}/start.o");
        let library = format!("-L{dir}");
        let output = |name: &str| out.join(name).display().to_string();
        let words = |words: &[&str]| words.iter().map(|word| word.to_string()).collect();
        vec![
            (
                words(&[
                    &start,
                    &library,
                    "-lbar",
                    "--gc-sections",
                    "-o",
                    &output("gc"),
                ]),
                Some(out.join("gc")),
            ),
            (
                words(&[&start, &library, "-lbar", "-o", &output("plain")]),
                Some(out.join("plain")),
            ),
            (
                words(&[
                    &format!("--chroot={}", self.root.display()),
                    "/src/start.o",
                    "-L/libs",
                    "-lbar",
                    "--version-script",
                    "/src/exports.map",
                    "-o",
                    &format!("/out/{tag}/prog"),
                ]),
                Some(self.root.join("out").join(tag).join("prog")),
            ),
            (
                words(&[
                    "-shared",
                    &format!("{dir}/bar.o"),
                    "-o",
                    &output("libbar.so"),
                ]),
                Some(out.join("libbar.so")),
            ),
            (words(&[&start, &library, "-lbar", "-o", "/dev/null"]), None),
        ]
    }
}

fn link_in_process(args: &[String]) {
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err(failure) = bald::link(&argv, bald_native_types::Invocation::embedded()) {
        panic!("in-process link {args:?} failed: {:#}", failure.error());
    }
}

/// What each link of `tag` wrote is what the separate processes wrote, and
/// nothing of their working files is left behind.
fn assert_same_outputs(inputs: &Inputs, tag: &str, expected: &[Option<Vec<u8>>]) {
    for ((_, output), expected) in inputs.links(tag).iter().zip(expected) {
        if let Some(output) = output {
            let bytes = std::fs::read(output).unwrap();
            assert!(
                Some(&bytes) == expected.as_ref(),
                "{} differs from the separate-process link",
                output.display()
            );
        }
    }
    assert!(
        std::fs::metadata("/dev/null")
            .unwrap()
            .file_type()
            .is_char_device(),
        "/dev/null was replaced"
    );
    for dir in [inputs.dir.join(tag), inputs.root.join("out").join(tag)] {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name();
            let name = name.to_string_lossy();
            // Working files and moved-aside outputs: `.<name>.bald-<pid>[-<n>]`.
            let working = name.starts_with('.') && name.contains(".bald-");
            assert!(!working, "{name} left in {}", dir.display());
        }
    }
    let status = Command::new(inputs.dir.join(tag).join("gc"))
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(7));
}

fn references(inputs: &Inputs) -> Vec<Option<Vec<u8>>> {
    inputs
        .links("reference")
        .into_iter()
        .map(|(args, output)| {
            output_ok(Command::new(BALD).args(&args), "bald");
            output.map(|output| std::fs::read(output).unwrap())
        })
        .collect()
}

#[test]
fn concurrent_links_in_one_process_match_separate_processes() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let inputs = Inputs::new(&mut t);
    let expected = references(&inputs);
    // Twice: the second round overwrites the first round's outputs.
    for _ in 0..2 {
        let links = inputs.links("concurrent");
        std::thread::scope(|scope| {
            for (args, _) in &links {
                scope.spawn(|| link_in_process(args));
            }
            // A second link of the same output at the same time.
            scope.spawn(|| link_in_process(&links[0].0));
        });
        assert_same_outputs(&inputs, "concurrent", &expected);
    }
}

#[test]
fn links_in_turn_in_one_process_match_separate_processes() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let inputs = Inputs::new(&mut t);
    let expected = references(&inputs);
    // Each link follows one with other options: a --chroot, a redirected
    // output, a shared library, section GC on and off.
    for _ in 0..2 {
        for (args, _) in inputs.links("serial") {
            link_in_process(&args);
        }
        assert_same_outputs(&inputs, "serial", &expected);
    }
}
