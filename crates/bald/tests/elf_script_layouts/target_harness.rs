#![cfg(target_os = "linux")]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_tools;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) struct Target {
    pub(crate) cc: &'static str,
    pub(crate) gnu_ld: &'static str,
    pub(crate) runner: &'static [&'static str],
}

pub(crate) const X86_64: Target = Target { cc: "gcc", gnu_ld: "/opt/bald-test/binutils-2.44/bin/ld", runner: &[] };
pub(crate) const TARGETS: [Target; 3] = [
    X86_64,
    Target {
        cc: "aarch64-linux-gnu-gcc",
        gnu_ld: "/opt/bald-test/binutils-2.44-aarch64-linux-gnu/bin/aarch64-linux-gnu-ld",
        runner: &["qemu-aarch64-static", "-L", "/usr/aarch64-linux-gnu"],
    },
    Target {
        cc: "riscv64-linux-gnu-gcc",
        gnu_ld: "/opt/bald-test/binutils-2.44-riscv64-linux-gnu/bin/riscv64-linux-gnu-ld",
        runner: &["qemu-riscv64-static", "-L", "/usr/riscv64-linux-gnu"],
    },
];

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Personality {
    Gnu,
    Lld,
}

fn available(target: &Target) -> bool {
    elf_tools::available(target.cc) && target.runner.first().is_none_or(|runner| elf_tools::available(runner))
}

/// A directory holding an `ld` (GNU) or `ld.lld` symlink, for `cc -B<dir>/`.
fn linker_dir(root: &Path, name: &str, personality: Personality, program: &Path) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let link = if personality == Personality::Gnu { "ld" } else { "ld.lld" };
    bald_test_support_lld::stage_elf_linker(program, dir.join(link)).unwrap();
    dir
}

/// Links with `cc -B<ld_dir>/`; `Err` holds the link error.
fn link(
    dir: &Path,
    target: &Target,
    personality: Personality,
    ld_dir: &Path,
    args: &[&str],
    image: &str,
) -> Result<PathBuf, String> {
    let mut command = Command::new(target.cc);
    command.current_dir(dir).arg(format!("-B{}/", ld_dir.display()));
    if personality == Personality::Lld {
        command.arg("-fuse-ld=lld");
    }
    let output = command.args(args).args(["-o", image]).env("BALD_CACHE", "0").output().expect("spawn compiler driver");
    if output.status.success() {
        Ok(dir.join(image))
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

pub(crate) fn run(target: &Target, image: &Path) -> String {
    let mut command = match target.runner.split_first() {
        Some((program, rest)) => {
            let mut command = Command::new(program);
            command.args(rest).arg(image);
            command
        }
        None => Command::new(image),
    };
    let run = command.output().expect("run program");
    format!("rc={:?} {}", run.status.code(), String::from_utf8_lossy(&run.stdout).trim())
}

pub(crate) fn each_target(
    targets: &[Target],
    personality: Personality,
    files: &[(&str, &str)],
    args: &[&str],
    mut check: impl FnMut(&Target, Option<Result<PathBuf, String>>, Result<PathBuf, String>),
) {
    let mut ran = false;
    for target in targets {
        if !available(target) {
            eprintln!("skipping {}: toolchain or qemu missing", target.cc);
            continue;
        }
        ran = true;
        let scratch = tempfile::tempdir().unwrap();
        let dir = scratch.path();
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let reference = match personality {
            Personality::Gnu => Path::new(target.gnu_ld).exists().then(|| PathBuf::from(target.gnu_ld)),
            Personality::Lld => Some(bald_test_support_lld::reference_lld_path(bald_test_support_lld::Flavor::LdLld)),
        };
        let reference = reference.map(|program| {
            let ld_dir = linker_dir(dir, "reference", personality, &program);
            link(dir, target, personality, &ld_dir, args, "reference.out")
        });
        let bald = linker_dir(dir, "bald", personality, &bald_bfd_executable());
        check(target, reference, link(dir, target, personality, &bald, args, "bald.out"));
    }
    if !ran {
        eprintln!("skipping: no toolchain");
    }
}
