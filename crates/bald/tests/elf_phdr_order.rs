//! Program headers in the reference linker's order: GNU ld 2.44 run as ld
//! (DYNAMIC, NOTEs, TLS, GNU_PROPERTY, GNU_EH_FRAME, GNU_STACK, GNU_RELRO;
//! RISCV_ATTRIBUTES after PHDR and INTERP) and LLD 23 run as ld.lld (TLS,
//! DYNAMIC, GNU_RELRO, GNU_EH_FRAME, GNU_STACK, GNU_PROPERTY, NOTEs, then
//! RISCV_ATTRIBUTES). bald wrote GNU_RELRO, DYNAMIC, GNU_PROPERTY, NOTEs,
//! GNU_EH_FRAME, TLS, GNU_STACK in both personalities. Only the order of
//! the types both images have is compared: which headers exist (PT_PHDR
//! in a shared library, how notes are grouped) is not this test's subject.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

/// The distinct program-header types of `image`, in table order.
fn order(image: &Path) -> Vec<String> {
    let mut types: Vec<String> = Vec::new();
    for line in readelf_stdout(&["-lW"], image).lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() > 2 && f[1].starts_with("0x") && types.last().is_none_or(|t| t != f[0]) {
            types.push(f[0].to_owned());
        }
    }
    types
}

/// `a` and `b` each restricted to the types both have.
fn common(a: &[String], b: &[String]) -> (Vec<String>, Vec<String>) {
    let keep = |x: &[String], y: &[String]| -> Vec<String> {
        x.iter().filter(|t| y.contains(t)).cloned().collect()
    };
    (keep(a, b), keep(b, a))
}

/// A directory with `ld`, `ld.bfd` and `ld.lld` all naming `program`, for
/// gcc's `-B`.
fn tool_dir(t: &TestDir, name: &str, program: &Path) -> String {
    let dir = t.path(name);
    std::fs::create_dir_all(&dir).unwrap();
    for tool in ["ld", "ld.bfd", "ld.lld"] {
        std::os::unix::fs::symlink(program, dir.join(tool)).unwrap();
    }
    format!("-B{}/", dir.display())
}

fn gcc(gcc: &str, tools: &str, fuse: &str, args: &[&str], out: &Path) {
    let output = Command::new(gcc)
        .env("BALD_CACHE", "off")
        .args([tools, fuse])
        .args(args)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{tools} {fuse} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn program_headers_follow_the_reference_order() {
    if !elf_x86_64_host() {
        return;
    }
    let Some(gnu) = system_ld() else {
        return;
    };
    let t = TestDir::new();
    let program = t.path("p.c");
    std::fs::write(
        &program,
        "#include <stdio.h>\n__thread int t = 3;\n__thread int tb;\n\
         int main(void) { printf(\"%d\\n\", t + tb); return 0; }\n",
    )
    .unwrap();
    let library = t.path("lib.c");
    std::fs::write(
        &library,
        "__thread int lt = 1;\nint f(void) { return lt; }\n",
    )
    .unwrap();
    let (program, library) = (program.to_str().unwrap(), library.to_str().unwrap());
    let gnu = which(gnu);
    let reference = [
        (tool_dir(&t, "gnu", &gnu), "-fuse-ld=bfd"),
        (
            tool_dir(&t, "lld", &reference_lld_path(Flavor::LdLld)),
            "-fuse-ld=lld",
        ),
    ];
    let ours = tool_dir(&t, "bald", &bald_executable());
    let configs: [&[&str]; 5] = [
        &["-static", "-no-pie", program],
        &["-no-pie", program],
        &["-pie", "-fPIE", program],
        &["-static-pie", "-fPIE", program],
        &["-shared", "-fPIC", library],
    ];
    for (tools, fuse) in &reference {
        for config in configs {
            let args = [&["-Wl,--build-id"][..], config].concat();
            let (theirs, mine) = (t.path("theirs"), t.path("ours"));
            gcc("gcc", tools, fuse, &args, &theirs);
            gcc("gcc", &ours, fuse, &args, &mine);
            let (mine, theirs) = common(&order(&mine), &order(&theirs));
            assert_eq!(mine, theirs, "{fuse} {config:?}");
        }
    }
    // RISC-V's attributes header: GNU ld puts it after PHDR and INTERP,
    // lld after everything else.
    let have = |tool: &str| Command::new(tool).arg("--version").output().is_ok();
    if have("riscv64-linux-gnu-gcc") && have("riscv64-linux-gnu-ld") {
        let riscv_gnu = tool_dir(&t, "riscv-gnu", &which("riscv64-linux-gnu-ld"));
        let args = [
            "-nostdlib",
            "-shared",
            "-fPIC",
            "-ftls-model=initial-exec",
            library,
        ];
        for (tools, fuse) in [
            (riscv_gnu.as_str(), "-fuse-ld=bfd"),
            (reference[1].0.as_str(), "-fuse-ld=lld"),
        ] {
            let (theirs, mine) = (t.path("theirs"), t.path("ours"));
            gcc("riscv64-linux-gnu-gcc", tools, fuse, &args, &theirs);
            gcc("riscv64-linux-gnu-gcc", &ours, fuse, &args, &mine);
            let (mine, theirs) = common(&order(&mine), &order(&theirs));
            assert!(theirs.iter().any(|t| t.starts_with("RISCV")), "{theirs:?}");
            assert_eq!(mine, theirs, "riscv {fuse}");
        }
    }
}

/// The absolute path of `tool`, searched in `PATH` when it has no slash.
fn which(tool: &str) -> std::path::PathBuf {
    if tool.contains('/') {
        return tool.into();
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .map(|dir| dir.join(tool))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| panic!("{tool} not in PATH"))
}
