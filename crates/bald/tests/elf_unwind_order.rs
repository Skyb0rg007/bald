//! The read-only data segment's unwind tables in the reference linker's
//! order. GNU ld 2.44's default script lists `.rodata`, `.rodata1`,
//! `.eh_frame_hdr`, `.eh_frame`, `.sframe`, `.gcc_except_table`,
//! `.gnu_extab`, `.exception_ranges` and then its notes; LLD 23 keeps input
//! sections (`.gcc_except_table` among them) in input order and appends its
//! synthetic `.eh_frame_hdr` and then `.eh_frame`. bald put
//! `.gcc_except_table` before `.eh_frame` and `.eh_frame` before
//! `.eh_frame_hdr` in both personalities. Every image must still catch a
//! C++ exception.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

/// A directory with `ld`, `ld.bfd` and `ld.lld` all naming `program`, for
/// g++'s `-B`.
fn tool_dir(t: &TestDir, name: &str, program: &Path) -> String {
    let dir = t.path(name);
    std::fs::create_dir_all(&dir).unwrap();
    for tool in ["ld", "ld.bfd", "ld.lld"] {
        std::os::unix::fs::symlink(program, dir.join(tool)).unwrap();
    }
    format!("-B{}/", dir.display())
}

fn link(tools: &str, fuse: &str, args: &[&str], out: &Path) {
    let output = Command::new("g++")
        .env("BALD_CACHE", "off")
        .args([tools, fuse, "-O1"])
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

/// The read-only data, unwind tables and script-placed notes of the LOAD
/// holding `.eh_frame`, in address order. Against lld (`gnu` false) only
/// the named sections count: lld keeps orphans such as `.stapsdt.base` in
/// input order, which bald does not follow, and puts a static executable's
/// notes and loader tables in that LOAD too.
fn unwind_segment(image: &Path, gnu: bool) -> Vec<String> {
    let text = readelf_stdout(&["-lW"], image);
    let mapping = text.split("Segment Sections...").nth(1).unwrap_or("");
    let data = [
        ".rodata",
        "rodata.",
        ".eh_frame",
        ".gcc_except_table",
        ".sframe",
        ".gnu_extab",
        ".exception_ranges",
        ".stapsdt.base",
        ".note.ABI-tag",
        ".note.package",
    ];
    let sections = mapping.lines().skip(1).map(|line| {
        let names = line.split_whitespace().skip(1);
        let names = names.filter(|n| data.iter().any(|d| n.starts_with(d)));
        let orphan = |n: &&str| {
            n.starts_with(".note") || n.starts_with(".stapsdt") || n.starts_with("rodata.")
        };
        let names = names.filter(|n| gnu || !orphan(n));
        names.map(str::to_owned).collect::<Vec<_>>()
    });
    let mut loads = sections.filter(|s| s.iter().any(|n| n == ".eh_frame"));
    loads.next().unwrap_or_default()
}

/// Whether GNU ld `program`'s default script lists the unwind tables and
/// notes as 2.44's does (Ubuntu's 2.42 has no notes there).
fn script_is_2_44(program: &str) -> bool {
    let output = Command::new(program).arg("--verbose").output().unwrap();
    String::from_utf8_lossy(&output.stdout).contains(".note.ABI-tag :")
}

#[test]
fn unwind_tables_follow_the_reference_order_and_still_unwind() {
    if !elf_x86_64_host() {
        return;
    }
    let Some(gnu) = system_ld() else {
        return;
    };
    let t = TestDir::new();
    let program = t.path("t.cc");
    std::fs::write(
        &program,
        "#include <cstdio>\n#include <stdexcept>\n\
         void thrower(int x) { if (x) throw std::runtime_error(\"boom\"); }\n\
         int main(int argc, char **) {\n\
           try { thrower(argc); } catch (const std::exception &e) {\n\
             std::printf(\"caught %s\\n\", e.what()); return 0; }\n\
           return 1; }\n",
    )
    .unwrap();
    let library = t.path("lib.cc");
    std::fs::write(
        &library,
        "#include <stdexcept>\n\
         int f(int x) { try { if (x) throw std::logic_error(\"x\"); }\n\
           catch (const std::exception &) { return 42; } return 0; }\n",
    )
    .unwrap();
    let user = t.path("main.cc");
    std::fs::write(
        &user,
        "#include <cstdio>\nint f(int);\n\
         int main(int argc, char **) { std::printf(\"%d\\n\", f(argc)); }\n",
    )
    .unwrap();
    let (program, library, user) = (
        program.to_str().unwrap(),
        library.to_str().unwrap(),
        user.to_str().unwrap(),
    );
    let ours = tool_dir(&t, "bald", &bald_executable());
    let mut references = vec![(
        tool_dir(&t, "lld", &reference_lld_path(Flavor::LdLld)),
        "-fuse-ld=lld",
    )];
    if script_is_2_44(gnu) {
        references.push((tool_dir(&t, "gnu", Path::new(gnu)), "-fuse-ld=bfd"));
    }
    let configs: [&[&str]; 4] = [
        &["-static", program],
        &["-no-pie", program],
        &["-pie", "-fPIE", program],
        &["-static-pie", "-fPIE", program],
    ];
    let dir = t.path("").display().to_string();
    let shared: &[&str] = &["-shared", "-fPIC", library];
    for (tools, fuse) in &references {
        for config in configs.iter().copied().chain([shared]) {
            let name = if config[0] == "-shared" {
                "libours.so"
            } else {
                "ours"
            };
            let (theirs, mine) = (t.path("theirs"), t.path(name));
            link(tools, fuse, config, &theirs);
            link(&ours, fuse, config, &mine);
            let what = format!("{fuse} {config:?}");
            let gnu = fuse.ends_with("bfd");
            assert_eq!(
                unwind_segment(&mine, gnu),
                unwind_segment(&theirs, gnu),
                "{what}"
            );
            let (run, expected) = if config[0] == "-shared" {
                let user_image = t.path("user");
                let args = [user, "-L", &dir, "-lours", "-Wl,-rpath", &dir];
                link(&ours, fuse, &args, &user_image);
                (Command::new(user_image).output(), "42\n")
            } else {
                (Command::new(&mine).output(), "caught boom\n")
            };
            let stdout = String::from_utf8(run.unwrap().stdout).unwrap();
            assert_eq!(stdout, expected, "{what}");
        }
    }
}
