//! Constructor conversion must preserve ordinary same-shape body patching.
#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{read_at_vmaddr, segments};
use bald_test_support_macho::macho::{Md, assert_success, have_tools, sym_addr};
use std::path::{Path, PathBuf};
use std::process::Command;

fn object(t: &Md, arch: &str, value: u32) -> PathBuf {
    let ret = |value| {
        if arch == "arm64" { format!("mov w0,#{value}\nret") } else { format!("mov ${value},%eax\nretq") }
    };
    t.cc_for(
        &format!("{arch}-apple-macos14"),
        "input.s",
        &format!(
            ".text\n.globl _ctor,_value\n_ctor: {}\n_value: {}\n\
             .section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n.quad _ctor\n\
             .subsections_via_symbols\n",
            ret(0),
            ret(value)
        ),
    )
}

fn link(t: &Md, arch: &str, input: &Path, incremental: bool, fresh: bool) -> (PathBuf, String) {
    let output = t.path(if fresh { "fresh.dylib" } else { "cached.dylib" });
    let mut command = Command::new(bald_executable());
    command.args([
        "--no-fork",
        "--threads=1",
        "--stats",
        "-dylib",
        "-arch",
        arch,
        "-platform_version",
        "macos",
        "14",
        "14",
        "-install_name",
        "/init.dylib",
    ]);
    if incremental {
        command.arg("--incremental");
    }
    let result = command
        .arg(input)
        .arg("-o")
        .arg(&output)
        .env("ZERO_AR_DATE", "1")
        .env("BALD_CACHE", if fresh { PathBuf::from("0") } else { t.path("cache") })
        .output()
        .unwrap();
    assert_success(&result, "constructor body link");
    (output, String::from_utf8_lossy(&result.stderr).into_owned())
}

fn verify(image: &Path, arch: &str, expected: u32) {
    let data = std::fs::read(image).unwrap();
    let value =
        bald_test_support_incremental::constant_return_value(sym_addr(image, "_value"), arch == "arm64", |address| {
            read_at_vmaddr(&data, address, if arch == "arm64" { 4 } else { 5 }).unwrap().to_vec()
        });
    assert_eq!(value, expected);
    let segments = segments(&data);
    let text = segments.iter().find(|segment| segment.name == "__TEXT").unwrap();
    let init = text.sections.iter().find(|section| section.name == "__init_offsets").unwrap();
    assert_eq!(init.size, 4);
    let at = init.file_offset as usize;
    let offset = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    assert_eq!(u64::from(offset) + text.vmaddr, sym_addr(image, "_ctor"));
    assert!(!segments.iter().flat_map(|segment| &segment.sections).any(|section| section.name == "__mod_init_func"));
}

#[test]
fn chained_constructor_tables_keep_plain_body_patches() {
    if !have_tools() {
        eprintln!("skipping: Mach-O compiler or LLVM tools unavailable");
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for incremental in [false, true] {
            let t = Md::new();
            let input = object(&t, arch, 1);
            let (image, _) = link(&t, arch, &input, incremental, false);
            verify(&image, arch, 1);
            for value in [2, 3] {
                object(&t, arch, value);
                let (cached, log) = link(&t, arch, &input, incremental, false);
                assert!(log.contains("patch-link:"), "{arch} incremental={incremental}: {log}");
                let (fresh, _) = link(&t, arch, &input, incremental, true);
                verify(&cached, arch, value);
                verify(&fresh, arch, value);
            }
        }
    }
}
