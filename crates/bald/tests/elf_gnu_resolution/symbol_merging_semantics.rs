#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_lld::fuse_ld_lld;
use std::path::Path;
use std::process::{Command, Output};

/// Link `objects` with `cc` driving bald as `ld.lld` (from `dir`).
fn bald_lld_link(dir: &TestDir, args: &[&str], objects: &[&Path], out: &Path) -> Output {
    let bin = dir.path("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let lld = bin.join("ld.lld");
    if !lld.exists() {
        std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    }
    Command::new("cc")
        .env("BALD_CACHE", "0")
        .arg(format!("-B{}/", bin.display()))
        .arg("-fuse-ld=lld")
        .args(args)
        .args(objects)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap()
}

#[test]
fn lld_direct_reference_to_shared_thread_local_is_refused() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let lib_obj = t.obj("tv.c", "__thread int tv = 7;\n", &["-fPIC"]);
    let lib = t.path("libtv.so");
    output_ok(Command::new("cc").arg("-shared").arg(&lib_obj).arg("-o").arg(&lib), "libtv.so");
    let main = t.obj("main.c", "extern int tv;\nint main(void) { return tv; }\n", &["-fno-pic"]);
    let reference = Command::new("cc")
        .args(fuse_ld_lld())
        .arg("-no-pie")
        .arg(&main)
        .arg(&lib)
        .arg("-o")
        .arg(t.path("ref"))
        .output()
        .unwrap();
    assert!(!reference.status.success(), "LLD 23 refuses the link");
    let out = t.path("out");
    let result = bald_lld_link(&t, &["-no-pie"], &[&main, &lib], &out);
    let relocs = if result.status.success() {
        String::from_utf8_lossy(&Command::new("readelf").arg("-rW").arg(&out).output().unwrap().stdout).into_owned()
    } else {
        String::new()
    };
    assert!(
        !result.status.success(),
        "LLD 23 refuses a non-PIC reference to a shared thread-local; bald linked it:\n{relocs}"
    );
    let valid = t.obj("tls-main.c", "extern __thread int tv;\nint main(void) { return tv; }\n", &["-fPIC"]);
    let reference = Command::new("cc")
        .args(fuse_ld_lld())
        .arg("-no-pie")
        .arg(&valid)
        .arg(&lib)
        .arg("-o")
        .arg(t.path("valid-ref"))
        .output()
        .unwrap();
    assert!(reference.status.success(), "LLD accepts a proper TLS access");
    let valid_out = t.path("valid-out");
    let result = bald_lld_link(&t, &["-no-pie"], &[&valid, &lib], &valid_out);
    assert!(result.status.success(), "bald accepts TLS relocations: {}", String::from_utf8_lossy(&result.stderr));
    assert_eq!(Command::new(&valid_out).status().unwrap().code(), Some(7));
}
