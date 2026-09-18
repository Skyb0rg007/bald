use std::path::{Path, PathBuf};
use std::process::Command;

use crate::elf_core::TestDir;
use crate::elf_tools::readelf;
use crate::fs::make_file_link;

/// Real-libc tests: link against genuine musl libc.a (crt1/crti/libc/crtn).
/// Skipped when musl-dev isn't installed.
pub const MUSL_DIR: &str = "/usr/lib/x86_64-linux-musl";

pub fn musl_available() -> bool {
    Path::new(MUSL_DIR).join("libc.a").exists()
        && Command::new("musl-gcc").arg("--version").output().is_ok()
}

pub fn link_with_musl(t: &TestDir, objs: &[&Path]) -> PathBuf {
    let exe = t.path("out");
    let mut cmd = Command::new(crate::bald_executable());
    cmd.arg("-o").arg(&exe);
    cmd.arg("-static");
    cmd.arg(format!("{MUSL_DIR}/crt1.o"));
    cmd.arg(format!("{MUSL_DIR}/crti.o"));
    cmd.args(objs);
    cmd.args(["-L", MUSL_DIR, "-lc"]);
    cmd.arg(format!("{MUSL_DIR}/crtn.o"));
    let out = cmd.output().expect("run bald");
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    exe
}

pub fn compile_musl(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let src = t.path(name);
    std::fs::write(&src, source).unwrap();
    let obj = src.with_extension("o");
    let out = Command::new("musl-gcc")
        .args(["-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("run musl-gcc");
    assert!(
        out.status.success(),
        "musl-gcc failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    obj
}

/// Number of FDEs in the output, read from .eh_frame_hdr's fde_count field.
pub fn fde_count(exe: &Path) -> u32 {
    let out = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if line.contains(" .eh_frame_hdr ") {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let idx = fields.iter().position(|&f| f == ".eh_frame_hdr").unwrap();
            let off = usize::from_str_radix(fields[idx + 3], 16).unwrap();
            let bytes = std::fs::read(exe).unwrap();
            return u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());
        }
    }
    panic!("no .eh_frame_hdr in output");
}

pub const GCC_DIR: &str = "/usr/lib/gcc/x86_64-linux-gnu/13";

pub const GLIBC_DIR: &str = "/usr/lib/x86_64-linux-gnu";

pub fn glibc_static_available() -> bool {
    Path::new(GLIBC_DIR).join("libc.a").exists() && Path::new(GCC_DIR).join("crtbeginT.o").exists()
}

pub fn link_glibc_static(t: &TestDir, obj: &Path, cxx: bool) -> PathBuf {
    let exe = t.path("out");
    let mut cmd = Command::new(crate::bald_executable());
    cmd.arg("-o").arg(&exe);
    cmd.arg(format!("{GLIBC_DIR}/crt1.o"));
    cmd.arg(format!("{GLIBC_DIR}/crti.o"));
    cmd.arg(format!("{GCC_DIR}/crtbeginT.o"));
    cmd.arg(obj);
    cmd.args(["-L", GCC_DIR, "-L", GLIBC_DIR]);
    if cxx {
        cmd.args(["-lstdc++", "-lm"]);
    }
    cmd.args(["-lgcc", "-lgcc_eh", "-lc", "-lgcc", "-lgcc_eh"]);
    cmd.arg(format!("{GCC_DIR}/crtend.o"));
    cmd.arg(format!("{GLIBC_DIR}/crtn.o"));
    let out = cmd.output().expect("run bald");
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    exe
}

/// A directory containing an `ld` symlink to bald, for -B driver tests.
pub fn bald_as_ld(t: &TestDir) -> PathBuf {
    let dir = t.path("bdir");
    std::fs::create_dir_all(&dir).unwrap();
    let ld = dir.join("ld");
    let _ = std::fs::remove_file(&ld);
    make_file_link(crate::bald_executable(), &ld).unwrap();
    dir
}

/// Build libdl_probe.so plus a program competing for the same two symbols.
/// The exit status reports which definition each of the library's own
/// references reached: 11 both interposed, 33 both bound locally, 13 data
/// interposed only, 31 function interposed only.
pub fn dynamic_list_probe(t: &TestDir, library_flags: &[&str]) -> Option<i32> {
    let libsrc = t.path("dlprobe.c");
    std::fs::write(
        &libsrc,
        "int data_sym = 3;\n\
         int func_sym(void) { return 3; }\n\
         int probe_data(void) { return data_sym; }\n\
         int probe_func(void) { return func_sym(); }\n",
    )
    .unwrap();
    let so = t.path("libdl_probe.so");
    let bdir = bald_as_ld(t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fpic", "-O1", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .args(library_flags.iter().map(|f| format!("-Wl,{f}")))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mainsrc = t.path("dlmain.c");
    std::fs::write(
        &mainsrc,
        "int data_sym = 1;\n\
         int func_sym(void) { return 1; }\n\
         extern int probe_data(void);\n\
         extern int probe_func(void);\n\
         int main(void) { return probe_data() * 10 + probe_func(); }\n",
    )
    .unwrap();
    let exe = t.path("dlmain.out");
    let dir = t.dir.path().to_str().unwrap().to_string();
    let out = Command::new("gcc")
        .args(["-O1", "-Wl,--export-dynamic", "-o"])
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-ldl_probe"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap()
        .status
        .code()
}

pub fn ctor_dtor_program() -> &'static str {
    r#"
#include <stdio.h>
static int state = 0;
__attribute__((constructor)) static void ctor(void) { state = 55; }
__attribute__((destructor)) static void dtor(void) { fputs("dtor ran\n", stderr); }
int main(void) {
    printf("state=%d\n", state);   /* 55 only if the ctor ran */
    return state == 55 ? 0 : 1;
}
"#
}

pub fn link_via_gcc(t: &TestDir, src_name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = t.path(src_name);
    std::fs::write(&src, source).unwrap();
    let exe = t.path("out");
    let bdir = bald_as_ld(t);
    let mut cmd = Command::new("gcc");
    cmd.arg(format!("-B{}", bdir.display()));
    cmd.args(flags).arg("-o").arg(&exe).arg(&src);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "gcc/bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    exe
}

pub fn gnu_stack_flags(exe: &Path) -> String {
    let out = Command::new(readelf())
        .args(["-l", "-W"])
        .arg(exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find(|l| l.contains("GNU_STACK"))
        .and_then(|l| {
            l.split_whitespace()
                .find(|f| matches!(*f, "RW" | "RWE" | "RWX" | "R"))
        })
        .unwrap_or("<none>")
        .to_string()
}

pub fn build_id_of(exe: &Path) -> Option<String> {
    let out = Command::new(readelf()).arg("-n").arg(exe).output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find(|l| l.trim_start().starts_with("Build ID:"))
        .map(|l| l.split(':').nth(1).unwrap().trim().to_string())
}
