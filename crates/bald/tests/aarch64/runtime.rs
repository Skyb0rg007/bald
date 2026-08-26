use super::*;

/// The GNU cross toolchain and an emulator to run what it builds.
fn gnu_and_qemu() -> Option<(&'static str, &'static str)> {
    let ok = |p: &str| {
        Command::new(p)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    let qemu = ["qemu-aarch64-static", "qemu-aarch64"]
        .into_iter()
        .find(|&q| ok(q))?;
    ok("aarch64-linux-gnu-gcc").then_some(("aarch64-linux-gnu-gcc", qemu))
}

/// Where the cross gcc keeps one of its files.
fn gcc_file(gcc: &str, what: &str) -> PathBuf {
    let out = Command::new(gcc)
        .arg(format!("-print-file-name={what}"))
        .output()
        .unwrap();
    PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
}

/// Link real programs against the aarch64 glibc and run them.
///
/// Decoding a relocation back out of the image proves the field was written
/// the way the test expected; running the program proves the whole image
/// agrees — PLT and GOT shapes, TLS block placement and the TP offsets into
/// it, init/fini array ordering, and the segment permissions the loader
/// actually enforces. The dynamic half adds the loader's own view.
#[test]
fn glibc_programs_run_under_qemu() {
    let Some((gcc, qemu)) = gnu_and_qemu() else {
        eprintln!("skipping: no aarch64 cross toolchain or qemu");
        return;
    };
    let t = A::new();
    let src = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static __thread int counter = 41;
static __thread char scratch[64];
static int ctor_ran;
__attribute__((constructor)) static void ctor(void) { ctor_ran = 1; }
int main(int argc, char **argv) {
    counter += argc;
    strcpy(scratch, "tls");
    char *heap = malloc(4096);
    memset(heap, 'x', 4095);
    heap[4095] = 0;
    printf("ok counter=%d %s %zu ctor=%d %s\n", counter, scratch, strlen(heap), ctor_ran,
           argv[0] ? "argv" : "none");
    free(heap);
    return 0;
}
"#;
    let c = t.path("qemu.c");
    std::fs::write(&c, src).unwrap();
    let o = t.path("qemu.o");
    let cc = Command::new(gcc)
        .args(["-O2", "-c"])
        .arg(&c)
        .arg("-o")
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "cross compile failed:\n{}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let libgcc_dir = {
        let out = Command::new(gcc)
            .arg("-print-libgcc-file-name")
            .output()
            .unwrap();
        PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
            .parent()
            .unwrap()
            .to_path_buf()
    };
    let libc_dir = gcc_file(gcc, "libc.a").parent().unwrap().to_path_buf();
    let want = "ok counter=42 tls 4095 ctor=1 argv";

    let exe = t.path("qemu_static");
    let link = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-static", "-o"])
        .arg(&exe)
        .arg(gcc_file(gcc, "crt1.o"))
        .arg(gcc_file(gcc, "crti.o"))
        .arg(gcc_file(gcc, "crtbeginT.o"))
        .arg(&o)
        .arg(format!("-L{}", libgcc_dir.display()))
        .arg(format!("-L{}", libc_dir.display()))
        .args(["--start-group", "-lgcc", "-lgcc_eh", "-lc", "--end-group"])
        .arg(gcc_file(gcc, "crtend.o"))
        .arg(gcc_file(gcc, "crtn.o"))
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "bald static aarch64 link failed:\n{}",
        String::from_utf8_lossy(&link.stderr)
    );
    let run = Command::new(qemu).arg(&exe).output().unwrap();
    assert!(
        run.status.success(),
        "static aarch64 program died: {:?}\n{}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run.stdout).starts_with(want),
        "unexpected output: {:?}",
        String::from_utf8_lossy(&run.stdout)
    );

    let dyn_exe = t.path("qemu_dynamic");
    let dyn_link = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-pie", "-o"])
        .arg(&dyn_exe)
        .args(["-dynamic-linker", "/lib/ld-linux-aarch64.so.1"])
        .arg(gcc_file(gcc, "Scrt1.o"))
        .arg(gcc_file(gcc, "crti.o"))
        .arg(gcc_file(gcc, "crtbeginS.o"))
        .arg(&o)
        .arg(format!("-L{}", libgcc_dir.display()))
        .arg(format!("-L{}", libc_dir.display()))
        .args(["-lgcc", "--as-needed", "-lgcc_s", "--no-as-needed", "-lc"])
        .arg(gcc_file(gcc, "crtendS.o"))
        .arg(gcc_file(gcc, "crtn.o"))
        .output()
        .unwrap();
    assert!(
        dyn_link.status.success(),
        "bald dynamic aarch64 link failed:\n{}",
        String::from_utf8_lossy(&dyn_link.stderr)
    );
    let sysroot = libc_dir.parent().unwrap().to_path_buf();
    let run = Command::new(qemu)
        .arg("-L")
        .arg(&sysroot)
        .arg(&dyn_exe)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "dynamic aarch64 program died: {:?}\n{}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run.stdout).starts_with(want),
        "unexpected dynamic output: {:?}",
        String::from_utf8_lossy(&run.stdout)
    );
}
