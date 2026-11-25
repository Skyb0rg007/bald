#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-datarelrun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding `ld.lld` (or `ld`) naming bald, for `gcc -B`.
fn driver_dir(dir: &Path, name: &str) -> PathBuf {
    let bin = dir.join(format!("bin-{name}"));
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

fn run(cmd: &mut Command, what: &str) -> Output {
    let out = cmd.env("BALD_CACHE", "0").output().unwrap();
    assert!(
        out.status.success(),
        "{what} failed (status {:?}):\n{}{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr).lines().take(8).collect::<Vec<_>>().join("\n")
    );
    out
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
fn lld_pie_notext_readonly_word_naming_a_copied_import_is_relocated() {
    if !have("gcc") || !have("as") {
        println!("skipping: gcc/as not available");
        return;
    }
    let dir = scratch("notext-copy");
    write(&dir, "lib.c", "int l_data[4] = {1, 2, 3, 4};\nint l_func(void) { return 51; }\n");
    write(
        &dir,
        "main.c",
        r#"#include <stdio.h>
extern int l_data[];
int l_func(void);
extern void *const tab[2];
int main(void) {
  int d = tab[0] == (void *)l_data, f = tab[1] == (void *)l_func;
  printf("%s %s\n", d ? "OK" : "BAD", f ? "OK" : "BAD");
  if (f) printf("call %d\n", ((int (*)(void))tab[1])());
  return !(d && f);
}
"#,
    );
    write(&dir, "tab.c", "extern int l_data[];\nint l_func(void);\nvoid *const tab[2] = { l_data, (void *)l_func };\n");
    write(&dir, "pc.s", ".data\n.globl pc_func\npc_func: .8byte l_func - .\n.section .note.GNU-stack,\"\",@progbits\n");
    let bin = driver_dir(&dir, "ld.lld");
    let b = format!("-B{}", bin.display());
    run(Command::new("gcc").current_dir(&dir).args(["-O1", "-fPIC", "-c", "lib.c"]), "cc lib");
    run(Command::new("gcc").current_dir(&dir).args(["-O1", "-fPIE", "-c", "main.c"]), "cc main");
    run(Command::new("gcc").current_dir(&dir).args(["-O1", "-fno-pic", "-c", "tab.c"]), "cc tab");
    run(Command::new("as").current_dir(&dir).args(["pc.s", "-o", "pc.o"]), "as");
    run(
        Command::new("gcc").current_dir(&dir).args([b.as_str(), "-fuse-ld=lld", "-shared", "-o", "libx.so", "lib.o"]),
        "link lib",
    );
    for (name, flavor, extra) in [
        ("plain", "ld.lld", &[][..]),
        ("relr", "ld.lld", &["-Wl,-z,pack-relative-relocs"][..]),
        ("applied", "ld.lld", &["-Wl,--apply-dynamic-relocs"][..]),
    ] {
        let driver = driver_dir(&dir, flavor);
        let mut command = Command::new("gcc");
        command.current_dir(&dir).arg(format!("-B{}", driver.display()));
        if flavor == "ld.lld" {
            command.arg("-fuse-ld=lld");
        }
        command.args(["-pie", "-Wl,-z,notext", "-o", name, "main.o", "tab.o", "pc.o", "libx.so"]);
        command.args(extra);
        run(&mut command, &format!("link {name} pie"));
        let out = Command::new(dir.join(name)).env("LD_LIBRARY_PATH", &dir).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.starts_with("OK OK") && stdout.contains("call 51"),
            "{name}: read-only pointer words in a -z notext PIE hold the wrong addresses \
             (LLD 23: `OK OK` / `call 51`): {stdout}{:?}",
            out.status
        );
    }
}

fn llvm_mc(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = write(dir, &format!("{name}.s"), source);
    let obj = dir.join(format!("{name}.o"));
    run(
        Command::new("llvm-mc").arg(format!("--triple={triple}")).arg("--filetype=obj").arg(&src).arg("-o").arg(&obj),
        "llvm-mc",
    );
    obj
}

#[test]
fn gnu_ppc64_shared_notext_readonly_pc_relative_word_to_a_preemptible_symbol_links() {
    if !have("llvm-mc") || !have("readelf") {
        println!("skipping: llvm-mc/readelf not available");
        return;
    }
    let dir = scratch("ppc64-notext-rel64");
    for (triple, abi) in [("powerpc64le-linux-gnu", 2), ("powerpc64-linux-gnu", 2), ("powerpc64-linux-gnu", 1)] {
        let data = llvm_mc(
            &dir,
            triple,
            "data",
            &format!(
                ".abiversion {abi}\n.data\n.globl g_data\n.type g_data,@object\n.size g_data,8\ng_data: .quad 7\n"
            ),
        );
        let words = llvm_mc(
            &dir,
            triple,
            "words",
            &format!(
                ".abiversion {abi}\n.section .rodata,\"a\",@progbits\n.p2align 3\n.globl w\n.type w,@object\n.size w,12\nw: .quad g_data - .\n.long g_data - .\n"
            ),
        );
        let bin = driver_dir(&dir, "ld");
        run(
            Command::new(bin.join("ld"))
                .current_dir(&dir)
                .args(["-shared", "-z", "notext", "-soname", "libw.so", "-o", "libw.so"])
                .arg(&words)
                .arg(&data),
            "GNU ppc64 read-only PC-relative words",
        );
        let image = dir.join("libw.so");
        let relocs = run(Command::new("readelf").args(["-rW"]).arg(&image), "readelf");
        let relocs = String::from_utf8_lossy(&relocs.stdout);
        assert!(
            relocs.lines().any(|l| l.contains("R_PPC64_REL64") && l.contains("g_data"))
                && relocs.lines().any(|l| l.contains("R_PPC64_REL32") && l.contains("g_data")),
            "{triple} ABI{abi}: expected dynamic REL64/REL32 records against g_data:\n{relocs}"
        );
        let dynamic = run(Command::new("readelf").args(["-dW"]).arg(&image), "dynamic tags");
        assert!(String::from_utf8_lossy(&dynamic.stdout).contains("TEXTREL"));
        if triple == "powerpc64le-linux-gnu" {
            ppc64_pc_relative_runtime(&dir, &bin, &image);
            let lld = driver_dir(&dir, "ld.lld");
            let out = Command::new(lld.join("ld.lld"))
                .current_dir(&dir)
                .env("BALD_CACHE", "0")
                .args(["-shared", "-z", "notext", "-o", "lld.so"])
                .arg(&words)
                .arg(&data)
                .output()
                .unwrap();
            assert!(!out.status.success(), "ld.lld must keep refusing preemptible PC-relative words");
        }
    }
}

fn ppc64_pc_relative_runtime(dir: &Path, bin: &Path, image: &Path) {
    let sysroot = std::env::var_os("BALD_A34_SYSROOT_PPC64LE")
        .map_or_else(|| PathBuf::from("/usr/powerpc64le-linux-gnu"), PathBuf::from);
    if !sysroot.join("lib64/ld64.so.2").exists() || !have("qemu-ppc64le-static") || !have("clang") {
        println!("not run: ppc64le loader, qemu or clang missing (dynamic records checked)");
        return;
    }
    write(
        dir,
        "check.c",
        r#"extern long g_data;
extern char w[];
void check(void) {
  long d64 = (unsigned long)&g_data - (unsigned long)w;
  int d32 = (unsigned long)&g_data - (unsigned long)(w + 8);
  register long code __asm__("r3") = *(long *)w == d64 && *(int *)(w + 8) == d32 && g_data == 7 ? 42 : 1;
  register long call __asm__("r0") = 1;
  __asm__ volatile ("sc" : : "r"(call), "r"(code) : "memory");
  __builtin_unreachable();
}
"#,
    );
    run(
        Command::new("clang").current_dir(dir).args([
            "--target=powerpc64le-linux-gnu",
            "-O1",
            "-fPIC",
            "-ffreestanding",
            "-fno-stack-protector",
            "-c",
            "check.c",
            "-o",
            "check.o",
        ]),
        "compile runtime check",
    );
    let start = llvm_mc(
        dir,
        "powerpc64le-linux-gnu",
        "start",
        ".abiversion 2\n.text\n.globl _start\n_start:\n bl 1f\n1: mflr 12\n addis 12,12,(check-1b)@ha\n addi 12,12,(check-1b)@l\n mtctr 12\n bctr\n",
    );
    run(
        Command::new(bin.join("ld"))
            .current_dir(dir)
            .args(["-dynamic-linker", "/lib64/ld64.so.2", "check.o"])
            .arg(&start)
            .arg(image)
            .args(["-o", "check"]),
        "link runtime check",
    );
    let out = Command::new("qemu-ppc64le-static")
        .arg("-L")
        .arg(&sysroot)
        .env("LD_LIBRARY_PATH", dir)
        .arg(dir.join("check"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(42), "{}", String::from_utf8_lossy(&out.stderr));
}
