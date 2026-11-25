#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::cross::Cross;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn bald_as(dir: &Path, name: &str) -> Command {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0").current_dir(dir);
    command
}

fn run(command: &mut Command) -> Output {
    command.output().expect("run command")
}

/// `name -> (address, size)` of every section, from `llvm-readelf -SW`.
fn sections(image: &Path) -> Vec<(String, u64, u64)> {
    let out = run(Command::new("llvm-readelf").arg("-SW").arg(image));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let rest = line.split_once(']')?.1;
            let fields: Vec<&str> = rest.split_whitespace().collect();
            let address = u64::from_str_radix(fields.get(2)?, 16).ok()?;
            let size = u64::from_str_radix(fields.get(4)?, 16).ok()?;
            Some((fields[0].to_string(), address, size))
        })
        .collect()
}

fn section(image: &Path, name: &str) -> Option<(u64, u64)> {
    sections(image).into_iter().find(|(n, _, _)| n == name).map(|(_, a, s)| (a, s))
}

/// A Cortex-M startup file and its data, what `clang --target=thumbv7em
/// -O2` makes of an STM32-style `Reset_Handler` with initialised and
/// zero-initialised globals.
const FIRMWARE_C: &str = "int counter = 3;\nint zeroed[8];\n\
     void Reset_Handler(void) { zeroed[1] = counter; for (;;) {} }\n\
     __attribute__((section(\".isr_vector\"), used)) static void *const vectors[] = \
     { (void *)0x20020000, Reset_Handler };\n";

/// LLD 23 removes the empty `.ccmram`, then lays `.data 0x20000000` out at its
/// own address and every address-less section after it (`.bss`) directly behind
/// it: `.bss` = 0x20000004. `.bss` lands at 0x08000030, in flash, after
/// `.ARM.exidx`, and the startup code's zero-fill of `_sbss.._ebss` writes to
/// flash (the program's zero-initialised data lives in ROM).
#[test]
fn lld_script_section_after_addressed_successor_of_removed_section_resumes_after_it() {
    if !tools(&["clang", "llvm-readelf"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let src = dir.path().join("startup.c");
    std::fs::write(&src, FIRMWARE_C).unwrap();
    let obj = dir.path().join("startup.o");
    let cc = run(Command::new("clang")
        .args(["--target=thumbv7em-none-eabi", "-mcpu=cortex-m4", "-O2", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj));
    assert!(cc.status.success(), "clang: {}", String::from_utf8_lossy(&cc.stderr));
    let reference = reference_lld(Flavor::LdLld).arg("--version").output().is_ok_and(|o| o.status.success());

    let mut bad = Vec::new();
    for load in ["", "AT(_sidata) "] {
        let script = format!(
            "ENTRY(Reset_Handler)\nSECTIONS\n{{\n  .text 0x08000000 : {{ KEEP(*(.isr_vector)) *(.text*) *(.rodata*) }}\n  \
             .ARM.exidx : {{ *(.ARM.exidx*) }}\n  _sidata = .;\n  .ccmram 0x10000000 : {{ *(.ccmram .ccmram*) }}\n  \
             .data 0x20000000 : {load}{{ _sdata = .; *(.data*) _edata = .; }}\n  \
             .bss : {{ _sbss = .; *(.bss*) *(COMMON) _ebss = .; }}\n}}\n"
        );
        let script_path = dir.path().join("flash.ld");
        std::fs::write(&script_path, &script).unwrap();
        let mut linkers: Vec<(&str, Command)> =
            vec![("bald ld.lld", bald_as(dir.path(), "ld.lld")), ("bald ld", bald_as(dir.path(), "ld"))];
        if reference {
            let mut lld = reference_lld(Flavor::LdLld);
            lld.current_dir(dir.path());
            linkers.push(("LLD 23", lld));
        }
        for (name, mut command) in linkers {
            let image: PathBuf = dir.path().join("fw.elf");
            let _ = std::fs::remove_file(&image);
            let out = run(command.arg("-T").arg(&script_path).arg(&obj).arg("-o").arg(&image));
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                bad.push(format!(
                    "{name} {load:?}: link failed: {}",
                    stderr.lines().take(3).collect::<Vec<_>>().join(" | ")
                ));
                continue;
            }
            let (data, data_size) = section(&image, ".data").expect(".data");
            let (bss, _) = section(&image, ".bss").expect(".bss");
            if data != 0x2000_0000 || bss != data + data_size {
                bad.push(format!("{name} {load:?}: .data at {data:#x} (+{data_size:#x}), .bss at {bss:#x}"));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "LLD 23 (and GNU ld) put .bss right after the addressed .data that follows the removed .ccmram:\n{}",
        bad.join("\n")
    );
}

/// GNU ld's s390 backend (elf64-s390.c, ELIMINATE_COPY_RELOCS, like x86's)
/// binds every reference to a variable that got a copy relocation to the copy,
/// writable PC-relative words included: GNU ld 2.42 writes `R_390_COPY obj` and
/// no other dynamic relocation, for a word in `.data` or `.data.rel.ro` alike.
/// `.rela.dyn` carries a symbolic relocation GNU's does not (ppc64le `.long obj
/// - .` with a `lis`/`lwz` load does the same, `R_PPC64_REL32 obj`). A
/// `.rodata` word is settled correctly.
#[test]
fn s390x_gnu_writable_pc_relative_word_to_copy_relocated_object_binds_to_the_copy() {
    let Some(mut cross) = Cross::glibc(
        "s390x-linux-gnu-",
        &["qemu-s390x-static", "qemu-s390x"],
        "/usr/s390x-linux-gnu",
        false,
        "skipping: no s390x-linux-gnu toolchain",
    ) else {
        return;
    };
    cross.env.push(("BALD_CACHE", "0".to_string()));
    cross.write("lib.c", "int obj = 5;\n");
    cross.cc(&["-shared", "-fPIC", "lib.c", "-o", "libobj.so"]);
    let mut bad = Vec::new();
    for section in [".data", ".data.rel.ro"] {
        cross.write(
            "m.c",
            &format!(
                "#include <stdio.h>\nextern int obj;\nextern const int rel;\n\
                 __asm__(\".section {section},\\\"aw\\\"\\n.globl rel\\n.p2align 2\\nrel: .long obj - .\\n\");\n\
                 int main(void) {{ const int *p = (const int *)((const char *)&rel + rel); \
                 printf(\"%d %d\\n\", obj, *p); return 0; }}\n"
            ),
        );
        cross.cc(&["-O1", "-fno-pie", "-no-pie", "m.c", "-L.", "-lobj", "-o", "m"]);
        let out = Command::new(cross.qemu)
            .args(["-L", cross.sysroot, "-E", "LD_LIBRARY_PATH=."])
            .arg(cross.path("m"))
            .current_dir(cross.dir.path())
            .output()
            .expect("run qemu");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "5 5\n", "{section}: program output");
        let relocs = cross.dynamic_relocations("m", "R_390_");
        if relocs.iter().any(|r| !r.starts_with("R_390_COPY") && r.ends_with(" obj")) {
            bad.push(format!("{section}: {relocs:?}"));
        }
    }
    assert!(bad.is_empty(), "GNU ld writes only R_390_COPY for obj:\n{}", bad.join("\n"));
}
