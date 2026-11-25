#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.env("BALD_CACHE", "0").output().expect("spawn tool");
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// A directory holding `ld`, for `gcc -B<dir>`.
fn linker_dir(root: &Path, name: &str, target: &Path) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).expect("linker dir");
    std::os::unix::fs::symlink(target, dir.join("ld")).expect("symlink ld");
    dir
}

struct Target {
    gcc: &'static str,
    reference: &'static str,
    run: &'static [&'static str],
}

const TARGETS: [Target; 3] = [
    Target { gcc: "gcc", reference: "/opt/bald-test/binutils-2.44/bin/ld", run: &[] },
    Target {
        gcc: "aarch64-linux-gnu-gcc",
        reference: "/opt/bald-test/binutils-2.44-aarch64-linux-gnu/bin/aarch64-linux-gnu-ld",
        run: &["qemu-aarch64-static", "-L", "/usr/aarch64-linux-gnu"],
    },
    Target {
        gcc: "riscv64-linux-gnu-gcc",
        reference: "/opt/bald-test/binutils-2.44-riscv64-linux-gnu/bin/riscv64-linux-gnu-ld",
        run: &["qemu-riscv64-static", "-L", "/usr/riscv64-linux-gnu"],
    },
];

/// Writes `files`, compiles every `.c` file with `<gcc> -O1 -c`, links
/// `<gcc> -no-pie <args>` with GNU ld 2.44 and with bald and runs both
/// programs. Returns per linker the program output or `link failed: ...`.
fn gnu_and_bald(target: &Target, files: &[(&str, &str)], args: &[&str]) -> Option<[String; 2]> {
    let reference = PathBuf::from(target.reference);
    if !available(target.gcc) || !reference.exists() || target.run.first().is_some_and(|tool| !available(tool)) {
        eprintln!("skipping: {} toolchain, GNU ld 2.44 or emulator missing", target.gcc);
        return None;
    }
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("write input");
        if let Some(stem) = name.strip_suffix(".c") {
            run_ok(
                Command::new(target.gcc).current_dir(dir).args(["-O1", "-c", name, "-o"]).arg(format!("{stem}.o")),
                "gcc -c",
            );
        }
    }
    let ref_dir = linker_dir(dir, "ref", &reference);
    let bald_dir = linker_dir(dir, "bald", &bald_executable());
    let mut outputs = [String::new(), String::new()];
    for (slot, (side, ld_dir)) in outputs.iter_mut().zip([("ref", &ref_dir), ("bald", &bald_dir)]) {
        let exe = dir.join(format!("{side}.out"));
        let link = Command::new(target.gcc)
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}/", ld_dir.display()))
            .arg("-no-pie")
            .args(args)
            .arg("-o")
            .arg(&exe)
            .output()
            .expect("spawn gcc");
        if !link.status.success() {
            *slot = format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
            continue;
        }
        let mut run = match target.run.split_first() {
            Some((tool, rest)) => {
                let mut command = Command::new(tool);
                command.args(rest).arg(&exe);
                command
            }
            None => Command::new(&exe),
        };
        let ran = run.current_dir(dir).output().expect("run program");
        *slot = String::from_utf8_lossy(&ran.stdout).into_owned();
    }
    Some(outputs)
}

/// Rule (GNU ld 2.44, x86-64, aarch64 and riscv64; implicit script, `-T`
/// INSERT fragment, `--defsym` before the PROVIDE, executables and shared
/// objects): a PROVIDE only defines a symbol that is referenced and not
/// otherwise defined when it is reached. An earlier script assignment of the
/// same name defines it, so the PROVIDE is ignored and its operand is never
/// evaluated. GNU ld prints `heap=board`.
#[test]
fn gnu_provide_after_an_earlier_assignment_of_the_same_name_stays_inactive() {
    let files = [
        (
            "main.c",
            "#include <stdio.h>\nextern char __heap_start[], default_heap[];\n\
             int main(void) { printf(\"heap=%s\\n\", __heap_start == default_heap ? \"default\" : \
             (unsigned long)__heap_start == 0x90000 ? \"board\" : \"other\"); return 0; }\n",
        ),
        ("dflt.c", "char default_heap[64];\n"),
        ("board.ld", "__heap_start = 0x90000;\nPROVIDE(__heap_start = default_heap);\n"),
    ];
    for target in &TARGETS {
        let Some([reference, bald]) = gnu_and_bald(target, &files, &["main.o", "dflt.o", "-Wl,board.ld"]) else {
            continue;
        };
        assert_eq!(reference, "heap=board\n", "GNU ld 2.44 ({})", target.gcc);
        assert_eq!(bald, reference, "{}: the earlier assignment shadows the PROVIDE", target.gcc);
    }
}

/// Links `<gcc> -no-pie main.o <args>` with GNU ld 2.44 and with bald and
/// returns, per linker, the value of `symbol` in `.symtab` (or `link failed`).
fn symbol_values(target: &Target, files: &[(&str, &str)], args: &[&str], symbol: &str) -> Option<[String; 2]> {
    let reference = PathBuf::from(target.reference);
    if !available(target.gcc) || !available("readelf") || !reference.exists() {
        eprintln!("skipping: {} toolchain, readelf or GNU ld 2.44 missing", target.gcc);
        return None;
    }
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("write input");
        if let Some(stem) = name.strip_suffix(".c") {
            run_ok(
                Command::new(target.gcc).current_dir(dir).args(["-O1", "-c", name, "-o"]).arg(format!("{stem}.o")),
                "gcc -c",
            );
        }
    }
    let ref_dir = linker_dir(dir, "ref", &reference);
    let bald_dir = linker_dir(dir, "bald", &bald_executable());
    let mut values = [String::new(), String::new()];
    for (slot, (side, ld_dir)) in values.iter_mut().zip([("ref", &ref_dir), ("bald", &bald_dir)]) {
        let exe = dir.join(format!("{side}.out"));
        let link = Command::new(target.gcc)
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}/", ld_dir.display()))
            .arg("-no-pie")
            .args(args)
            .arg("-o")
            .arg(&exe)
            .output()
            .expect("spawn gcc");
        if !link.status.success() {
            *slot = format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
            continue;
        }
        let symtab = run_ok(Command::new("readelf").arg("-sW").arg(&exe), "readelf -s");
        *slot = String::from_utf8_lossy(&symtab.stdout)
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .find(|fields| fields.len() >= 8 && fields[7] == symbol)
            .map_or_else(
                || "absent".to_owned(),
                |fields| format!("{:x}", u64::from_str_radix(fields[1], 16).unwrap_or(u64::MAX)),
            );
    }
    Some(values)
}

/// Rule (GNU ld 2.44, x86-64, aarch64 and riscv64; implicit script or INSERT
/// fragment): the later assignment's right-hand side reads `__stack_size`,
/// which references the symbol, so the PROVIDE is taken and the assignment
/// rounds its value: GNU ld gives `__stack_size = 0x410` and a 0x418-byte
/// `.stack`. `x = x * 2`, `x = x - 1` and `x = ABSOLUTE(x)` behave alike.
#[test]
fn gnu_provide_is_taken_for_a_later_assignment_that_reads_its_own_name() {
    let files = [
        ("main.c", "int main(void) { return 0; }\n"),
        (
            "stack.ld",
            "PROVIDE(__stack_size = 0x404);\n__stack_size = ALIGN(__stack_size, 16);\n\
             SECTIONS { .stack (NOLOAD) : { . = ALIGN(16); . = . + __stack_size; } } INSERT AFTER .bss;\n",
        ),
    ];
    for target in &TARGETS {
        let Some([reference, bald]) = symbol_values(target, &files, &["main.o", "-Wl,-T,stack.ld"], "__stack_size")
        else {
            continue;
        };
        assert_eq!(reference, "410", "GNU ld 2.44 ({})", target.gcc);
        assert_eq!(bald, reference, "{}: the rounding assignment reads __stack_size and takes the PROVIDE", target.gcc);
    }
}

/// Rule (GNU ld 2.44 with LLVMgold, x86-64, aarch64 and riscv64; hidden or
/// protected COMMON; with the COMMON before or after the main object): a
/// library definition never displaces a non-default-visibility COMMON, so
/// `libd.so`'s `x` satisfies nothing and the `--as-needed` library is not
/// needed: `x` stays the program's zeroed COMMON, the weak `d_fn` stays
/// null and the program prints `0 -1`.
#[test]
fn gnu_clang_lto_hidden_common_does_not_keep_an_as_needed_library() {
    let reference = PathBuf::from(TARGETS[0].reference);
    if !available("clang") || !available("gcc") || !reference.exists() {
        eprintln!("skipping: clang, gcc or GNU ld 2.44 missing");
        return;
    }
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    let files = [
        ("d.c", "long x[4] = { 7 };\nint d_fn(void) { return 42; }\n"),
        (
            "m.c",
            "#include <stdio.h>\nlong getx(void);\nint d_fn(void) __attribute__((weak));\n\
             int main(void) { printf(\"%ld %d\\n\", getx(), d_fn ? d_fn() : -1); return 0; }\n",
        ),
        ("h.c", "__attribute__((common, visibility(\"hidden\"))) long x[2];\nlong getx(void) { return x[0]; }\n"),
    ];
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("write input");
    }
    run_ok(Command::new("gcc").current_dir(dir).args(["-O2", "-fPIC", "-shared", "d.c", "-o", "libd.so"]), "libd.so");
    run_ok(Command::new("gcc").current_dir(dir).args(["-O2", "-c", "m.c"]), "m.o");
    run_ok(Command::new("clang").current_dir(dir).args(["-O2", "-flto", "-c", "h.c", "-o", "h_ir.o"]), "h_ir.o");
    let mut outputs = Vec::new();
    for (side, target) in [("ref", reference), ("bald", bald_executable())] {
        let ld_dir = linker_dir(dir, side, &target);
        std::os::unix::fs::symlink(&target, ld_dir.join("ld.bfd")).expect("symlink ld.bfd");
        let exe = dir.join(format!("{side}.out"));
        let link = Command::new("clang")
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .arg("-fuse-ld=bfd")
            .arg(format!("-B{}/", ld_dir.display()))
            .args(["-O2", "-flto", "h_ir.o", "-Wl,--as-needed", "libd.so", "m.o"])
            .arg(format!("-Wl,-rpath,{}", dir.display()))
            .arg("-o")
            .arg(&exe)
            .output()
            .expect("spawn clang");
        if !link.status.success() {
            outputs.push(format!("link failed: {}", String::from_utf8_lossy(&link.stderr)));
            continue;
        }
        let ran = Command::new(&exe).output().expect("run program");
        outputs.push(String::from_utf8_lossy(&ran.stdout).into_owned());
    }
    assert_eq!(outputs[0], "0 -1\n", "GNU ld 2.44 with LLVMgold");
    assert_eq!(outputs[1], outputs[0], "libd.so cannot displace the hidden bitcode COMMON and is not needed");
}

/// GNU ld 2.44, x86-64, aarch64 and riscv64: `gcc -flto main.o libd.so c.o w_ir.o`. `libd.so`'s
/// definition comes first, `c.o`'s COMMON then the hidden weak definition: GNU ld gives `var1`
/// the hidden weak definition's storage and the program prints `202 202 202`.
#[test]
fn gnu_lto_hidden_weak_definition_after_a_common_and_a_library_definition_wins() {
    let files = [
        (
            "m.c",
            "#include <stdio.h>\nextern int var1[];\nint get_common(void), get_weak(void);\n\
                 int main(void) { printf(\"%d %d %d\\n\", var1[0], get_common(), get_weak()); return 0; }\n",
        ),
        ("c.c", "__attribute__((common)) int var1[1];\nint get_common(void) { return var1[0]; }\n"),
    ];
    for target in &TARGETS {
        let reference = PathBuf::from(target.reference);
        if !available(target.gcc) || !reference.exists() || target.run.first().is_some_and(|tool| !available(tool)) {
            eprintln!("skipping: {} toolchain, GNU ld 2.44 or emulator missing", target.gcc);
            continue;
        }
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path();
        for (name, text) in files {
            std::fs::write(dir.join(name), text).expect("write input");
        }
        std::fs::write(dir.join("d.c"), "int var1[1];\nint d_fn(void) { return 1; }\n").expect("write d.c");
        std::fs::write(
            dir.join("w.c"),
            "__attribute__((weak, visibility(\"hidden\"))) int var1[1] = { 202 };\nint get_weak(void) { return var1[0]; }\n",
        )
        .expect("write w.c");
        let gcc = |args: &[&str]| run_ok(Command::new(target.gcc).current_dir(dir).args(args), "gcc");
        gcc(&["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
        gcc(&["-O1", "-fPIE", "-c", "m.c", "c.c"]);
        gcc(&["-O1", "-fPIE", "-flto", "-c", "w.c", "-o", "w_ir.o"]);
        let mut outputs = Vec::new();
        for (side, ld) in [("ref", reference.clone()), ("bald", bald_executable())] {
            let ld_dir = linker_dir(dir, side, &ld);
            let exe = dir.join(format!("{side}.out"));
            let link = Command::new(target.gcc)
                .current_dir(dir)
                .env("BALD_CACHE", "0")
                .arg(format!("-B{}/", ld_dir.display()))
                .args(["-O1", "-pie", "-flto", "m.o", "libd.so", "c.o", "w_ir.o"])
                .arg(format!("-Wl,-rpath,{}", dir.display()))
                .arg("-o")
                .arg(&exe)
                .output()
                .expect("spawn gcc");
            if !link.status.success() {
                outputs.push(format!("link failed: {}", String::from_utf8_lossy(&link.stderr)));
                continue;
            }
            let mut run = match target.run.split_first() {
                Some((tool, rest)) => {
                    let mut command = Command::new(tool);
                    command.args(rest).arg(&exe);
                    command
                }
                None => Command::new(&exe),
            };
            outputs.push(String::from_utf8_lossy(&run.output().expect("run program").stdout).into_owned());
        }
        assert_eq!(outputs[0], "202 202 202\n", "GNU ld 2.44 ({})", target.gcc);
        assert_eq!(outputs[1], outputs[0], "{}: the hidden weak IR definition after the COMMON wins", target.gcc);
    }
}
