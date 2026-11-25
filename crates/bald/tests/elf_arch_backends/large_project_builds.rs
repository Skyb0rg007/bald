#![cfg(target_os = "linux")]
//! Round-8 audit findings from large realistic C/C++/Go builds (a C++ project
//! matrix over exe/pie/shared/static, LTO, --gc-sections and --icf on x86-64,
//! AArch64, RISC-V, ARM, ppc64le and s390x; the Go cgo test suites; mimalloc;
//! a mypyc extension; a Ruby C extension), reduced to small reproducers and
//! compared with GNU ld and LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::cross::Cross;
use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn bald_ok(dir: &Path, personality: &str, args: &[&str]) {
    run_ok(Command::new(bald_as(dir, personality)).env("BALD_CACHE", "0").current_dir(dir).args(args), personality);
}

fn compile(dir: &Path, compiler: &[&str], name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    run_ok(
        Command::new(compiler[0]).args(&compiler[1..]).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj),
        compiler[0],
    );
    obj
}

fn readelf(args: &[&str], file: &Path) -> String {
    String::from_utf8_lossy(&run_ok(Command::new("readelf").args(args).arg(file), "readelf").stdout).into_owned()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// ARM EHABI unwind tables name their compact personality routine only through
/// an `R_ARM_NONE` relocation from `.ARM.exidx` against
/// `__aeabi_unwind_cpp_pr0` (every `clang`/`gcc -funwind-tables` object has
/// one). That reference is what imports the routine from `libgcc_s.so.1`. LLD
/// 23 and GNU ld keep the import with or without `--gc-sections`: the symbol
/// is in `.dynsym` (with its `GCC_3.5` version need) and, under `--as-needed`,
/// the library that defines it stays in `DT_NEEDED`. With `--gc-sections`
/// bald drops the import in both personalities, and ld.lld mode also drops
/// the `--as-needed` library's `DT_NEEDED`. Exposed by a clang++
/// `-ffunction-sections -Wl,--gc-sections` C++ build for
/// arm-linux-gnueabihf: LLD's executable imports
/// `__aeabi_unwind_cpp_pr0@GCC_3.5`/`pr1` and needs `GCC_3.5` from
/// `libgcc_s.so.1`; bald's has neither (and a C program loses
/// `libgcc_s.so.1` from `DT_NEEDED` altogether).
#[test]
fn arm_exidx_personality_import_survives_gc_sections() {
    if !tools(&["clang", "readelf"]) {
        return;
    }
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    let clang = ["clang", "--target=armv7-linux-gnueabihf", "-O2"];
    let main = compile(
        dir,
        &clang,
        "m.c",
        "int helper(int x);\n__attribute__((noinline)) int work(int x) { return helper(x) * 2; }\n\
         void _start(void) { work(1); for (;;) {} }\n",
        &["-funwind-tables", "-ffunction-sections"],
    );
    assert!(readelf(&["-rW"], &main).contains("R_ARM_NONE"), "clang emitted no R_ARM_NONE personality reference");
    let pr = compile(dir, &clang, "pr.c", "void __aeabi_unwind_cpp_pr0(void) {}\n", &["-fPIC"]);
    let helper = compile(dir, &clang, "h.c", "int helper(int x) { return x + 1; }\n", &["-fPIC"]);
    let (pr, helper, main) = (pr.to_str().unwrap(), helper.to_str().unwrap(), main.to_str().unwrap());

    let mut failures = Vec::new();
    for (personality, emulation) in [("ld.lld", "armelf_linux_eabi"), ("ld", "armelf_linux_eabi")] {
        let m = ["-m", emulation];
        bald_ok(dir, personality, &[&m[..], &["-shared", "-soname", "libpr.so", pr, "-o", "libpr.so"]].concat());
        bald_ok(dir, personality, &[&m[..], &["-shared", "-soname", "libh.so", helper, "-o", "libh.so"]].concat());
        let out = format!("app-{personality}");
        bald_ok(
            dir,
            personality,
            &[&m[..], &["--gc-sections", main, "libh.so", "--as-needed", "libpr.so", "-o", &out]].concat(),
        );
        let exe = dir.join(&out);
        let dynsym = readelf(&["--dyn-syms", "-W"], &exe);
        if !dynsym.contains("__aeabi_unwind_cpp_pr0") {
            failures.push(format!("{personality}: __aeabi_unwind_cpp_pr0 missing from .dynsym"));
        }
        if personality == "ld.lld" && !readelf(&["-dW"], &exe).contains("[libpr.so]") {
            failures.push(format!("{personality}: --as-needed libpr.so dropped from DT_NEEDED"));
        }
    }
    assert!(failures.is_empty(), "the exidx personality import was lost under --gc-sections:\n{}", failures.join("\n"));
}

/// The Go cgo test suite's `stubtest_linux_ppc64le.S`, reduced: an ELFv2
/// function that clobbers r2 calls a TOC function and libc's `random` with
/// `bl sym@notoc`. GNU as (2.40+) encodes these Power9-compatible NOTOC calls
/// as `R_PPC64_REL24_P9NOTOC` (type 124) unless the code targets Power10.
const PPC64_P9NOTOC_CALLS: &str = "\
	.abiversion 2
	.text
	.globl	toc_func
	.type	toc_func, @function
toc_func:
	addis	2,12,.TOC.-toc_func@ha
	addi	2,2,.TOC.-toc_func@l
	.localentry toc_func, .-toc_func
	li	3,7
	blr
	.size	toc_func, .-toc_func
	.globl	notoc_func
	.type	notoc_func, @function
notoc_func:
	mflr	0
	std	0,16(1)
	stdu	1,-32(1)
	std	2,24(1)
	li	2,0
	bl	toc_func@notoc
	bl	random@notoc
	li	3,0
	ld	2,24(1)
	addi	1,1,32
	ld	0,16(1)
	mtlr	0
	blr
	.size	notoc_func, .-notoc_func
	.section .note.GNU-stack,\"\",@progbits
";

/// Severity: rejection. Input: real-project:go (cmd/cgo/internal/test,
/// `stubtest_linux_ppc64le.S`, built by `GOARCH=ppc64le go test
/// -ldflags=-linkmode=external`).
///
/// GNU ld (2.40+; 2.42 here) links `R_PPC64_REL24_P9NOTOC` like
/// `R_PPC64_REL24_NOTOC`, with call stubs that use no Power10 instructions:
/// a NOTOC call to a TOC function enters its global entry with r12 set, and
/// a NOTOC call to an import goes through a Power9-compatible PLT stub. bald's
/// GNU personality refuses the object ("ppc64 relocation type 124 against
/// `toc_func` is not supported"), so the Go cgo test binary for ppc64le
/// cannot be linked at all. (LLD 23 also refuses type 124, so only the GNU
/// personality is affected.)
#[test]
fn ppc64le_rel24_p9notoc_calls_link_and_run() {
    let Some(mut cross) = Cross::glibc(
        "powerpc64le-linux-gnu-",
        &["qemu-ppc64le-static", "qemu-ppc64le"],
        "/usr/powerpc64le-linux-gnu",
        false,
        "skipping: no powerpc64le cross toolchain and qemu",
    ) else {
        return;
    };
    cross.env.push(("BALD_CACHE", "0".to_string()));
    cross.write("s.s", PPC64_P9NOTOC_CALLS);
    cross.write(
        "m.c",
        "#include <stdio.h>\nint notoc_func(void);\nint main(void){ printf(\"r=%d\\n\", notoc_func()); return 0; }\n",
    );
    cross.gnu(&["-c", "s.s", "-o", "s.o"]);
    let relocs = cross.readelf(&["-rW"], "s.o");
    if !relocs.contains("R_PPC64_REL24_P9NOTOC") {
        eprintln!("skipping: this assembler does not emit R_PPC64_REL24_P9NOTOC");
        return;
    }
    cross.gnu(&["-O2", "-c", "m.c", "-o", "m.o"]);
    cross.gnu(&["m.o", "s.o", "-o", "gnu"]);
    cross.expect("gnu", "r=0\n");
    cross.cc(&["m.o", "s.o", "-o", "app"]);
    cross.expect("app", "r=0\n");
}
