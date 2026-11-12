#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-47 findings of the relocation / arch-backend differential harness
//! (scratchpad `harness/reloc`). Round 47 added an expected-value oracle (each
//! atom's run line is fixed by its C source, so a value both linkers agree on
//! is checked too, and bald's output is validated when the reference crashes
//! or refuses), freestanding riscv32 / loongarch64 / loongarch32 spaces with a
//! self-relocating runtime, full/thin LTO models and a C++ atom (key-function
//! vtables, typeinfo, vague-linkage data, exceptions) on every arch. Each test
//! is the reduced config of one new bucket.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

fn works(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).output().is_ok_and(|out| out.status.success())
}

impl Case {
    /// A scratch directory with `bald/` and `ref/` linker directories
    /// (`ld` and `ld.bfd` symlinks) for `reference`.
    fn new(reference: &Path) -> Self {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        for (name, linker) in [("bald", bald_executable()), ("ref", reference.to_path_buf())] {
            let bin = dir.join(name);
            std::fs::create_dir(&bin).unwrap();
            for alias in ["ld", "ld.bfd"] {
                std::os::unix::fs::symlink(&linker, bin.join(alias)).unwrap();
            }
        }
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn compile(&self, compiler: &str, flags: &[&str], source: &str) {
        let out = Command::new(compiler).args(flags).args(["-c", source]).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{compiler} {source}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// `driver -B<linker>/ <args> -o <output>`: Ok, or the diagnostics.
    fn link(&self, linker: &str, driver: &str, args: &[&str], output: &str) -> Result<(), String> {
        let link = Command::new(driver)
            .arg(format!("-B{}/", self.dir.join(linker).display()))
            .args(args)
            .args(["-o", output])
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        if link.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&link.stderr).into_owned()) }
    }

    /// Runs `./<exe>` under `runner` (natively when empty): its output and
    /// exit code.
    fn run(&self, runner: &[&str], exe: &str) -> String {
        let exe = format!("./{exe}");
        let mut command = match runner.split_first() {
            Some((program, args)) => {
                let mut command = Command::new(program);
                command.args(args).arg(&exe);
                command
            }
            None => Command::new(&exe),
        };
        let run = command.current_dir(&self.dir).output().unwrap();
        format!("{}rc={:?}", String::from_utf8_lossy(&run.stdout), run.status.code())
    }
}

/// Severity: runtime. Input: compiler-generated.
/// C++ gives an inline function's static local (and a template's static data
/// member) one address in the whole program; GCC emits it as an
/// `STB_GNU_UNIQUE` object and glibc's loader keeps one copy per process by
/// resolving every dynamic reference to a unique symbol through its unique
/// table. A non-PIE program compiled with `-fPIC` reaches its own copy
/// through a GOT slot; GNU ld 2.44 leaves a symbolic `R_AARCH64_GLOB_DAT` /
/// `R_RISCV_64` / `R_X86_64_GLOB_DAT` for that slot (aarch64 and riscv64
/// always, x86-64 when the GOT load is not relaxed, e.g. `--no-relax`; also
/// GNU ld 2.42 s390x), so with a `-Bsymbolic` library defining the same
/// inline function the program and the library share one object and the
/// program prints `1`. bald's GNU personality binds the slot at link time, so
/// the program and the library use two different objects and it prints `0`
/// (two instances of a singleton, a counter or a guard variable: a C++17
/// inline variable is constructed twice). The library is linked by GNU ld in
/// every case. Harness bucket: `RUN cxx ... n=7 1 1 i=9 1 1 ... bald= ...
/// n=7 0 0 i=9 0 1` (and `RUN cxt ... g=1 1 1 c=1 bald= ... g=2 0 1 c=2`) for
/// `gnu|{aarch64,riscv64,s390x}|pic|dso|nopie|bsym|{cxx,cxt}`.
#[test]
fn gnu_non_pie_got_slot_of_a_unique_object_stays_dynamic() {
    let cases: [(&str, &str, &str, &[&str], &[&str]); 3] = [
        ("x86_64", "g++", "/opt/bald-test/binutils-2.44/bin/ld", &[], &["-Wl,--no-relax"]),
        (
            "aarch64",
            "aarch64-linux-gnu-g++",
            "/opt/bald-test/binutils-2.44-aarch64-linux-gnu/bin/aarch64-linux-gnu-ld",
            &["qemu-aarch64-static", "-L", "/usr/aarch64-linux-gnu"],
            &[],
        ),
        (
            "riscv64",
            "riscv64-linux-gnu-g++",
            "/opt/bald-test/binutils-2.44-riscv64-linux-gnu/bin/riscv64-linux-gnu-ld",
            &["qemu-riscv64-static", "-L", "/usr/riscv64-linux-gnu"],
            &[],
        ),
    ];
    for (arch, cxx, gnu, qemu, extra) in cases {
        if !works(cxx, &["--version"])
            || qemu.first().is_some_and(|q| !works(q, &["--version"]))
            || !Path::new(gnu).is_file()
        {
            eprintln!("skipping {arch}: {cxx}, {qemu:?} or GNU ld 2.44 unavailable");
            continue;
        }
        let case = Case::new(Path::new(gnu));
        case.write(
            "l.cc",
            "inline int *counter() { static int c = 9; return &c; }\nint *lib_counter() { return counter(); }\n",
        );
        case.write(
            "m.cc",
            "#include <cstdio>\ninline int *counter() { static int c = 9; return &c; }\nint *lib_counter();\n\
             int main() { std::printf(\"%d\\n\", counter() == lib_counter()); return 0; }\n",
        );
        for source in ["l.cc", "m.cc"] {
            case.compile(cxx, &["-O2", "-fPIC"], source);
        }
        case.link("ref", cxx, &["-shared", "-Wl,-Bsymbolic", "-Wl,-soname,libl.so", "l.o"], "libl.so")
            .unwrap_or_else(|diagnostics| panic!("{arch} GNU ld -shared: {diagnostics}"));
        let mut outputs = Vec::new();
        for linker in ["ref", "bald"] {
            let exe = format!("{linker}.out");
            let mut args = vec!["-no-pie", "m.o", "libl.so", "-Wl,-rpath,$ORIGIN"];
            args.extend_from_slice(extra);
            case.link(linker, cxx, &args, &exe)
                .unwrap_or_else(|diagnostics| panic!("{arch} {linker} -no-pie: {diagnostics}"));
            outputs.push(case.run(qemu, &exe));
        }
        assert_eq!(outputs[0], "1\nrc=Some(0)", "{arch} GNU ld");
        assert_eq!(outputs[1], outputs[0], "{arch} bald GNU mode: the program's GOT slot for the unique object");
    }
}

/// Severity: runtime. Input: compiler-generated.
/// The rule of `audit10_cxx::s390x_gnu_exported_executable_tls_keeps_symbolic_tpoff`
/// on 32-bit ARM: g++ emits an `inline thread_local` as an `STB_GNU_UNIQUE`
/// TLS object; a non-PIE program compiled with `-fPIC` reaches it with a
/// general-dynamic sequence, and because the needed `-Bsymbolic` library
/// also defines the unique symbol the program exports it. GNU ld (the system
/// arm-linux-gnueabihf ld 2.42, the only ARM GNU ld installed) keeps the
/// `tls_index` GOT pair dynamic (`R_ARM_TLS_DTPMOD32` / `R_ARM_TLS_DTPOFF32
/// tl0`), so the loader binds the program's accesses to the one unique
/// instance and it prints `500 501 502`. bald's ARM backend resolves the pair
/// at link time to the program's own copy, so the program and the library
/// keep two variables and it prints `500 500 501` (the x86-64, i386 and
/// s390x repairs were not carried over to ARM). Harness bucket: `RUN cxt
/// ref=cxt t=40 1 1 ... bald=cxt t=40 0 1 ...` for
/// `gnu|arm|pic|dso|nopie|bsym|cxt`.
#[test]
fn gnu_arm_exported_executable_unique_tls_keeps_a_dynamic_tls_index() {
    let gnu = Path::new("/usr/bin/arm-linux-gnueabihf-ld.bfd");
    let cxx = "arm-linux-gnueabihf-g++";
    let qemu = ["qemu-arm-static", "-L", "/usr/arm-linux-gnueabihf"];
    if !works(cxx, &["--version"]) || !works(qemu[0], &["--version"]) || !gnu.is_file() {
        eprintln!("skipping: arm-linux-gnueabihf g++, GNU ld or qemu-arm-static unavailable");
        return;
    }
    let case = Case::new(gnu);
    case.write("lu.cc", "inline thread_local int tl0 = 500;\nint libget() { return tl0++; }\n");
    case.write(
        "mu.cc",
        "#include <cstdio>\ninline thread_local int tl0 = 500;\nint libget();\n\
         int main() { int a = libget(); int b = tl0++; int c = libget(); std::printf(\"%d %d %d\\n\", a, b, c); }\n",
    );
    for source in ["lu.cc", "mu.cc"] {
        case.compile(cxx, &["-O1", "-fPIC"], source);
    }
    case.link("ref", cxx, &["-shared", "-Wl,-Bsymbolic", "-Wl,-soname,liblu.so", "lu.o"], "liblu.so")
        .unwrap_or_else(|diagnostics| panic!("GNU ld -shared: {diagnostics}"));
    let mut outputs = Vec::new();
    for linker in ["ref", "bald"] {
        let exe = format!("{linker}.out");
        case.link(linker, cxx, &["-no-pie", "mu.o", "liblu.so", "-Wl,-rpath,$ORIGIN"], &exe)
            .unwrap_or_else(|diagnostics| panic!("{linker} -no-pie: {diagnostics}"));
        outputs.push(case.run(&qemu, &exe));
    }
    assert_eq!(outputs[0], "500 501 502\nrc=Some(0)", "GNU ld");
    assert_eq!(outputs[1], outputs[0], "bald GNU mode: the program's tls_index for the unique TLS object");
}
