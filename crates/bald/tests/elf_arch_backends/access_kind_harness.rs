#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-46 findings of the relocation / arch-backend differential harness
//! (scratchpad `harness/reloc`: one C atom per access kind - calls, function
//! pointers, global / extern / weak / hidden / protected data, every TLS
//! model, IFUNC, far sections - linked as PIE / non-PIE / static /
//! static-PIE / shared over each arch's code models and `-z lazy`,
//! RELR, `--emit-relocs`, `--no-relax`, `-z notext`, `-Bsymbolic` options,
//! compared against GNU ld 2.44 / LLD 23 on run output, dynamic relocations
//! and dynamic tags). Each test is the reduced config of one new bucket.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;

const GNU_AARCH64_LD: &str = "/opt/bald-test/binutils-2.44-aarch64-linux-gnu/bin/aarch64-linux-gnu-ld";

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

fn works(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).output().is_ok_and(|out| out.status.success())
}

impl Case {
    /// A scratch directory with `bald/` and `ref/` linker directories
    /// (`ld` and `ld.lld` symlinks) for `reference`.
    fn new(reference: &Path) -> Self {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        for (name, linker) in [("bald", bald_executable()), ("ref", reference.to_path_buf())] {
            let bin = dir.join(name);
            std::fs::create_dir(&bin).unwrap();
            for alias in ["ld", "ld.bfd", "ld.lld"] {
                std::os::unix::fs::symlink(&linker, bin.join(alias)).unwrap();
            }
        }
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn compile(&self, compiler: &[&str], flags: &[&str], source: &str) {
        let out = Command::new(compiler[0])
            .args(&compiler[1..])
            .args(flags)
            .args(["-c", source])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "{compiler:?} {source}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Links with `driver` and the linker in `<linker>/`, runs the result
    /// under `runner`: the program output, or `link failed: <diagnostics>`.
    fn link_and_run(&self, linker: &str, driver: &[&str], runner: &[&str], args: &[&str]) -> String {
        let exe = format!("{linker}.out");
        if let Err(diagnostics) = self.link(linker, driver, args, &exe) {
            return format!("link failed: {diagnostics}");
        }
        self.run(runner, &exe)
    }

    /// `driver <args> -o <output>` with the linker in `<linker>/`.
    fn link(&self, linker: &str, driver: &[&str], args: &[&str], output: &str) -> Result<(), String> {
        let bin = self.dir.join(linker);
        let mut command = Command::new(driver[0]);
        command.args(&driver[1..]);
        if driver[0] == "clang" {
            command.arg("-fuse-ld=lld").arg(format!("--ld-path={}", bin.join("ld.lld").display()));
        } else {
            command.arg(format!("-B{}/", bin.display()));
        }
        let link =
            command.args(args).args(["-o", output]).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap();
        if link.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&link.stderr).into_owned()) }
    }

    /// Runs `./<exe>` under `runner`: its output and exit code.
    fn run(&self, runner: &[&str], exe: &str) -> String {
        let run =
            Command::new(runner[0]).args(&runner[1..]).arg(format!("./{exe}")).current_dir(&self.dir).output().unwrap();
        format!("{}rc={:?}", String::from_utf8_lossy(&run.stdout), run.status.code())
    }
}

/// Severity: rejection. Input: compiler-generated.
/// `-fpie` (small-PIC) aarch64 code takes an IFUNC's address with
/// `adrp _GLOBAL_OFFSET_TABLE_` + `ldr :gotpage_lo15:f`. GNU ld 2.44 and
/// LLD 23 link it as a lazy-binding PIE (`-z lazy`, the default outside
/// Ubuntu's `-z now` gcc) or non-PIE, the slot holding the IFUNC's
/// canonical address within the GOT's first 32 KiB, and the program prints
/// `32 1`. bald refuses both personalities' links with "relocation
/// R_AARCH64_LD64_GOTPAGE_LO15 against `f` GOT slot beyond the 15-bit
/// page-relative range" (it links with `-z now`, or from `-fPIC` code), so
/// any lazily bound `-fpie`/`-fpic` aarch64 program that compares or stores
/// the address of an IFUNC (glibc-style `memcpy` dispatch in a project's
/// own code) cannot be built.
#[test]
fn aarch64_lazy_pie_ifunc_address_through_a_small_pic_got_slot_links() {
    let qemu = ["qemu-aarch64-static", "-L", "/usr/aarch64-linux-gnu"];
    if !works("aarch64-linux-gnu-gcc", &["--version"])
        || !works(qemu[0], &["--version"])
        || !Path::new(GNU_AARCH64_LD).is_file()
    {
        eprintln!("skipping: aarch64 cross gcc, qemu-aarch64-static or GNU ld 2.44 (aarch64) unavailable");
        return;
    }
    let case = Case::new(Path::new(GNU_AARCH64_LD));
    case.write(
        "m.c",
        "#include <stdio.h>\nextern void *addr(void);\nstatic int impl(void) { return 32; }\n\
         static void *resolve(void) { return (void *)impl; }\nint f(void) __attribute__((ifunc(\"resolve\")));\n\
         int main(void) { printf(\"%d %d\\n\", f(), addr() == (void *)f); return 0; }\n",
    );
    case.write("a.c", "extern int f(void);\nvoid *addr(void) { return (void *)f; }\n");
    let gcc = ["aarch64-linux-gnu-gcc"];
    for source in ["m.c", "a.c"] {
        case.compile(&gcc, &["-O2", "-fpie"], source);
    }
    for kind in ["-pie", "-no-pie"] {
        let args = [kind, "-Wl,-z,lazy", "m.o", "a.o"];
        let reference = case.link_and_run("ref", &gcc, &qemu, &args);
        assert_eq!(reference, "32 1\nrc=Some(0)", "GNU ld {kind}");
        assert_eq!(case.link_and_run("bald", &gcc, &qemu, &args), reference, "bald GNU mode {kind}");
    }
}

/// Severity: rejection. Input: compiler-generated.
/// ppc64le code built without `-fPIC` (`-fno-pic -fdata-sections`, e.g. a
/// static library's objects reused in a shared library) reaches its own
/// globals TOC-relatively (`R_PPC64_TOC16_HA`/`TOC16_LO_DS` against the
/// symbol). GNU ld (powerpc64le-linux-gnu-ld 2.42, the only ppc64 GNU ld
/// installed) links it with `-shared`, binding those references inside the
/// library, and a program using the library prints `10` (a program that defines its own `v` sees GNU bind the TOC load inside the library and the `p` initialiser to the program, so the rule is not free of hazards, but GNU ld accepts the link). bald's GNU
/// personality refuses the link ("R_PPC64_TOC16_HA against `p` cannot bind
/// to a preemptible symbol in a shared library; recompile with -fPIC"), the
/// LLD rule. Harness bucket: every bundle atom with a data pointer in a
/// `-fno-pic` ppc64le `-shared` output (`gnu|ppc64le|nopic|obj|so|notext`).
#[test]
fn gnu_ppc64le_shared_library_from_non_pic_objects_binds_toc_references_locally() {
    let gnu = Path::new("/usr/bin/powerpc64le-linux-gnu-ld.bfd");
    let qemu = ["qemu-ppc64le-static", "-L", "/usr/powerpc64le-linux-gnu"];
    if !works("powerpc64le-linux-gnu-gcc", &["--version"]) || !works(qemu[0], &["--version"]) || !gnu.is_file() {
        eprintln!("skipping: powerpc64le cross gcc, GNU ld or qemu-ppc64le-static unavailable");
        return;
    }
    let case = Case::new(gnu);
    case.write("l.c", "int v = 5;\nint *p = &v;\nint get(void) { return v + *p; }\n");
    case.write(
        "m.c",
        "#include <stdio.h>\nextern int get(void);\nint main(void) { printf(\"%d\\n\", get()); return 0; }\n",
    );
    let gcc = ["powerpc64le-linux-gnu-gcc"];
    case.compile(&gcc, &["-O2", "-fno-pic", "-fdata-sections"], "l.c");
    case.compile(&gcc, &["-O2"], "m.c");
    for linker in ["ref", "bald"] {
        let lib = format!("lib{linker}.so");
        if let Err(diagnostics) = case.link(linker, &gcc, &["-shared", "-Wl,-soname,libl.so", "l.o"], &lib) {
            panic!("{linker} -shared from -fno-pic objects: {diagnostics}");
        }
        std::fs::rename(case.dir.join(&lib), case.dir.join("libl.so")).unwrap();
        let output = case.link_and_run("ref", &gcc, &qemu, &["m.o", "libl.so", "-Wl,-rpath,$ORIGIN"]);
        assert_eq!(output, "10\nrc=Some(0)", "program using the {linker}-linked library");
    }
}
