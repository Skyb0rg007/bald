//! ppc64le (ELFv2) tests.
//!
//! Every test here links real glibc programs with the powerpc64le cross GCC
//! driving bald as its `ld`, and runs them under qemu-user against the cross
//! sysroot's loader and libraries: a TOC pointer off by one slot, a call that
//! enters a function at the wrong entry point or a TLS rewrite that lands one
//! instruction late is a program that crashes, not merely an odd byte. Where
//! it is useful the same inputs go through GNU ld too, and the two outputs
//! are compared. Each test skips cleanly when the cross toolchain or qemu is
//! missing.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::cross::{gcc_file, gnu_and_qemu};
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_libc::bald_as_ld;
use bald_test_support_base::elf_tools::readelf;
use bald_test_support_dynamic::elf_cross_dynamic::{
    cross_cxx_exceptions, cross_dso_polymorphism, interpose_intra_dso_call, nopie_dynamic_lazy_binding,
};
use bald_test_support_dynamic::preemption::{Reference, Target, check_preemptible_references};

const GCC: &str = "powerpc64le-linux-gnu-gcc";
const GXX: &str = "powerpc64le-linux-gnu-g++";
const PREFIX: &str = "powerpc64le-linux-gnu-";
const QEMUS: &[&str] = &["qemu-ppc64le-static", "qemu-ppc64le"];

struct Ppc {
    t: TestDir,
    bdir: PathBuf,
    qemu: &'static str,
    sysroot: PathBuf,
    /// The emulator models a Power10, which runs Power8/9 code as well.
    power10: bool,
    env: Vec<(&'static str, String)>,
}

fn setup() -> Option<Ppc> {
    let Some((gcc, qemu)) = gnu_and_qemu(GCC, QEMUS) else {
        eprintln!("skipping: no powerpc64le cross toolchain or qemu");
        return None;
    };
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let sysroot = gcc_file(gcc, "libc.a")
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/usr/powerpc64le-linux-gnu"));
    let power10 = Command::new(qemu)
        .args(["-cpu", "help"])
        .output()
        .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains("power10"));
    Some(Ppc { t, bdir, qemu, sysroot, power10, env: Vec::new() })
}

impl Ppc {
    fn write(&self, name: &str, source: &str) -> PathBuf {
        let path = self.t.path(name);
        std::fs::write(&path, source).unwrap();
        path
    }

    /// Compile `-O2` C or assembly to the object beside its source.
    fn object(&self, src: &Path, flags: &[&str]) -> PathBuf {
        let obj = src.with_extension("o");
        let output = Command::new(GCC).args(["-O2", "-c", "-o"]).arg(&obj).arg(src).args(flags).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        obj
    }
    /// Run bald itself.
    fn bald(&self, args: &[&str], output: &Path, inputs: &[&Path]) -> std::process::Output {
        self.bald_as("gnu", args, output, inputs)
    }
    fn bald_as(&self, personality: &str, args: &[&str], output: &Path, inputs: &[&Path]) -> std::process::Output {
        Command::new(bald_test_support_base::bald_executable())
            .env("BALD_PERSONALITY", personality)
            .args(args)
            .arg("-o")
            .arg(output)
            .args(inputs)
            .output()
            .unwrap()
    }
    /// Compile and link with bald as the driver's `ld`.
    fn build(&self, out: &str, driver: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
        self.build_with(Some(&self.bdir), out, driver, args, inputs)
    }

    /// The same, with GNU ld: the comparison baseline.
    fn build_gnu(&self, out: &str, driver: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
        self.build_with(None, out, driver, args, inputs)
    }

    fn build_with(&self, bdir: Option<&Path>, out: &str, driver: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
        let exe = self.t.path(out);
        let mut command = Command::new(driver);
        if let Some(bdir) = bdir {
            command.arg(format!("-B{}", bdir.display()));
        }
        let output = command
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .args(inputs)
            .args(args)
            .arg(format!("-L{}", self.t.dir.path().display()))
            .arg("-o")
            .arg(&exe)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{driver} {args:?} -> {out} failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        exe
    }

    fn run(&self, exe: &Path) -> (Option<i32>, String) {
        let mut command = Command::new(self.qemu);
        if self.power10 {
            command.args(["-cpu", "power10"]);
        }
        let output =
            command.arg("-L").arg(&self.sysroot).env("LD_LIBRARY_PATH", self.t.dir.path()).arg(exe).output().unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr),
        )
    }

    fn expect(&self, exe: &Path, want: &str) {
        let (code, out) = self.run(exe);
        assert_eq!((code, out.trim()), (Some(0), want), "{} under qemu", exe.display());
    }
}

fn tool(name: &str, args: &[&str], path: &Path) -> String {
    let output = Command::new(name).args(args).arg(path).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// (name, address, size) of every section header.
fn sections(path: &Path) -> Vec<(String, u64, u64)> {
    tool(readelf(), &["-SW"], path)
        .lines()
        .filter_map(|line| {
            let line = line.trim_start();
            let rest = line.strip_prefix('[')?.split_once(']')?.1;
            let fields: Vec<&str> = rest.split_whitespace().collect();
            let addr = u64::from_str_radix(fields.get(2)?, 16).ok()?;
            let size = u64::from_str_radix(fields.get(4)?, 16).ok()?;
            Some((fields.first()?.to_string(), addr, size))
        })
        .collect()
}

fn section(path: &Path, name: &str) -> Option<(u64, u64)> {
    sections(path).into_iter().find(|(n, _, _)| n == name).map(|(_, addr, size)| (addr, size))
}

/// The `readelf -S` flag letters of section `name`.
fn section_flags(path: &Path, name: &str) -> Option<String> {
    tool(readelf(), &["-SW"], path).lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix('[')?.split_once(']')?.1;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        (fields.first() == Some(&name)).then(|| fields.get(6).map(|f| f.to_string()))?
    })
}

fn dynamic_tag(path: &Path, tag: &str) -> Option<u64> {
    tool(readelf(), &["-dW"], path).lines().find_map(|line| {
        let rest = line.split_once(&format!("({tag})"))?.1;
        let value = rest.split_whitespace().next()?;
        u64::from_str_radix(value.trim_start_matches("0x"), 16).ok()
    })
}

/// (type, symbol) of every dynamic relocation.
fn dynamic_relocations(path: &Path) -> Vec<(String, String)> {
    tool(readelf(), &["-rW"], path)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let kind = fields.get(2).filter(|k| k.starts_with("R_PPC64_"))?;
            let symbol = fields.get(4).filter(|s| !s.starts_with('+')).map_or("", |s| s.split('@').next().unwrap_or(s));
            Some((kind.to_string(), symbol.to_string()))
        })
        .collect()
}

fn read_u64(path: &Path, addr: u64) -> u64 {
    let bytes = bald_test_support_base::elf_tools::read_at_va(path, addr, 8);
    u64::from_le_bytes(bytes.try_into().unwrap())
}

fn symbol(path: &Path, name: &str) -> Option<u64> {
    tool(readelf(), &["-sW"], path).lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.last() == Some(&name)).then(|| u64::from_str_radix(fields.get(1)?, 16).ok()).flatten()
    })
}

const HELLO: &str = r#"
#include <stdio.h>
#include <string.h>
static int counter = 3;
int global_data[4] = {1, 2, 3, 4};
__thread int tls_var = 40;
static __thread int tls_static = 2;
__attribute__((noinline)) int add(int a, int b) { return a + b + counter; }
int main(int argc, char **argv) {
    char buf[64];
    snprintf(buf, sizeof buf, "%d-%d", add(1, 2), global_data[argc]);
    tls_var += tls_static;
    printf("hello %s %zu tls=%d\n", buf, strlen(buf), tls_var);
    return tls_var == 42 ? 0 : 1;
}
"#;
const HELLO_OUT: &str = "hello 6-2 3 tls=42";

/// A static glibc program: every call local, every thread-local at a
/// link-time TP offset, libc's own IFUNCs bound by its startup code through
/// `.rela.iplt`. And the ABI's fixed points: ELFv2 in e_flags, `.got[0]`
/// holding the GNU linker's 256-byte-rounded TOC anchor. GOT and TOC
/// entries in this small static fixture remain within signed 16-bit reach.
#[test]
fn static_glibc_program_runs_and_keeps_the_toc_conventions() {
    let Some(p) = setup() else { return };
    let src = p.write("hello.c", HELLO);
    let exe = p.build("hello_static", GCC, &["-O2", "-static"], &[&src]);
    p.expect(&exe, HELLO_OUT);

    assert!(tool(readelf(), &["-h"], &exe).contains("abiv2"), "e_flags must say ELFv2");
    let (got, _) = section(&exe, ".got").expect(".got");
    let toc = symbol(&exe, ".TOC.").expect(".TOC. in the symbol table");
    let tables: Vec<_> = sections(&exe).into_iter().filter(|(n, _, _)| n == ".got" || n == ".toc").collect();
    let first = tables.iter().map(|(_, addr, _)| *addr).min().unwrap();
    assert_eq!(toc, (first & !255) + 0x8000, ".TOC. uses GNU's rounded GOT/TOC anchor");
    assert_eq!(read_u64(&exe, got), toc, ".got[0] holds the TOC pointer");
    for (name, addr, size) in tables {
        assert!(addr >= toc - 0x8000 && addr + size <= toc + 0x8000, "{name} is outside this fixture's TOC window");
    }
    // `main` keeps its local-entry offset for debuggers and later links.
    assert!(
        tool(readelf(), &["-sW"], &exe).lines().any(|line| line.ends_with(" main") && line.contains("localentry")),
        "main's st_other local entry was dropped"
    );
}

/// Dynamic executables, position-independent and not, bound eagerly and
/// lazily: every call into libc goes through a PLT stub that saves r2, and
/// lazy binding goes through the glink stubs the loader finds through
/// DT_PPC64_GLINK, 32 bytes before the first.
#[test]
fn dynamic_executables_run_eagerly_and_lazily_bound() {
    let Some(p) = setup() else { return };
    let src = p.write("hello.c", HELLO);
    for (out, flags) in [
        ("hello_pie", &["-O2", "-pie"][..]),
        ("hello_nopie", &["-O2", "-no-pie"][..]),
        ("hello_lazy", &["-O2", "-Wl,-z,lazy"][..]),
        ("hello_now", &["-O2", "-Wl,-z,now"][..]),
    ] {
        let exe = p.build(out, GCC, flags, &[&src]);
        p.expect(&exe, HELLO_OUT);
        // GNU ld's names: the stubs are `.glink`, the slots `.plt`.
        let (plt, _) = section(&exe, ".glink").expect(".glink");
        let flags = section_flags(&exe, ".plt").expect(".plt");
        assert_eq!(flags, "WA", "{out}: .plt holds the slots");
        assert_eq!(dynamic_tag(&exe, "PPC64_GLINK"), Some(plt + 28), "{out}: DT_PPC64_GLINK");
        assert_eq!(dynamic_tag(&exe, "PPC64_OPT"), Some(0), "{out}");
        let relocations = dynamic_relocations(&exe);
        assert!(
            relocations.iter().any(|(k, s)| k == "R_PPC64_JMP_SLOT" && matches!(s.as_str(), "printf" | "__printf_chk")),
            "{out}: {relocations:?}"
        );
        // A PLT stub is never an import's address: none is canonical.
        assert!(
            !tool(readelf(), &["--dyn-syms", "-W"], &exe).lines().any(|line| line.contains(" UND ")
                && line.split_whitespace().nth(1).is_some_and(|v| v != "0000000000000000")),
            "{out}: an import was given its PLT stub's address"
        );
    }
}

const TLS_LIB: &str = r"
__thread int lib_tls = 100;
static __thread int lib_local_tls = 5;
__thread int lib_bss_tls;
int lib_counter = 7;
int lib_get(void) { return lib_tls + lib_local_tls + lib_bss_tls; }
int *lib_addr(void) { return &lib_local_tls; }
void lib_bump(void) { lib_tls++; lib_local_tls++; lib_bss_tls += 2; }
int lib_call(int (*f)(int), int x) { return f(x) + lib_counter; }
";

const TLS_MAIN: &str = r#"
#include <stdio.h>
#include <pthread.h>
extern __thread int lib_tls;
extern __thread int lib_bss_tls;
extern int lib_counter;
int lib_get(void);
int *lib_addr(void);
void lib_bump(void);
int lib_call(int (*f)(int), int x);
__thread int exe_tls = 11;
static __thread int exe_static_tls = 22;
__thread int exe_bss_tls;
static int twice(int x) { return 2 * x; }
static void *thread(void *arg) {
    (void)arg;
    lib_bump();
    exe_tls += 1000;
    return (void *)(long)(lib_get() + exe_tls);
}
int main(void) {
    int ok = 1;
    lib_bump();
    exe_bss_tls = 3;
    exe_static_tls += exe_bss_tls;
    ok &= lib_tls == 101;
    ok &= lib_bss_tls == 2;
    ok &= lib_get() == 101 + 6 + 2;
    ok &= *lib_addr() == 6;
    ok &= exe_tls == 11 && exe_static_tls == 25;
    ok &= lib_call(twice, 4) == 8 + lib_counter;
    pthread_t t;
    void *ret;
    pthread_create(&t, 0, thread, 0);
    pthread_join(t, &ret);
    ok &= (long)ret == (101 + 6 + 2) + 1011;
    ok &= exe_tls == 11 && lib_tls == 101;
    printf("tls %s %d %ld\n", ok ? "ok" : "BAD", lib_get(), (long)ret);
    return ok ? 0 : 1;
}
"#;
const TLS_OUT: &str = "tls ok 109 1120";

/// Every TLS model, in both places it can be. The library keeps its
/// general- and local-dynamic sequences (DTPMOD64/DTPREL64 for the loader to
/// fill); an executable built from `-fPIC` objects rewrites the same
/// sequences — to initial-exec for the library's variables, to local-exec
/// for its own — and a static link rewrites all of them to local-exec, so no
/// `__tls_get_addr` call survives at all.
#[test]
fn tls_models_run_in_libraries_and_are_rewritten_in_executables() {
    let Some(p) = setup() else { return };
    let lib_src = p.write("tlslib.c", TLS_LIB);
    let main_src = p.write("tlsmain.c", TLS_MAIN);
    let lib = p.build("libtls.so", GCC, &["-O2", "-fPIC", "-shared"], &[&lib_src]);
    let lib_relocations = dynamic_relocations(&lib);
    for kind in ["R_PPC64_DTPMOD64", "R_PPC64_DTPREL64"] {
        assert!(
            lib_relocations.iter().any(|(k, _)| k == kind),
            "the library's general-dynamic slots need {kind}: {lib_relocations:?}"
        );
    }

    for (out, flags) in [
        ("tls_pie", &["-O2", "-ltls", "-lpthread"][..]),
        ("tls_pic", &["-O2", "-fPIC", "-ltls", "-lpthread"][..]),
        ("tls_nopie_lazy", &["-O2", "-no-pie", "-Wl,-z,lazy", "-ltls", "-lpthread"][..]),
    ] {
        let exe = p.build(out, GCC, flags, &[&main_src]);
        p.expect(&exe, TLS_OUT);
        // The imported variables are reached through initial-exec slots.
        assert!(dynamic_relocations(&exe).iter().any(|(k, s)| k == "R_PPC64_TPREL64" && s == "lib_tls"), "{out}");
    }

    let exe = p.build("tls_static", GCC, &["-O2", "-fPIC", "-static", "-lpthread"], &[&main_src, &lib_src]);
    p.expect(&exe, TLS_OUT);
    let disassembly = tool("powerpc64le-linux-gnu-objdump", &["-d"], &exe);
    for function in ["<lib_get>:", "<lib_bump>:", "<thread>:"] {
        let body: String = disassembly
            .split(function)
            .nth(1)
            .and_then(|rest| rest.split("\n\n").next())
            .unwrap_or_default()
            .to_string();
        assert!(!body.is_empty(), "{function} not found");
        assert!(!body.contains("__tls_get_addr"), "{function} still calls __tls_get_addr after relaxation:\n{body}");
        assert!(body.contains("r13"), "{function} reaches no thread-local from r13:\n{body}");
    }
}

/// General- and local-dynamic calls through an inline PLT (`-fno-plt`,
/// `-mlongcall`) carry their marker on every instruction of the sequence.
/// As in GNU ld, the `addis`/`ld`/`mtctr` (or Power10 `pld`/`mtctr`) become
/// nops and only the `bctrl` takes the call's rewrite.
#[test]
fn tls_calls_through_an_inline_plt_are_rewritten_in_executables() {
    let Some(p) = setup() else { return };
    let tls = p.write(
        "tlsplt.c",
        "__thread int gd_v = 7;\nstatic __thread int ld_v = 3;\n\
         int get_gd(void) { return gd_v; }\nint get_ld(void) { return ld_v++; }\n",
    );
    let main = p.write(
        "tlspltmain.c",
        "#include <stdio.h>\nint get_gd(void); int get_ld(void);\n\
         int main(void) { int a = get_gd(); int b = get_ld(); int c = get_ld();\n\
         printf(\"%d %d %d\\n\", a, b, c); return 0; }\n",
    );
    let main = p.object(&main, &[]);
    let mut models = vec![("toc", &["-fPIC", "-fno-plt"][..])];
    if p.power10 {
        models.push(("p10", &["-fPIC", "-fno-plt", "-mcpu=power10"][..]));
    }
    for (model, flags) in models {
        let src = p.write(&format!("tlsplt_{model}.c"), &std::fs::read_to_string(&tls).unwrap());
        let obj = p.object(&src, flags);
        let relocations = tool("powerpc64le-linux-gnu-objdump", &["-r"], &obj);
        assert!(relocations.contains("R_PPC64_PLTCALL"), "{relocations}");
        for link in ["-static", "-pie"] {
            let exe = p.build(&format!("tlsplt_{model}{link}"), GCC, &[link], &[&main, &obj]);
            p.expect(&exe, "7 3 4");
        }
    }
}

/// Code placed by `--section-start` below the image: its LOAD comes first
/// in the table, in ascending address order, and carries the headers, as in
/// GNU ld, where it once followed the others and glibc's loader asserted.
/// Calls between it and the text cross 256 MiB through thunks.
#[test]
fn code_placed_below_the_image_loads_in_address_order() {
    let Some(p) = setup() else { return };
    let main = p.write(
        "below.c",
        "#include <stdio.h>\nint far_fn(int); int far_static_caller(int);\n\
         int main(void) { printf(\"%d %d\\n\", far_fn(3), far_static_caller(4)); return 0; }\n\
         int near_fn(int x) { return x + 100; }\n",
    );
    let far = p.write(
        "below_far.s",
        "\t.abiversion 2\n\t.section .farcode,\"ax\",@progbits\n\
         \t.globl far_fn\n\t.type far_fn,@function\nfar_fn:\n\taddi 3,3,5\n\tblr\n\
         \t.globl far_static_caller\n\t.type far_static_caller,@function\n\
         far_static_caller:\n\tmflr 0\n\tstd 0,16(1)\n\tstdu 1,-32(1)\n\tbl near_fn\n\tnop\n\
         \taddi 1,1,32\n\tld 0,16(1)\n\tmtlr 0\n\taddi 3,3,200\n\tblr\n",
    );
    let main = p.object(&main, &[]);
    let far = p.object(&far, &[]);
    for link in ["-no-pie", "-static"] {
        let exe =
            p.build(&format!("below{link}"), GCC, &[link, "-Wl,--section-start=.farcode=0x2000000"], &[&main, &far]);
        p.expect(&exe, "8 304");
        let headers = tool("powerpc64le-linux-gnu-readelf", &["-lW"], &exe);
        let loads: Vec<(u64, u64)> = headers
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
                (f.first() == Some(&"LOAD")).then(|| (hex(f[1]), hex(f[2])))
            })
            .collect();
        assert!(loads.is_sorted_by_key(|&(_, vaddr)| vaddr), "{headers}");
        assert_eq!(loads[0], (0, 0x1ff_0000), "{headers}");
    }
}

/// An unwind table more than 2 GiB from the code it describes: the
/// refusal is a range error naming the file, `.eh_frame` and the offset,
/// as GNU ld's "relocation truncated to fit" does, not an internal one.
#[test]
fn eh_frame_out_of_reach_is_a_range_error() {
    let Some(p) = setup() else { return };
    let src = p.write(
        "ehfar.c",
        "__attribute__((section(\".farcode\"), noinline)) int far_fn(int x) { return x + 5; }\n\
         int main(void) { return far_fn(1); }\n",
    );
    let obj = p.object(&src, &["-fasynchronous-unwind-tables"]);
    let out = Command::new(GCC)
        .arg(format!("-B{}", p.bdir.display()))
        .args(["-static", "-Wl,--section-start=.farcode=0x300000000", "-o"])
        .arg(p.t.path("ehfar"))
        .arg(&obj)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        stderr.contains("error[malformed-input]")
            && stderr.contains("ehfar.o:(.eh_frame+0x1c): R_PPC64_REL32 against `.farcode` is out of range"),
        "{stderr}"
    );
}

const IFUNC: &str = include_str!("../fixtures/glibc/ifunc.c");

/// IFUNCs: called directly, through a data pointer and through a local
/// pointer, in every kind of executable. glibc's ppc64 loader binds JMPREL
/// lazily by index without reading it, so dynamic links must keep their
/// IRELATIVE records in .rela.dyn — in JMPREL a lazily bound program would
/// call the resolver instead of the function it picks.
#[test]
fn ifuncs_resolve_in_static_pie_and_lazy_executables() {
    let Some(p) = setup() else { return };
    let src = p.write("ifunc.c", IFUNC);
    for (out, flags) in [
        ("ifunc_static", &["-O2", "-static"][..]),
        ("ifunc_pie", &["-O2", "-pie"][..]),
        ("ifunc_nopie_lazy", &["-O2", "-no-pie", "-Wl,-z,lazy"][..]),
    ] {
        let exe = p.build(out, GCC, flags, &[&src]);
        p.expect(&exe, "ifunc 41 41 41 1");
    }
}

/// GCC's `-Os` prologues call `_savegpr0_N` and branch to `_restgpr0_N`,
/// routines the linker has to provide. They cost a link nothing unless it
/// names them.
#[test]
fn register_save_and_restore_routines_are_provided_on_demand() {
    let Some(p) = setup() else { return };
    let src = p.write(
        "savres.c",
        concat!(
            r#"
#include <stdio.h>
extern void maybe_missing(void) __attribute__((weak));
"#,
            include_str!("../fixtures/glibc/ppc64_churn.c"),
            r#"
int main(void) {
    long v[4] = {1, 2, 3, 4};
    if (maybe_missing)
        maybe_missing();
    printf("savres %ld\n", churn(v, 4));
    return 0;
}
"#
        ),
    );
    for (out, flags) in [
        ("savres", &["-Os", "-Wno-format-zero-length"][..]),
        ("savres_static", &["-Os", "-static", "-Wno-format-zero-length"][..]),
    ] {
        let exe = p.build(out, GCC, flags, &[&src]);
        p.expect(&exe, "savres -61238");
        assert!(symbol(&exe, "_savegpr0_21").is_some(), "{out}");
    }
    let hello = p.write("hello.c", HELLO);
    let exe = p.build("hello", GCC, &["-O2"], &[&hello]);
    assert!(
        !tool(readelf(), &["-sW"], &exe).contains("_savegpr0_"),
        "a link that names no save/restore routine carries them anyway"
    );
}

/// A relocatable link keeps every ppc64 relocation, the TLS markers
/// included, and the ELFv2 flag; its output links and runs with both bald
/// and GNU ld.
#[test]
fn relocatable_output_links_again_with_bald_and_gnu_ld() {
    let Some(p) = setup() else { return };
    let lib_src = p.write("tlslib.c", TLS_LIB);
    let main_src = p.write("tlsmain.c", TLS_MAIN);
    let a = p.object(&main_src, &["-fPIC"]);
    let b = p.object(&lib_src, &["-fPIC"]);
    let combined = p.t.path("combined.o");
    let output = p.bald(&["-r"], &combined, &[&a, &b]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(tool(readelf(), &["-h"], &combined).contains("abiv2"));
    let relocations = tool(readelf(), &["-rW"], &combined);
    for kind in ["R_PPC64_TLSGD", "R_PPC64_TLSLD", "R_PPC64_REL16_HA"] {
        assert!(relocations.contains(kind), "-r dropped {kind}");
    }
    let exe = p.build("from_r", GCC, &["-lpthread"], &[&combined]);
    p.expect(&exe, TLS_OUT);
    let exe = p.build_gnu("from_r_ld", GCC, &["-lpthread"], &[&combined]);
    p.expect(&exe, TLS_OUT);
}

/// Garbage collection and identical code folding over a C++ program whose
/// exceptions must still unwind through the folded image.
#[test]
fn gc_sections_and_icf_keep_exceptions_working() {
    let Some(p) = setup() else { return };
    let src = p.write("exc.cpp", bald_test_support_dynamic::elf_cross_dynamic::EXC_CPP);
    for (out, flags) in [
        ("exc_gc", &["-O2", "-ffunction-sections", "-Wl,--gc-sections"][..]),
        (
            "exc_gc_icf_static",
            &["-O2", "-static", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections", "-Wl,--icf=all"][..],
        ),
    ] {
        let exe = p.build(out, GXX, flags, &[&src]);
        p.expect(&exe, "score=3");
    }
}

#[test]
fn cxx_exceptions_run_under_qemu() {
    let Some(p) = setup() else { return };
    cross_cxx_exceptions(PREFIX, p.qemu, p.sysroot.to_str().unwrap());
}

#[test]
fn cxx_dso_polymorphism_and_exceptions_across_a_library() {
    let Some(p) = setup() else { return };
    cross_dso_polymorphism(PREFIX, p.qemu, p.sysroot.to_str().unwrap());
}

/// A library's call to its own exported function stays interposable: it
/// goes through the PLT, and LD_PRELOAD can redirect it.
#[test]
fn intra_library_calls_stay_interposable() {
    let Some(p) = setup() else { return };
    interpose_intra_dso_call(PREFIX, p.qemu, p.sysroot.to_str().unwrap());
}

/// A non-PIE program, lazily bound, reading a library's data through a copy
/// relocation.
#[test]
fn non_pie_lazy_binding_and_copy_relocation() {
    let Some(p) = setup() else { return };
    nopie_dynamic_lazy_binding(PREFIX, p.qemu, p.sysroot.to_str().unwrap());
}

/// The loader-facing tables match GNU ld's for the same inputs: the same
/// symbolic dynamic relocations, by type and symbol. The known differences
/// are GNU ld's: it keeps dynamic relocations for weak undefined
/// `__gmon_start__`/`_ITM_*`, and calls `__tls_get_addr_opt`, a TLS
/// optimization bald does not make (and says so with DT_PPC64_OPT = 0).
#[test]
fn dynamic_relocations_match_gnu_ld() {
    let Some(p) = setup() else { return };
    let lib_src = p.write("tlslib.c", TLS_LIB);
    let main_src = p.write("tlsmain.c", TLS_MAIN);
    let exc = p.write("exc.cpp", bald_test_support_dynamic::elf_cross_dynamic::EXC_CPP);
    let symbolic = |path: &Path| -> Vec<(String, String)> {
        let mut relocations: Vec<(String, String)> = dynamic_relocations(path)
            .into_iter()
            .filter(|(kind, symbol)| {
                kind != "R_PPC64_RELATIVE"
                    && !symbol.is_empty()
                    && !symbol.starts_with("__gmon_start__")
                    && !symbol.starts_with("_ITM_")
                    && !symbol.starts_with("__tls_get_addr")
            })
            .collect();
        relocations.sort();
        relocations.dedup();
        relocations
    };
    let pairs = [
        (
            p.build("libtls.so", GCC, &["-O2", "-fPIC", "-shared"], &[&lib_src]),
            p.build_gnu("libtls_ld.so", GCC, &["-O2", "-fPIC", "-shared"], &[&lib_src]),
        ),
        (
            p.build("tls_pic", GCC, &["-O2", "-fPIC", "-ltls"], &[&main_src]),
            p.build_gnu("tls_pic_ld", GCC, &["-O2", "-fPIC", "-ltls"], &[&main_src]),
        ),
        (p.build("exc", GXX, &["-O2"], &[&exc]), p.build_gnu("exc_ld", GXX, &["-O2"], &[&exc])),
    ];
    for (bald, gnu) in pairs {
        assert_eq!(symbolic(&bald), symbolic(&gnu), "{} differs from GNU ld's link", bald.display());
    }
}

/// GNU ld preserves an input's ELFv1 ABI flag in a relocatable output,
/// including a little-endian object; the LLD frontend requires ELFv2.
#[test]
fn elfv1_flags_follow_the_frontend_policy() {
    let Some(p) = setup() else { return };
    let src = p.write("v1.c", "int f(void) { return 1; }\n");
    let obj = p.object(&src, &[]);
    let mut bytes = std::fs::read(&obj).unwrap();
    // e_flags sits at 48 in a 64-bit header; 1 says ELFv1.
    bytes[48..52].copy_from_slice(&1u32.to_le_bytes());
    std::fs::write(&obj, bytes).unwrap();
    let gnu = p.bald(&["-r"], &p.t.path("gnu.o"), &[&obj]);
    assert!(gnu.status.success(), "{}", String::from_utf8_lossy(&gnu.stderr));
    let bytes = std::fs::read(p.t.path("gnu.o")).unwrap();
    assert_eq!(u32::from_le_bytes(bytes[48..52].try_into().unwrap()) & 3, 1);
    let output = p.bald_as("lld", &["-r"], &p.t.path("out.o"), &[&obj]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("ELFv1"), "{}", String::from_utf8_lossy(&output.stderr));
}

/// Power10 code (`-mcpu=power10`) keeps no TOC pointer: its calls are
/// `R_PPC64_REL24_NOTOC` with no `nop` to restore r2, and it reaches data
/// and thread-locals PC-relatively. Calls to imports take the PLT stubs'
/// PC-relative twins; calls into the TOC code of a static libc take a thunk
/// that enters the callee's global entry with r12 set; and the pcrel TLS
/// sequences are rewritten like the TOC ones.
#[test]
fn power10_programs_run_static_and_dynamic() {
    let Some(p) = setup() else { return };
    if !p.power10 {
        eprintln!("skipping: {} has no Power10 model", p.qemu);
        return;
    }
    let hello = p.write("hello.c", HELLO);
    let lib_src = p.write("tlslib.c", TLS_LIB);
    let main_src = p.write("tlsmain.c", TLS_MAIN);
    let ifunc = p.write("ifunc.c", IFUNC);
    let p10 = ["-O2", "-mcpu=power10"];
    let exe = p.build("p10_static", GCC, &[&p10[..], &["-static"]].concat(), &[&hello]);
    p.expect(&exe, HELLO_OUT);
    let exe = p.build("p10_pie", GCC, &p10, &[&hello]);
    p.expect(&exe, HELLO_OUT);
    p.build("libtls.so", GCC, &["-O2", "-fPIC", "-shared"], &[&lib_src]);
    let exe = p.build("p10_tls", GCC, &[&p10[..], &["-ltls", "-lpthread"]].concat(), &[&main_src]);
    p.expect(&exe, TLS_OUT);
    let exe = p.build(
        "p10_tls_static",
        GCC,
        &[&p10[..], &["-fPIC", "-static", "-lpthread"]].concat(),
        &[&main_src, &lib_src],
    );
    p.expect(&exe, TLS_OUT);
    for (out, flags) in [("p10_ifunc", &[][..]), ("p10_ifunc_static", &["-static"][..])] {
        let exe = p.build(out, GCC, &[&p10[..], flags].concat(), &[&ifunc]);
        p.expect(&exe, "ifunc 41 41 41 1");
    }
}

/// Power10 and TOC code in one program, calling each other directly: the
/// Power10 function (local entry 1) may clobber r2, so TOC code reaches it
/// through a thunk that saves r2 first; the Power10 function reaches the
/// TOC one through a thunk that sets r12 for its global entry.
#[test]
fn power10_and_toc_code_interwork() {
    let Some(p) = setup() else { return };
    if !p.power10 {
        eprintln!("skipping: {} has no Power10 model", p.qemu);
        return;
    }
    let compile = |name: &str, source: &str, flags: &[&str]| p.object(&p.write(name, source), flags);
    let p10 = compile(
        "p10part.c",
        r#"
#include <stdio.h>
#include <string.h>
extern int toc_counter;
int toc_side(int x);
static char buffer[64];
int p10_side(int x) {
    snprintf(buffer, sizeof buffer, "p10:%d", x);
    return (int)strlen(buffer) + toc_side(x) + toc_counter;
}
"#,
        &["-mcpu=power10"],
    );
    let toc = compile(
        "tocpart.c",
        r#"
#include <stdio.h>
int toc_counter = 100;
int p10_side(int x);
__attribute__((noinline)) int toc_side(int x) { return x * 2 + toc_counter; }
int main(void) {
    int r = p10_side(5);
    printf("mixed %d\n", r);
    return r == 5 + 110 + 100 ? 0 : 1;
}
"#,
        &[],
    );
    for (out, flags) in [("mixed", &[][..]), ("mixed_static", &["-static"][..])] {
        let exe = p.build(out, GCC, flags, &[&toc, &p10]);
        p.expect(&exe, "mixed 215");
    }
}

/// Power10 code in a shared library calls the library's own TOC export
/// through the PLT, with no TOC pointer in r2. glibc binds a call within one
/// module to the callee's local entry, which skips setting r2 up, unless
/// `DT_PPC64_OPT` says the image has more than one TOC: GNU ld says so for
/// any image with a Power10 PLT call, and so must bald, or the call crashes
/// under lazy binding and computes garbage under eager binding.
#[test]
fn power10_calls_through_the_plt_bind_to_the_global_entry() {
    let Some(p) = setup() else { return };
    if !p.power10 {
        eprintln!("skipping: {} has no Power10 model", p.qemu);
        return;
    }
    let compile =
        |name: &str, source: &str, flags: &[&str]| p.object(&p.write(name, source), &[&["-fPIC"], flags].concat());
    let p10 = compile(
        "mt_p10.c",
        "int toc_export(int);\nint p10_entry(int x) { return toc_export(x) + 1; }\n",
        &["-mcpu=power10"],
    );
    let toc = compile(
        "mt_toc.c",
        "int counter = 40;\n\
         __attribute__((noinline)) int toc_export(int x) { return x + counter; }\n",
        &[],
    );
    let main = p.write(
        "mt_main.c",
        "#include <stdio.h>\nint p10_entry(int);\n\
         int main(void) { int r = p10_entry(1); printf(\"library %d\\n\", r); \
         return r == 42 ? 0 : 1; }\n",
    );
    for bind in ["-Wl,-z,lazy", "-Wl,-z,now"] {
        let lib = p.build("libmt.so", GCC, &["-shared", bind], &[&p10, &toc]);
        assert_eq!(dynamic_tag(&lib, "PPC64_OPT"), Some(2), "{bind}");
        let exe = p.build("mt_exe", GCC, &[bind, "-lmt"], &[&main]);
        p.expect(&exe, "library 42");
    }
    // TOC code alone keeps the tag at zero.
    let lib = p.build("libtoc.so", GCC, &["-shared"], &[&toc]);
    assert_eq!(dynamic_tag(&lib, "PPC64_OPT"), Some(0));
}

/// The same program with 40 MiB of code between the Power10 and the TOC
/// halves, both ways round: the r2-saving thunk's `b` cannot reach, so it
/// takes two slots and reaches through r2, and the Power10 side's thunk
/// reaches with `pla`.
#[test]
fn power10_and_toc_code_interwork_across_forty_megabytes() {
    let Some(p) = setup() else { return };
    if !p.power10 {
        eprintln!("skipping: {} has no Power10 model", p.qemu);
        return;
    }
    let compile = |name: &str, source: &str, flags: &[&str]| p.object(&p.write(name, source), flags);
    let p10 = compile(
        "p10far.c",
        r"
extern int toc_counter;
int toc_side(int x);
int p10_side(int x) { return toc_side(x) + toc_counter + 7; }
",
        &["-mcpu=power10"],
    );
    let toc = compile(
        "tocfar.c",
        r#"
#include <stdio.h>
int toc_counter = 100;
int p10_side(int x);
__attribute__((noinline)) int toc_side(int x) { return x * 2 + toc_counter; }
int main(void) {
    int r = p10_side(5);
    printf("far mixed %d\n", r);
    return r == 10 + 100 + 100 + 7 ? 0 : 1;
}
"#,
        &[],
    );
    let filler = compile("filler.s", "\t.section .text.filler,\"ax\",@progbits\n\t.space 40*1024*1024\n", &[]);
    for (name, order) in [("toc_first", [&toc, &filler, &p10]), ("p10_first", [&p10, &filler, &toc])] {
        for (suffix, flags) in [("", &[][..]), ("_static", &["-static"][..])] {
            let inputs = order.map(|path| path.as_path());
            let exe = p.build(&format!("{name}{suffix}"), GCC, flags, &inputs);
            p.expect(&exe, "far mixed 217");
        }
    }
}

/// Range-extension thunks, with the branch range shrunk to 256 KiB so that
/// ordinary programs need them: TOC long branches in a static C++ program
/// whose exceptions still unwind, and PC-relative ones in Power10 code.
#[test]
fn range_extension_thunks_bridge_far_calls() {
    let Some(mut p) = setup() else { return };
    let exc = p.write("exc.cpp", bald_test_support_dynamic::elf_cross_dynamic::EXC_CPP);
    let hello = p.write("hello.c", HELLO);
    let plain = p.build("exc_near", GXX, &["-O2", "-static"], &[&exc]);
    p.env = vec![("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE", (1 << 18).to_string())];
    let exe = p.build("exc_far", GXX, &["-O2", "-static"], &[&exc]);
    p.expect(&exe, "score=3");
    let text = |path: &Path| section(path, ".text").map(|(_, size)| size);
    assert!(text(&exe) > text(&plain), "a 256 KiB branch range added no thunks to a static C++ program");
    let exe = p.build("hello_far", GCC, &["-O2"], &[&hello]);
    p.expect(&exe, HELLO_OUT);
    if p.power10 {
        let exe = p.build("p10_far", GCC, &["-O2", "-mcpu=power10", "-static"], &[&hello]);
        p.expect(&exe, HELLO_OUT);
    }
}

/// A static PIE relocates itself: the cross glibc here has no static-PIE
/// startup (`rcrt1.o`), so the program does it the way that startup would,
/// from `_DYNAMIC`, then calls through and prints from relocated pointers.
/// And `--emit-relocs` keeps the relocations of a program that still runs.
#[test]
fn static_pie_relocates_itself_and_emit_relocs_keeps_relocations() {
    let Some(p) = setup() else { return };
    let src = p.write("spie.c", SPIE);
    let obj = p.object(&src, &["-fPIE", "-fno-stack-protector", "-nostdlib"]);
    let exe = p.t.path("spie");
    let output = p.bald(&["-static", "-pie", "--no-dynamic-linker"], &exe, &[&obj]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(tool(readelf(), &["-h"], &exe).contains("DYN (Position-Independent"));
    assert!(dynamic_relocations(&exe).iter().filter(|(kind, _)| kind == "R_PPC64_RELATIVE").count() >= 2);
    p.expect(&exe, "static-pie ok");

    let hello = p.write("hello.c", HELLO);
    let exe = p.build("emit", GCC, &["-O2", "-Wl,--emit-relocs"], &[&hello]);
    p.expect(&exe, HELLO_OUT);
    assert!(tool(readelf(), &["-rW"], &exe).contains("R_PPC64_TOC16_HA"));
}

const SPIE: &str = concat!(
    r#"
/* A freestanding static PIE that relocates itself, as glibc's rcrt1.o would. */
"#,
    include_str!("../fixtures/glibc/ppc64_pie_syscalls.inc"),
    r#"

static int answer(void) { return 42; }
static const char message[] = "static-pie ok\n";
/* Data holding addresses: each needs an R_PPC64_RELATIVE at run time. */
int (*const table[])(void) = {answer};
const char *const text = message;

__attribute__((used)) void _start_c(void) {
"#,
    include_str!("../fixtures/glibc/ppc64_pie_body.inc"),
    r#"
}

/* The kernel enters with r12 = the entry address: set r2 from it. */
__asm__(".text\n.globl _start\n.type _start,@function\n_start:\n"
        " addis 2,12,.TOC.-_start@ha\n addi 2,2,.TOC.-_start@l\n"
        " .localentry _start,.-_start\n"
        " li 0,0\n stdu 1,-64(1)\n bl _start_c\n nop\n");
"#
);

/// A PC- or TOC-relative reference or a call bound to an absolute symbol
/// cannot be carried out in a PIE or a shared library (it would land at the
/// load address plus the value): refused, as lld does. A GOT load, a
/// `--defsym` value and a position-dependent executable are fine.
#[test]
fn pc_relative_references_to_absolute_symbols_are_refused_in_pic_output() {
    let Some(p) = setup() else {
        return;
    };
    let assemble = |name: &str, body: &str| {
        let src = p.write(
            &format!("{name}.s"),
            &format!(
                ".abiversion 2\n.text\n.globl f\nf:\n{body}\nblr\n\
                 .globl abs1\n.hidden abs1\nabs1 = 0x5000\n"
            ),
        );
        p.object(&src, &["-mcpu=power10"])
    };
    let out = p.t.path("out");
    for personality in ["gnu", "lld"] {
        for (name, body, rtype) in [
            ("pcrel", "paddi 3, 0, abs1@pcrel, 1", "R_PPC64_PCREL34"),
            ("rel16", "addis 3, 12, abs1-f@ha\naddi 3, 3, abs1-f@l", "R_PPC64_REL16_HA"),
            ("toc", "addis 3, 2, abs1@toc@ha\naddi 3, 3, abs1@toc@l", "R_PPC64_TOC16_HA"),
            ("call", "bl abs1\nnop", "R_PPC64_REL24"),
            ("word", ".reloc ., R_PPC64_REL32, abs1\n.long 0", "R_PPC64_REL32"),
        ] {
            let obj = assemble(name, body);
            for kind in ["-pie", "-shared"] {
                let refused = p.bald_as(personality, &[kind, "-e", "f"], &out, &[&obj]);
                let stderr = String::from_utf8_lossy(&refused.stderr);
                if personality == "gnu" && name == "toc" {
                    assert!(refused.status.success(), "{name} {kind}: {stderr}");
                    continue;
                }
                assert!(
                    !refused.status.success()
                        && stderr.contains(&format!("{rtype} cannot refer to absolute symbol `abs1`")),
                    "{name} {kind}: {stderr}"
                );
            }
            let fixed = p.bald_as(personality, &["-e", "f"], &out, &[&obj]);
            assert!(fixed.status.success(), "{}", String::from_utf8_lossy(&fixed.stderr));
        }
        let got = assemble("got", "pld 3, abs1@got@pcrel(0), 1");
        let src = p.write("defsym.s", ".abiversion 2\n.text\n.globl f\nf:\npaddi 3, 0, dabs@pcrel, 1\nblr\n");
        let defsym = p.object(&src, &["-mcpu=power10"]);
        for (args, obj) in [(&["-pie"][..], &got), (&["-pie", "--defsym=dabs=0x5000"], &defsym)] {
            let linked = p.bald_as(personality, &[&["-e", "f"][..], args].concat(), &out, &[obj]);
            assert!(linked.status.success(), "{}", String::from_utf8_lossy(&linked.stderr));
        }
    }
}

/// In a shared library a PC- or TOC-relative reference cannot reach a symbol
/// the loader may bind elsewhere: refused, as lld does. Calls through the
/// PLT, -Bsymbolic, protected and hidden symbols, and executables keep
/// linking.
#[test]
fn pc_relative_references_to_preemptible_symbols_are_refused_in_shared_libraries() {
    let Some(p) = setup() else {
        return;
    };
    let assemble = |src: &Path| p.object(src, &["-mcpu=power10"]);
    let target = Target { header: ".abiversion 2", ret: "blr", call: "bl fn\nnop", assemble: &assemble };
    check_preemptible_references(
        p.t.dir.path(),
        &target,
        &[
            Reference { name: "pcrel", body: "paddi 3, 0, SYM@pcrel, 1", rtype: "R_PPC64_PCREL34" },
            Reference { name: "rel16", body: "addis 3, 12, SYM-f@ha\naddi 3, 3, SYM-f@l", rtype: "R_PPC64_REL16_HA" },
            Reference { name: "toc", body: "addis 3, 2, SYM@toc@ha\naddi 3, 3, SYM@toc@l", rtype: "R_PPC64_TOC16_HA" },
            Reference { name: "word", body: ".long SYM - .", rtype: "R_PPC64_REL32" },
        ],
    );
}

/// Link `body` as function `f` with bald, expecting it refused with a
/// message naming `want`, or linked when `want` is empty.
fn link_f(p: &Ppc, name: &str, body: &str, args: &[&str], want: &str) {
    let src =
        p.write(&format!("{name}.s"), &format!(".abiversion 2\n.text\n.globl f\n.type f,@function\nf:\nblr\n{body}\n"));
    let obj = p.object(&src, &["-mcpu=power10"]);
    let out = p.t.path(&format!("{name}.out"));
    let output = p.bald(&[&["-e", "f"][..], args].concat(), &out, &[&obj]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if want.is_empty() {
        assert!(output.status.success(), "{name}: {stderr}");
    } else {
        assert!(!output.status.success() && stderr.contains(want), "{name} {args:?}: want `{want}`: {stderr}");
    }
}

/// An `@ha` or `@h` half reaches a signed 32-bit value, a 16-bit field
/// a signed 16-bit one (an address one may be unsigned too), and a
/// small-model TOC-relative access 32 KiB either side of the TOC pointer:
/// outside that, refused as GNU ld and lld refuse it, rather than
/// truncated into a program that crashes. The `_HIGH` forms, which name
/// bits of a 64-bit value, never overflow.
#[test]
fn relocation_fields_that_overflow_are_refused() {
    let Some(p) = setup() else { return };
    let big = "--defsym=big=0x123456789";
    for (name, body, args, want) in [
        ("ha", "lis 3, big@ha", &[big][..], "R_PPC64_ADDR16_HA"),
        ("hi", "lis 3, big@h", &[big], "R_PPC64_ADDR16_HI"),
        ("high", "lis 3, big@high\nlis 3, big@higha", &[big], ""),
        ("ha_top", "lis 3, big@ha", &["--defsym=big=0x7fff7fff"], ""),
        ("ha_carry", "lis 3, big@ha", &["--defsym=big=0x7fff8000"], "R_PPC64_ADDR16_HA"),
        (
            "tprel",
            "addis 3, 13, t@tprel@ha\n\
             .section .tbss,\"awT\",@nobits\n.space 0x90000000\nt: .space 8",
            &[],
            "R_PPC64_TPREL16_HA",
        ),
        (
            "toc",
            "addis 9, 2, far@toc@ha\nld 3, far@toc@l(9)\n\
             .section .fardata,\"aw\"\nfar: .quad 42",
            &["--section-start=.fardata=0x200000000"],
            "R_PPC64_TOC16_HA",
        ),
        ("short", ".data\n.short big", &["--defsym=big=0xffff"], ""),
        ("short_neg", ".data\n.short big", &["--defsym=big=-0x8000"], ""),
        ("short_over", ".data\n.short big", &["--defsym=big=0x10000"], "R_PPC64_ADDR16"),
    ] {
        link_f(&p, name, body, args, want);
    }
    // Small-model TLS: more GOT slots than a 16-bit offset from r2 reaches.
    let many = |name: &str, insn: &str, count: usize, want: &str| {
        let mut body = String::new();
        for i in 0..count {
            body += &format!("{}\n", insn.replace("SYM", &format!("t{i}")));
        }
        body += ".section .tbss,\"awT\",@nobits\n";
        for i in 0..count {
            body += &format!("t{i}: .space 8\n");
        }
        link_f(&p, name, &body, &["-shared"], want);
    };
    many("gd_small", "addi 3, 2, SYM@got@tlsgd", 4000, "");
    let toc = "the TOC is too large for -mcmodel=small code";
    many("gd_over", "addi 3, 2, SYM@got@tlsgd", 4200, toc);
    many("ie_over", "ld 3, SYM@got@tprel(2)", 8300, toc);
}

/// A call through a PLT stub, which saves r2, must leave the `nop` after it
/// for the `ld r2, 24(r1)` that restores it: without one the caller runs on
/// with the callee's TOC pointer. GNU ld also refuses a tail call without
/// the nop; lld accepts these omitted-nop forms. A recursive call in the
/// file that defines its callee needs none (older GCCs emit those).
#[test]
fn calls_through_stubs_need_their_nop() {
    let Some(p) = setup() else { return };
    let want = "lacks a `nop` after it";
    for (name, body, want) in [
        ("nop", "bl ext\nnop", ""),
        ("no_nop", "bl ext\nmr 0, 0", want),
        ("last", "bl ext", want),
        ("tail", "b ext", want),
        ("self", "bl f\nmr 0, 0", ""),
    ] {
        link_f(&p, name, body, &["-shared"], want);
    }
}

/// A TP- or DTP-relative offset to a variable in a shared library's TLS
/// block is not a link-time constant: refused instead of written as an
/// offset into the executable's own block. GNU ld refuses DTPREL and the
/// 34-bit TPREL form; lld refuses TPREL but accepts these DTPREL forms.
#[test]
fn tls_offsets_to_a_shared_library_variable_are_refused() {
    let Some(p) = setup() else { return };
    let lib = p.write(
        "tlslib.s",
        ".abiversion 2\n.section .tdata,\"awT\",@progbits\n.globl v\n.type v,@object\n\
         .size v,8\nv: .quad 1\n",
    );
    let lib = p.object(&lib, &[]);
    let so = p.t.path("libtv.so");
    let output = p.bald(&["-shared"], &so, &[&lib]);
    assert!(output.status.success());
    let so = so.to_str().unwrap();
    for (name, body, rtype) in [
        ("le", "addis 3, 13, v@tprel@ha", "R_PPC64_TPREL16_HA"),
        ("le34", "paddi 3, 13, v@tprel, 0", "R_PPC64_TPREL34"),
        ("ld", "addis 3, 3, v@dtprel@ha", "R_PPC64_DTPREL16_HA"),
        ("ld34", "paddi 3, 3, v@dtprel, 0", "R_PPC64_DTPREL34"),
    ] {
        let want = if name.starts_with("le") {
            format!("{rtype} cannot be used against symbol 'v', which a shared library defines; recompile with -fPIC")
        } else {
            format!(
                "{rtype} against `v`, which a shared library defines, cannot be resolved at link time; recompile with -fPIC"
            )
        };
        link_f(&p, name, body, &[so], &want);
    }
    link_f(&p, "ie", "ld 3, v@got@tprel(2)\nadd 3, 3, v@tls", &[so], "");
}

/// A thunk to a callee 8 GiB away, beyond the reach of an `addis`/`addi`
/// pair from r2, builds the whole 64-bit offset from the TOC pointer (GNU
/// ld and lld load it from `.branch_lt`), saving r2 first for a callee that
/// may clobber it. Beyond a Power10 `pla`'s signed 34-bit reach, a full
/// 64-bit PC-relative thunk still runs; lld refuses that extended thunk.
/// A direct PCREL34 relocation retains its exact signed 34-bit limits.
#[test]
fn thunks_reach_callees_beyond_two_gigabytes_of_the_toc() {
    let Some(p) = setup() else { return };
    let script = |name: &str, far: &str| {
        p.write(
            name,
            &format!(
                "SECTIONS {{\n. = 0x10000000;\n.text : {{ *(.text) }}\n\
                 . = ALIGN(0x10000);\n.got : {{ *(.got) *(.toc) }}\n. = {far};\n\
                 .fartext : {{ *(.fartext) }}\n}}\n"
            ),
        )
    };
    let near = script("far.lds", "0x200000000");
    let beyond = script("beyond.lds", "0x300000000");
    let program = |name: &str, entry: &str, call: &str, flags: &[&str]| {
        let src = p.write(
            &format!("{name}.s"),
            &format!(
                ".abiversion 2\n.section .fartext,\"ax\",@progbits\n.globl far\n\
                 .type far,@function\nfar:\n{entry}\nli 3, 42\nblr\n\
                 .text\n.globl _start\n.type _start,@function\n_start:\n\
                 0: addis 2, 12, .TOC.-0b@ha\naddi 2, 2, .TOC.-0b@l\n\
                 .localentry _start, .-_start\n{call}\nli 0, 1\nsc\n"
            ),
        );
        p.object(&src, flags)
    };
    let link = |obj: &Path, lds: &Path, out: &str| {
        let exe = p.t.path(out);
        let output = p.bald(&["-T", lds.to_str().unwrap()], &exe, &[obj]);
        (output, exe)
    };
    for (name, entry) in [("toc", ""), ("save_r2", ".localentry far, 1")] {
        let obj = program(name, entry, "bl far\nnop", &[]);
        let (output, exe) = link(&obj, &near, name);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(p.run(&exe).0, Some(42), "{name}");
    }
    let obj = program("pcrel", ".localentry far, 1", "bl far@notoc", &["-mcpu=power10"]);
    if p.power10 {
        let (output, exe) = link(&obj, &near, "pcrel");
        assert!(output.status.success());
        assert_eq!(p.run(&exe).0, Some(42));
    }
    let (output, exe) = link(&obj, &beyond, "pcrel_beyond");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(p.run(&exe).0, Some(42));

    let direct = p.write("direct.s", ".abiversion 2\n.text\n.globl _start\n_start:\npaddi 3, 0, target@pcrel, 1\n");
    let direct = p.object(&direct, &["-mcpu=power10"]);
    let lds = p.write("direct.lds", "SECTIONS { . = 0x400000000; .text : { *(.text) } }\n");
    for offset in [-(1_i64 << 33), (1_i64 << 33) - 1, -(1_i64 << 33) - 1, 1_i64 << 33] {
        let target = format!("--defsym=target={:#x}", (0x400000000_i64 + offset));
        let exe = p.t.path("direct.out");
        let output = p.bald(&["-T", lds.to_str().unwrap(), &target], &exe, &[&direct]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if (-(1_i64 << 33)..(1_i64 << 33)).contains(&offset) {
            assert!(output.status.success(), "{offset}: {stderr}");
            let words = read_u64(&exe, 0x400000000);
            let field = ((words & 0x3ffff) << 16) | ((words >> 32) & 0xffff);
            assert_eq!(((field << 30) as i64) >> 30, offset);
        } else {
            assert!(!output.status.success() && stderr.contains("R_PPC64_PCREL34"), "{offset}: {stderr}");
        }
    }
}

/// A Power10 initial-exec access rewritten to local-exec: the `paddi`
/// leaves the address in the loaded register, and an `add rt, ra, r13`
/// into another register becomes `mr rt, ra` rather than a `nop` that
/// leaves rt unset.
#[test]
fn power10_initial_exec_add_into_another_register_moves_the_address() {
    let Some(p) = setup() else { return };
    if !p.power10 {
        return;
    }
    let get = p.write(
        "get.s",
        ".abiversion 2\n.section .tdata,\"awT\",@progbits\n.p2align 3\n.globl y\ny: .quad 77\n\
         .text\n.globl get\n.type get,@function\nget:\n.localentry get,1\nli 4, 0\n\
         pld 9, y@got@tprel@pcrel\nadd 4, 9, y@tls@pcrel\nld 3, 0(4)\nblr\n",
    );
    let main = p.write("main.c", "long get(void);\nint main(void) { return get(); }\n");
    let exe = p.build("ie_mr", GCC, &["-O2", "-mcpu=power10"], &[&main, &get]);
    assert_eq!(p.run(&exe).0, Some(77));
}

/// GNU ld's PowerPC tuning options change nothing bald writes and are
/// accepted; those asking for stub code bald does not have are refused
/// with a reason.
#[test]
fn powerpc_options_are_accepted_or_refused_with_a_reason() {
    let Some(p) = setup() else { return };
    for option in [
        "--dotsyms",
        "--no-dotsyms",
        "--no-opd-optimize",
        "--non-overlapping-opd",
        "--sdata-got",
        "--no-ppc476-workaround",
        "--vle-reloc-fixup",
        "--no-tls-get-addr-optimize",
        "--tls-get-addr-optimize",
        "--no-toc-optimize",
        "--no-plt-align",
        "--plt-align=5",
        "--no-multi-toc",
        "--no-toc-sort",
        "--emit-stub-syms",
        "--power10-stubs=auto",
        "--no-plt-thread-safe",
    ] {
        link_f(&p, "opt", "bl ext\nnop", &["-shared", option], "");
    }
    link_f(&p, "workaround", "nop", &["--ppc476-workaround"], "not implemented");
    link_f(&p, "chain", "nop", &["--plt-static-chain"], "static chain");
}

/// GNU ld's own `-pie -z now` script, given back with -T, puts `*(.plt)` in
/// the RELRO data and `*(.glink)` in `.text`: bald's PLT sections carry
/// GNU's names, so its stubs stay executable code and the slots read-only
/// after relocation.
#[test]
fn gnu_default_now_script_places_glink_and_plt() {
    let Some(p) = setup() else { return };
    let script = Command::new(format!("{PREFIX}ld")).args(["--verbose", "-pie", "-z", "now"]).output();
    let Ok(script) = script else {
        eprintln!("skipping: no {PREFIX}ld");
        return;
    };
    let text = String::from_utf8_lossy(&script.stdout);
    let body: Vec<&str> = text
        .lines()
        .skip_while(|line| !line.starts_with("======"))
        .skip(1)
        .take_while(|line| !line.starts_with("======"))
        .collect();
    let lds = p.write("now.ld", &body.join("\n"));
    let src = p.write("hello.c", HELLO);
    let script_arg = format!("-Wl,-T,{}", lds.display());
    let exe = p.build("hello_script", GCC, &["-O2", "-pie", "-Wl,-z,now", &script_arg], &[&src]);
    p.expect(&exe, HELLO_OUT);
    assert_eq!(section_flags(&exe, ".plt").as_deref(), Some("WA"));
    assert!(section(&exe, ".glink").is_none(), ".glink belongs in .text");
}

/// crtstuff's `.toc` words naming the weak `_ITM_*` hooks are the loader's
/// to fill in a dynamic executable, as with lld and on x86-64: symbolic
/// R_PPC64_ADDR64 records, not a link-time zero.
#[test]
fn weak_hooks_in_toc_words_are_left_to_the_loader() {
    let Some(p) = setup() else { return };
    let src = p.write("hello.c", HELLO);
    let exe = p.build("hello_itm", GCC, &["-O2", "-pie"], &[&src]);
    p.expect(&exe, HELLO_OUT);
    let records = dynamic_relocations(&exe);
    for hook in ["_ITM_deregisterTMCloneTable", "_ITM_registerTMCloneTable"] {
        assert!(records.contains(&("R_PPC64_ADDR64".to_string(), hook.to_string())), "{hook}: {records:?}");
    }
}

/// An initial-exec access to an unbound weak TLS symbol, rewritten to
/// local-exec in a static link, reads TP offset zero, as its GOT slot would:
/// bald wrote `0 - TP`, which overflows once the image (and TP) is past
/// 2 GiB, failing every static glibc link there (`setlocale.o`).
#[test]
fn weak_tls_rewrite_uses_offset_zero_above_two_gib() {
    let Some(p) = setup() else { return };
    let src = p.write(
        "weak_tls.s",
        " .abiversion 2\n .weak wt\n .section .tbss,\"awT\",@nobits\ndummy: .space 8\n .text\n .globl _start\n\
         _start:\n addis 9,2,wt@got@tprel@ha\n ld 9,wt@got@tprel@l(9)\n add 9,9,wt@tls\n subf 3,13,9\n li 0,1\n sc\n",
    );
    let obj = p.object(&src, &[]);
    for base in ["0x10000000", "0x80000000"] {
        let exe = p.t.path(&format!("weak_tls_{base}"));
        let output = p.bald(&["-static", &format!("-Ttext-segment={base}")], &exe, &[&obj]);
        assert!(output.status.success(), "{base}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(p.run(&exe).0, Some(0), "{base}: the weak symbol is at TP offset zero");
    }
}

/// GNU ld writes a non-PIC global entry's `addis r2,r12,.TOC.-0b@ha;
/// addi r2,r2,.TOC.-0b@l` as `lis r2,.TOC.@ha; addi r2,r2,.TOC.@l`, so code
/// placed more than 2 GiB from the TOC still links. bald kept the
/// r12-relative form and failed: "R_PPC64_REL16_HA ... out of range".
#[test]
fn non_pic_global_entries_set_up_the_toc_absolutely() {
    let Some(p) = setup() else { return };
    let src = p.write(
        "far_toc.c",
        "#include <stdio.h>\nint near_fn(int x);\n\
         __attribute__((section(\"fartext\"),noinline)) int far_fn(int x) { return near_fn(x) * 2 + 1; }\n\
         __attribute__((section(\"fartext\"),noinline)) int far_fn2(int x) { return far_fn(x) + 3; }\n\
         int near_fn(int x) { return x + 10; }\nint main(void) { printf(\"%d %d\\n\", far_fn(1), far_fn2(2)); return 0; }\n",
    );
    let obj = p.object(&src, &["-fno-pic", "-fno-asynchronous-unwind-tables"]);
    for mode in ["-no-pie", "-static"] {
        let exe = p.build(&format!("far_toc{mode}"), GCC, &[mode, "-Wl,--section-start=fartext=0x100000000"], &[&obj]);
        p.expect(&exe, "23 28");
    }
}
