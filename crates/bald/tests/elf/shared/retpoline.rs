//! lld's `-z retpolineplt`: PLT entries and `.iplt` stubs that branch
//! through a retpoline instead of an indirect `jmp`.

use super::*;

const CALLS: &str = ".text\n.globl call_all\n.type call_all, @function\ncall_all:\n \
    call lib_a@PLT\n call lib_b@PLT\n call lib_c@PLT\n ret\n";
const CALLEES: &str = ".text\n.globl lib_a, lib_b, lib_c\n.type lib_a, @function\n\
    .type lib_b, @function\n.type lib_c, @function\nlib_a:\nlib_b:\nlib_c:\n ret\n";
/// Both linkers put `.plt` and `.got.plt` (and `.got.plt[0]`'s `.dynamic`)
/// at the same addresses, so their bytes compare directly.
const PINNED: &str = "SECTIONS {\n . = 0x1000;\n .interp : { *(.interp) }\n \
    .hash : { *(.hash) }\n .gnu.hash : { *(.gnu.hash) }\n .dynsym : { *(.dynsym) }\n \
    .dynstr : { *(.dynstr) }\n .rela.dyn : { *(.rela.dyn) }\n .rela.plt : { *(.rela.plt) }\n \
    .rel.dyn : { *(.rel.dyn) }\n .rel.plt : { *(.rel.plt) }\n . = 0x10000;\n \
    .plt : { *(.plt) }\n .text : { *(.text) }\n . = 0x30000;\n .got.plt : { *(.got.plt) }\n \
    .dynamic : { *(.dynamic) }\n .got : { *(.got) }\n}\n";

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

/// The bytes of section `name` of `image`, located by `readelf -SW`.
fn section_bytes(image: &Path, name: &str) -> Option<Vec<u8>> {
    let table = readelf_ok(&["-SW"], image);
    let row = table
        .lines()
        .find(|line| line.contains(&format!(" {name} ")))?;
    let cols: Vec<&str> = row.split_once(']')?.1.split_whitespace().collect();
    let hex = |at: usize| usize::from_str_radix(cols[at], 16).unwrap();
    let file = std::fs::read(image).unwrap();
    Some(file[hex(3)..hex(3) + hex(4)].to_vec())
}

fn disassemble(image: &Path, section: &str) -> String {
    let out = checked(
        Command::new("objdump")
            .args(["-d", "-j", section])
            .arg(image),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// x86-64's lazy and `-z now` forms and i386's PIC and absolute ones are
/// ld.lld 18's byte for byte, `.got.plt`'s lazy slots included.
#[test]
fn retpoline_plts_match_lld() {
    if !elf_x86_64_host() || !have("ld.lld") {
        eprintln!("skipping: needs an x86-64 host and ld.lld");
        return;
    }
    let mut t = TestDir::new();
    let script = t.path("pinned.lds");
    std::fs::write(&script, PINNED).unwrap();
    for bits in ["64", "32"] {
        let flag = format!("-m{bits}");
        let calls = t.obj(&format!("calls{bits}.s"), CALLS, &[&flag]);
        let callees = t.obj(&format!("callees{bits}.s"), CALLEES, &[&flag]);
        let library = t.path(&format!("libcallees{bits}.so"));
        let emulation = if bits == "32" {
            "elf_i386"
        } else {
            "elf_x86_64"
        };
        checked(
            Command::new("ld.lld")
                .args(["-m", emulation, "-shared", "-soname", "libcallees.so", "-o"])
                .args([&library, &callees]),
        );
        for (kind, now) in [
            ("-shared", false),
            ("-shared", true),
            ("-pie", false),
            ("-pie", true),
            ("-no-pie", false),
            ("-no-pie", true),
        ] {
            let mut images = Vec::new();
            for linker in [bald_executable(), PathBuf::from("ld.lld")] {
                let image = t.path(&format!("out{bits}{kind}{now}{}", images.len()));
                let mut command = Command::new(linker);
                command.args([
                    "-m",
                    emulation,
                    kind,
                    "-z",
                    "retpolineplt",
                    "-e",
                    "call_all",
                ]);
                if now {
                    command.args(["-z", "now"]);
                }
                checked(
                    command
                        .arg("-T")
                        .arg(&script)
                        .arg("-o")
                        .arg(&image)
                        .arg(&calls)
                        .arg(&library),
                );
                images.push(image);
            }
            for section in [".plt", ".got.plt"] {
                let [bald, lld] =
                    [&images[0], &images[1]].map(|image| section_bytes(image, section));
                assert!(bald.is_some(), "{bits} {kind} now={now}: no {section}");
                assert_eq!(bald, lld, "{bits} {kind} now={now}: {section}");
            }
            // lld's lazy header, or its `-z now` thunk, then three entries.
            let plt = section_bytes(&images[0], ".plt").unwrap();
            let size = if bits == "64" && now {
                32 + 3 * 16
            } else {
                48 + 3 * 32
            };
            assert_eq!(plt.len(), size, "{bits} {kind} now={now}");
        }
    }
}

/// lld refuses a forced IBT mark over a retpoline PLT; `-z mark-plt` would
/// have glibc rewrite the entries into indirect branches.
#[test]
fn retpolineplt_refuses_forced_ibt_and_mark_plt() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("start.s", ".globl _start\n_start:\n ret\n", &[]);
    for other in ["force-ibt", "ibt", "mark-plt"] {
        for args in [
            ["-z", other, "-z", "retpolineplt"],
            ["-z", "retpolineplt", "-z", other],
        ] {
            let (_, out) = t.link(&args);
            assert!(!out.status.success(), "{args:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let message = format!("-z {other} may not be used with -z retpolineplt");
            assert!(stderr.contains(&message), "{args:?}: {stderr}");
        }
    }
    // `-z ibtplt` alone yields to it, as lld's IBT PLT does.
    t.link_ok(&["-z", "ibtplt", "-z", "retpolineplt"]);
}

const LIBRARY: &str = "int lib_a(int x) { return x + 1; }\nint lib_b(int x) { return x * 2; }\n";
const PROGRAM: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
extern int lib_a(int), lib_b(int);
static int impl(int x) { return x + 100; }
static void *resolve(void) { return (void *)impl; }
int ifn(int) __attribute__((ifunc("resolve")));
int (*volatile through)(int) = ifn;
int main(int argc, char **argv) {
    int sum = lib_a(1) + lib_b(2) + ifn(3) + through(4);
    if (argc > 1) {
        void *plugin = dlopen(argv[1], RTLD_LAZY);
        int (*entry)(int) = plugin ? (int (*)(int))dlsym(plugin, "plugin") : 0;
        sum += entry ? entry(5) : -1000;
    }
    printf("%d\n", sum);
    return 0;
}
"#;
const PLUGIN: &str = r#"
extern int lib_a(int), lib_b(int);
static int impl(int x) { return x + 1000; }
static void *resolve(void) { return (void *)impl; }
int ifn(int) __attribute__((ifunc("resolve")));
int plugin(int x) { return lib_a(x) + lib_b(x) + ifn(x); }
"#;

/// Lazy binding goes through the retpoline PLT's resolver path, `-z now`
/// through its thunk, and IFUNCs through the `.iplt` thunk, in programs, a
/// dlopen'd library and a static executable, with IBT-marked inputs too:
/// the retpoline PLT outranks the IBT one, as in lld.
#[test]
fn retpoline_plts_bind_lazily_and_run() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let dir = t.dir.path().to_str().unwrap().to_owned();
    let source = |name: &str, text: &str| {
        let path = t.path(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    let (library, program, plugin) = (
        source("lib.c", LIBRARY),
        source("main.c", PROGRAM),
        source("plugin.c", PLUGIN),
    );
    let rpath = format!("-Wl,-rpath,{dir}");
    for cet in ["-fcf-protection=none", "-fcf-protection=full"] {
        checked(
            with_bald("cc", &t)
                .args([cet, "-shared", "-fPIC", "-Wl,-z,retpolineplt", "-o"])
                .arg(t.path("libretpoline.so"))
                .arg(&library),
        );
        let plugin_so = t.path("plugin.so");
        checked(
            with_bald("cc", &t)
                .args([cet, "-shared", "-fPIC", "-Wl,-z,retpolineplt", "-o"])
                .arg(&plugin_so)
                .arg(&plugin)
                .args(["-L", &dir, "-lretpoline", &rpath]),
        );
        let plt = disassemble(&plugin_so, ".plt");
        assert!(plt.contains("lfence") && !plt.contains("endbr64"), "{plt}");
        for (pie, bind) in [
            ("-pie", "-Wl,-z,lazy"),
            ("-pie", "-Wl,-z,now"),
            ("-no-pie", "-Wl,-z,lazy"),
            ("-no-pie", "-Wl,-z,now"),
        ] {
            let exe = t.path("main");
            checked(
                with_bald("cc", &t)
                    .args([cet, pie, bind, "-Wl,-z,retpolineplt", "-o"])
                    .arg(&exe)
                    .arg(&program)
                    .args(["-L", &dir, "-lretpoline", "-ldl", &rpath]),
            );
            let out = checked(Command::new(&exe).arg(&plugin_so));
            // 2 + 4 + 103 + 104, then the plugin's 6 + 10 + 1005.
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "1234\n",
                "{cet} {pie} {bind}"
            );
            let plt = disassemble(&exe, ".plt");
            assert!(plt.contains("lfence") && !plt.contains("endbr64"), "{plt}");
            let iplt = disassemble(&exe, ".iplt");
            let indirect = iplt.lines().any(|line| line.contains("jmp    *"));
            assert!(iplt.contains("lfence") && !indirect, "{iplt}");
        }
    }
    if glibc_static_available() {
        let exe = t.path("static");
        checked(
            with_bald("cc", &t)
                .args(["-static", "-Wl,-z,retpolineplt", "-o"])
                .arg(&exe)
                .arg(&program)
                .arg(&library),
        );
        // glibc's own IFUNCs (memcpy, strlen, ...) go through `.iplt` too.
        assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "213\n");
        assert!(disassemble(&exe, ".iplt").contains("lfence"));
    }
}

const FREESTANDING: &str = r#"
struct rel { unsigned long offset, info; };
extern const struct rel __rel_iplt_start[], __rel_iplt_end[];
static int seven(void) { return 7; }
static int (*resolve(void))(void) { return seven; }
int pick(void) __attribute__((ifunc("resolve")));
int (*volatile through)(void) = pick;
void _start(void) {
    for (const struct rel *r = __rel_iplt_start; r < __rel_iplt_end; r++) {
        unsigned long *slot = (unsigned long *)r->offset;
        *slot = ((unsigned long (*)(void))*slot)();
    }
    __asm__ volatile("int $0x80" ::"a"(1), "b"(pick() * 10 + through()));
    __builtin_unreachable();
}
"#;

/// An i386 static executable (there is no 32-bit libc to run a dynamic one)
/// reaches its IFUNC through the `.iplt` retpoline thunk, which hands the
/// target back in %eax with the caller's %eax restored.
#[test]
fn i386_iplt_stubs_run_through_the_retpoline_thunk() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let flags = [
        "-m32",
        "-ffreestanding",
        "-fno-pic",
        "-fno-stack-protector",
        "-O1",
    ];
    let src = t.path("free.c");
    std::fs::write(&src, FREESTANDING).unwrap();
    let object = t.path("free.o");
    let compiled = Command::new("cc")
        .args(flags)
        .arg("-c")
        .arg("-o")
        .arg(&object)
        .arg(&src)
        .output();
    if !compiled.is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: cc cannot build i386 objects");
        return;
    }
    t.objects.push(object);
    let exe = t.link_ok(&["-m", "elf_i386", "-static", "-z", "retpolineplt"]);
    assert!(disassemble(&exe, ".iplt").contains("lfence"));
    match run_status(&exe) {
        Some(code) => assert_eq!(code, 77),
        None => eprintln!("skipping the run: the host does not execute i386 binaries"),
    }
}

/// The exit code of `exe`, or `None` when the host cannot execute it.
fn run_status(exe: &Path) -> Option<i32> {
    Command::new(exe).output().ok()?.status.code()
}
