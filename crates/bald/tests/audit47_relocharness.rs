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
            .env("BALD_PERSONALITY", "gnu")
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
    // (arch, C++ compiler, GNU ld, QEMU runner command, extra flags)
    type Toolchain = (&'static str, &'static str, &'static str, &'static [&'static str], &'static [&'static str]);
    let cases: [Toolchain; 3] = [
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

fn dynamic_relocation_dump(case: &Case, exe: &str) -> String {
    let output = Command::new("readelf").args(["-Wr", exe]).current_dir(&case.dir).output().unwrap();
    assert!(output.status.success(), "readelf {exe}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn named_dynamic_relocations(case: &Case, exe: &str, symbol: &str) -> Vec<String> {
    dynamic_relocation_dump(case, exe)
        .lines()
        .filter(|line| line.contains("R_") && line.split_whitespace().any(|word| word == symbol))
        .map(str::to_string)
        .collect()
}

/// A symbolic executable GOT does not make ordinary address words interposable.
/// Only exported definitions in a fixed GNU executable need this rule; PIE,
/// hidden and unexported definitions must retain their local bindings.
#[test]
fn gnu_exported_object_got_binding_preserves_direct_words_pie_and_visibility() {
    let reference =
        std::env::var_os("BALD_REFERENCE_GNU_LD").map_or_else(|| PathBuf::from("/usr/bin/ld"), PathBuf::from);
    if !works("g++", &["--version"]) || !works("readelf", &["--version"]) || !reference.is_file() {
        eprintln!("skipping: g++, readelf or GNU ld unavailable");
        return;
    }
    let case = Case::new(&reference);
    for binding in ["", "__attribute__((weak)) ", "inline "] {
        for visibility in ["default", "protected", "hidden"] {
            case.write(
                "object.cc",
                &format!(
                    "extern \"C\" {{ {binding}__attribute__((visibility(\"{visibility}\"))) int probe = 9;\n\
                     int *pointer = &probe; int *get() {{ return &probe; }}\n\
                     int main() {{ return *get() != 9 || *pointer != 9; }} }}\n"
                ),
            );
            case.compile("g++", &["-O1", "-fPIC"], "object.cc");
            for pie in [false, true] {
                for exported in [false, true] {
                    let mut args = vec![if pie { "-pie" } else { "-no-pie" }, "-Wl,--no-relax", "object.o"];
                    if exported {
                        args.push("-rdynamic");
                    }
                    let expected = usize::from(!pie && exported && visibility != "hidden");
                    for linker in ["ref", "bald"] {
                        let exe = format!("{linker}.out");
                        case.link(linker, "g++", &args, &exe).unwrap_or_else(|error| panic!("{linker}: {error}"));
                        let relocations = named_dynamic_relocations(&case, &exe, "probe");
                        assert_eq!(
                            relocations.len(),
                            expected,
                            "{linker}: binding={binding:?} visibility={visibility} pie={pie} exported={exported}: {relocations:?}"
                        );
                        assert!(relocations.iter().all(|line| line.contains("R_X86_64_GLOB_DAT")), "{relocations:?}");
                        assert_eq!(case.run(&[], &exe), "rc=Some(0)");
                    }
                }
            }
        }
    }
}

/// ARM exports keep their GD module/offset pair symbolic in a fixed executable,
/// while PIE definitions and hidden definitions keep a local TLS index.
#[test]
fn gnu_arm_exported_tls_index_respects_pie_and_visibility() {
    let reference = Path::new("/usr/bin/arm-linux-gnueabihf-ld.bfd");
    let cxx = "arm-linux-gnueabihf-g++";
    if !works(cxx, &["--version"]) || !works("readelf", &["--version"]) || !reference.is_file() {
        eprintln!("skipping: ARM g++, readelf or GNU ld unavailable");
        return;
    }
    let case = Case::new(reference);
    for binding in ["", "__attribute__((weak)) ", "inline "] {
        for visibility in ["default", "protected", "hidden"] {
            case.write(
                "tls.cc",
                &format!(
                    "extern \"C\" {{ {binding}__attribute__((visibility(\"{visibility}\"))) thread_local int probe = 9;\n\
                     int main() {{ return probe++; }} }}\n"
                ),
            );
            case.compile(cxx, &["-O1", "-fPIC"], "tls.cc");
            for pie in [false, true] {
                let args = [if pie { "-pie" } else { "-no-pie" }, "-rdynamic", "tls.o"];
                let expected = if !pie && visibility != "hidden" { 2 } else { 0 };
                for linker in ["ref", "bald"] {
                    let exe = format!("{linker}.out");
                    case.link(linker, cxx, &args, &exe).unwrap_or_else(|error| panic!("{linker}: {error}"));
                    let relocations = named_dynamic_relocations(&case, &exe, "probe");
                    assert_eq!(
                        relocations.len(),
                        expected,
                        "{linker}: binding={binding:?} visibility={visibility} pie={pie}: {relocations:?}"
                    );
                    assert!(
                        relocations
                            .iter()
                            .all(|line| { line.contains("R_ARM_TLS_DTPMOD32") || line.contains("R_ARM_TLS_DTPOFF32") }),
                        "{relocations:?}"
                    );
                }
            }
        }
    }
}

/// COMMON and typed absolute definitions retain their identities through
/// dynamic layout; their exported fixed GOT slots follow the object rule too.
#[test]
fn gnu_exported_common_and_absolute_object_got_slots_stay_symbolic() {
    let reference =
        std::env::var_os("BALD_REFERENCE_GNU_LD").map_or_else(|| PathBuf::from("/usr/bin/ld"), PathBuf::from);
    if !works("g++", &["--version"]) || !works("readelf", &["--version"]) || !reference.is_file() {
        eprintln!("skipping: g++, readelf or GNU ld unavailable");
        return;
    }
    let case = Case::new(&reference);
    case.write(
        "storage.cc",
        "extern \"C\" { extern int probe; int *pointer = &probe;\n\
         int *get() { return &probe; } int main() { return 0; } }\n",
    );
    case.compile("g++", &["-O1", "-fPIC"], "storage.cc");
    for definition in [".comm probe,8,8\n", ".globl probe\n.type probe,@object\n.size probe,8\n.set probe,0x1234\n"] {
        case.write("definition.s", &format!("{definition}.section .note.GNU-stack,\"\",@progbits\n"));
        case.compile("g++", &[], "definition.s");
        for pie in [false, true] {
            for exported in [false, true] {
                let mut args =
                    vec![if pie { "-pie" } else { "-no-pie" }, "-Wl,--no-relax", "storage.o", "definition.o"];
                if exported {
                    args.push("-rdynamic");
                }
                for linker in ["ref", "bald"] {
                    let exe = format!("{linker}.out");
                    case.link(linker, "g++", &args, &exe).unwrap_or_else(|error| panic!("{linker}: {error}"));
                    let relocations = named_dynamic_relocations(&case, &exe, "probe");
                    assert_eq!(
                        relocations.len(),
                        usize::from(!pie && exported),
                        "{linker}: definition={definition:?} pie={pie} exported={exported}: {relocations:?}"
                    );
                    assert!(relocations.iter().all(|line| line.contains("R_X86_64_GLOB_DAT")), "{relocations:?}");
                }
            }
        }
    }
}

fn got_section_size(case: &Case, exe: &str) -> u64 {
    let output = Command::new("readelf").args(["-SW", exe]).current_dir(&case.dir).output().unwrap();
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            let (_, columns) = line.split_once(']')?;
            let fields: Vec<_> = columns.split_whitespace().collect();
            (fields.first() == Some(&".got")).then(|| u64::from_str_radix(fields[4], 16).unwrap())
        })
        .unwrap_or(0)
}

/// A provisional export must not keep a GOT slot when --as-needed removes its
/// only nominator. With the DSO retained, the same relaxed pair needs its slot.
#[test]
fn gnu_aarch64_object_got_relaxation_follows_final_export_selection() {
    let reference = Path::new("/opt/bald-test/binutils-2.44-aarch64-linux-gnu/bin/aarch64-linux-gnu-ld");
    let cxx = "aarch64-linux-gnu-g++";
    if !works(cxx, &["--version"]) || !works("readelf", &["--version"]) || !reference.is_file() {
        eprintln!("skipping: AArch64 g++, readelf or GNU ld2.44 unavailable");
        return;
    }
    let case = Case::new(reference);
    case.write("main.cc", "extern \"C\" { int probe = 9; int *get() { return &probe; } int main() { return 0; } }\n");
    case.write("library.cc", "extern \"C\" { int probe = 11; }\n");
    for source in ["main.cc", "library.cc"] {
        case.compile(cxx, &["-O1", "-fPIC"], source);
    }
    case.link("ref", cxx, &["-shared", "-Wl,-soname,libprobe.so", "library.o"], "libprobe.so").unwrap();
    let mut unexported_got = None;
    for (label, library, symbolic) in [
        ("noexport", &[][..], false),
        ("dropped", &["-Wl,--as-needed", "libprobe.so"][..], false),
        ("retained", &["-Wl,--no-as-needed", "libprobe.so"][..], true),
    ] {
        let mut args = vec!["-no-pie", "main.o"];
        args.extend_from_slice(library);
        let mut sizes = Vec::new();
        for linker in ["ref", "bald"] {
            let exe = format!("{linker}.out");
            case.link(linker, cxx, &args, &exe).unwrap_or_else(|error| panic!("{label} {linker}: {error}"));
            let relocations = named_dynamic_relocations(&case, &exe, "probe");
            assert_eq!(relocations.len(), usize::from(symbolic), "{label} {linker}: {relocations:?}");
            sizes.push(got_section_size(&case, &exe));
        }
        if label == "noexport" {
            unexported_got = Some(sizes[1]);
        }
        if symbolic {
            assert_eq!(sizes[1], sizes[0], "{label}: retained exports need GNU's symbolic slot");
        } else {
            assert_eq!(Some(sizes[1]), unexported_got, "{label}: preserve Bald's unexported-object relaxation");
        }
    }
}

/// Script and COMMON aliases retain OBJECT type even when their resolution is
/// LinkerDefined. Their GOT policy follows the emitted type, without changing
/// numeric NOTYPE assignments or ordinary pointer words.
#[test]
fn gnu_exported_typed_object_alias_got_slots_stay_symbolic() {
    let reference =
        std::env::var_os("BALD_REFERENCE_GNU_LD").map_or_else(|| PathBuf::from("/usr/bin/ld"), PathBuf::from);
    if !works("g++", &["--version"]) || !works("readelf", &["--version"]) || !reference.is_file() {
        eprintln!("skipping: g++, readelf or GNU ld unavailable");
        return;
    }
    let case = Case::new(&reference);
    case.write("alias.cc", "extern \"C\" { extern int probe; int *pointer = &probe; int *get() { return &probe; } int main() { return 0; } }\n");
    case.write("alias.ld", "probe = source;\nSECTIONS { .extra : { BYTE(0) } } INSERT AFTER .data;\n");
    case.compile("g++", &["-O1", "-fPIC"], "alias.cc");
    for definition in
        [".comm source,8,8\n", ".data\n.globl source\n.type source,@object\n.size source,8\nsource: .quad 9\n"]
    {
        case.write("definition.s", &format!("{definition}.section .note.GNU-stack,\"\",@progbits\n"));
        case.compile("g++", &[], "definition.s");
        for script in [false, true] {
            for pie in [false, true] {
                let args = [
                    if pie { "-pie" } else { "-no-pie" },
                    "-rdynamic",
                    "-Wl,--no-relax",
                    "alias.o",
                    "definition.o",
                    if script { "-Wl,-T,alias.ld" } else { "-Wl,--defsym,probe=source" },
                ];
                for linker in ["ref", "bald"] {
                    let exe = format!("{linker}.out");
                    case.link(linker, "g++", &args, &exe).unwrap_or_else(|error| panic!("{linker}: {error}"));
                    let relocations = named_dynamic_relocations(&case, &exe, "probe");
                    assert_eq!(
                        relocations.len(),
                        usize::from(!pie),
                        "{linker}: definition={definition:?} script={script} pie={pie}: {relocations:?}"
                    );
                    assert!(relocations.iter().all(|line| line.contains("R_X86_64_GLOB_DAT")), "{relocations:?}");
                }
            }
        }
    }
}

/// Deferred slots preserve one record per symbol across repeated files, sparse
/// namespaces, and a mixture of already retained and deferred references.
#[test]
fn gnu_aarch64_deferred_object_slots_deduplicate_across_bulk_reservation_boundaries() {
    let reference = Path::new("/opt/bald-test/binutils-2.44-aarch64-linux-gnu/bin/aarch64-linux-gnu-ld");
    let cxx = "aarch64-linux-gnu-g++";
    if !works(cxx, &["--version"]) || !works("readelf", &["--version"]) || !reference.is_file() {
        eprintln!("skipping: AArch64 g++, readelf or GNU ld2.44 unavailable");
        return;
    }
    let case = Case::new(reference);
    let definitions = |count| {
        let mut text = String::from(".data\n");
        for i in 0..count {
            text.push_str(&format!(
                ".globl probe_{i}\n.type probe_{i},%object\n.size probe_{i},8\nprobe_{i}: .quad {i}\n"
            ));
        }
        text.push_str(".section .note.GNU-stack,\"\",%progbits\n");
        text
    };
    for (namespace, unique, mixed) in [(63, 63, false), (64, 64, false), (64, 64, true), (256, 64, false)] {
        case.write("base.s", &definitions(namespace));
        case.write("shadow.s", &definitions(unique));
        for source in ["base.s", "shadow.s"] {
            case.compile(cxx, &[], source);
        }
        case.link("ref", cxx, &["-nostdlib", "-shared", "-Wl,-soname,libbulk.so", "shadow.o"], "libbulk.so").unwrap();
        for file in 0..2 {
            let mut text =
                if file == 0 { ".text\n.globl _start\n_start:\n".to_string() } else { ".text\n".to_string() };
            for i in 0..unique {
                text.push_str(&format!("adrp x0,:got:probe_{i}\nldr x0,[x0,:got_lo12:probe_{i}]\n"));
            }
            if mixed && file == 0 {
                text.push_str("ldr x0,:got:probe_0\n");
            }
            text.push_str("ret\n.section .note.GNU-stack,\"\",%progbits\n");
            let source = format!("references{file}.s");
            case.write(&source, &text);
            case.compile(cxx, &[], &source);
        }
        for kept in [false, true] {
            let args = [
                "-nostdlib",
                "-no-pie",
                "-Wl,-e,_start",
                "base.o",
                "references0.o",
                "references1.o",
                if kept { "-Wl,--no-as-needed" } else { "-Wl,--as-needed" },
                "libbulk.so",
            ];
            for linker in ["ref", "bald"] {
                let exe = format!("{linker}.out");
                case.link(linker, cxx, &args, &exe)
                    .unwrap_or_else(|error| panic!("{namespace}/{unique}/{mixed}/{kept} {linker}: {error}"));
                let relocations = dynamic_relocation_dump(&case, &exe);
                let count = relocations
                    .lines()
                    .filter(|line| {
                        line.contains("R_AARCH64_GLOB_DAT")
                            && line.split_whitespace().any(|word| word.starts_with("probe_"))
                    })
                    .count();
                assert_eq!(count, if kept { unique } else { 0 }, "{namespace}/{unique}/{mixed}/{kept} {linker}");
                let size = got_section_size(&case, &exe);
                if kept {
                    assert_eq!(size, 8 + 8 * unique as u64, "one ABI header and one slot per unique target");
                } else if linker == "bald" {
                    if mixed {
                        assert_eq!(size, 16);
                    } else {
                        assert!(size <= 8, "no deferred slots after DSO removal");
                    }
                }
            }
        }
    }
}
