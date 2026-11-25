//! Round-20 audit of the lld-link (MSVC-style COFF) personality against LLD
//! 23's lld-link: clang `*-pc-windows-msvc` objects, llvm-lib archives,
//! import libraries, `/DEF` exports and delay-loading, compared by run
//! output under Wine and by the images' tables.
#![cfg(target_os = "linux")]

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, has, pe_command, run, tools};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TARGET: &str = "x86_64-pc-windows-msvc";

fn have(extra: &[&str]) -> bool {
    if !tools() {
        eprintln!("skipping: clang or llvm-readobj missing");
        return false;
    }
    for tool in extra {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

/// Write `source` as `name` and compile it with clang for x86-64 MSVC.
fn cc(t: &P, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    run(Command::new("clang")
        .arg(format!("--target={TARGET}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// Link `args` with the reference lld-link (`ref`) and bald (`bald`) into
/// `<stem>.<who>.<ext>`, returning each image and the link's output.
fn link_both(t: &P, stem: &str, ext: &str, args: &[&Path]) -> [(PathBuf, Output); 2] {
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.{ext}"));
        let output = command.current_dir(t.dir.path()).arg(format!("/out:{}", out.display())).args(args).output();
        (out, output.unwrap())
    })
}

/// Exit status of `image` under Wine (or natively), if a runner exists.
fn exit_code(image: &Path) -> Option<i32> {
    pe_command(image).map(|mut command| command.output().unwrap().status.code().unwrap_or(-1))
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Whether `image`'s code contains `needle` (an `llvm-objdump -d` line part).
fn disassembly_has(image: &Path, needle: &str) -> bool {
    run(Command::new("llvm-objdump").arg("-d").arg(image)).contains(needle)
}

/// Severity: runtime. Input: compiler-generated (clang C: a static library
/// whose member gives a `__attribute__((weak))` default of a function, and
/// an earlier static library with a strong definition of the same name).
/// lld-link lets a COFF weak external replace a lazy archive symbol without
/// loading its member (`addUndefined(name, file, /*overrideLazy=*/true)`),
/// so a later reference to the name finds the weak alias and loads nothing:
/// `m.obj s.lib w.lib`, where `m.obj` calls `f2` and `f3`, `s.lib(s.obj)`
/// defines `f0` returning 77, and `w.lib` holds `w.obj` (weak `f0`
/// returning 2, plus `f2`) and `w2.obj` (`f3` returning `f0() * 10`),
/// leaves `s.obj` out and exits 6 + 20. bald computes the names that weak
/// externals keep out of the archive scan from the command-line objects
/// only (`weak_definitions` in `bald-pe-extract-traverse`), so the weak
/// default of a *member* does not shadow `s.lib`: bald loads `s.obj` and
/// exits 6 + 770. With `w.obj` given as a plain object both linkers agree;
/// a `/EXPORT`, `/DEF` or `dllexport` of `f0`, an import library in
/// place of `s.lib`, or a bitcode `w.obj` show the same divergence.
/// (Fuzzer seed 8: a `/DEF` export loaded the member and `dl.lib`'s
/// import replaced the default.)
#[test]
fn archive_member_weak_default_keeps_an_earlier_library_out() {
    if !have(&["llvm-lib", "llvm-dlltool", "llvm-objdump"]) {
        return;
    }
    let t = P::new();
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let m = cc(
        &t,
        "m.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         int f2(void);\nint f3(void);\n\
         void start(void) { ExitProcess(f2() + f3()); }\n",
        &[],
    );
    let s = cc(&t, "s.c", "int f0(void) { return 77; }\n", &[]);
    let w = cc(&t, "w.c", "__attribute__((weak)) int f0(void) { return 2; }\nint f2(void) { return 6; }\n", &[]);
    let w2 = cc(&t, "w2.c", "int f0(void);\nint f3(void) { return f0() * 10; }\n", &[]);
    let s_lib = t.llvm_lib("s.lib", &[&s]);
    let w_lib = t.llvm_lib("w.lib", &[&w, &w2]);
    let args: [&Path; 7] = [
        &m,
        &s_lib,
        &w_lib,
        &kernel32,
        Path::new("/entry:start"),
        Path::new("/subsystem:console"),
        Path::new("/nodefaultlib"),
    ];
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "weakmember", "exe", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
    let library_f0 = "movl\t$0x4d, %eax";
    assert!(!disassembly_has(&reference, library_f0), "the reference leaves s.lib(s.obj) out");
    assert!(!disassembly_has(&bald, library_f0), "bald loads s.lib(s.obj) although w.obj's weak f0 shadows it");
    if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
        assert_eq!(expected, 26);
        assert_eq!(actual, expected, "which f0 runs");
    }
}

/// Severity: runtime. Input: compiler-generated (clang C for
/// `i686-pc-windows-msvc`: a 32-bit image exporting functions of a static
/// library through a `.def` file, each member with a static constructor).
/// lld-link resolves `/DEF` and `/EXPORT` names after the inputs are read,
/// one export at a time in the order listed, mangling an undecorated i386
/// name (`c` → `_c`) as it goes, so each lazy member is loaded in export
/// order: `m.obj abc.lib /def:e.def`, where `abc.lib` holds `a.obj` ...
/// `f.obj` (each defining its letter and a `.CRT$XCU` constructor) and
/// `e.def` lists `f`, `e`, `d`, `c`, `b`, `a`, runs the constructors as
/// f, e, d, c, b, a (bald agrees for x64 C names, which need no
/// mangling). bald adds the decorated export roots as a hash set
/// (`decorated_roots` in `bald-pe-extract-traverse`,
/// `eager.undefined.extend(decorated_roots.iter())`), so the members load
/// in hash order: f, b, a, c, d, e (with three members `c a b` the order
/// depends on the path spellings, e.g. a, c, b). The same happens on x64
/// when the exported names are C++ functions found through their
/// `?name@@...` decoration. Static initializers of the DLLs and
/// executables built this way run in a different order than with
/// lld-link. (Fuzzer seed 3192: `/DEF` exports of data and functions from
/// a `/DEFAULTLIB` archive.)
#[test]
fn i386_def_exports_load_archive_members_in_export_order() {
    if !have(&["llvm-lib", "llvm-dlltool"]) {
        return;
    }
    let t = P::new();
    let def = t.path("k32.def");
    std::fs::write(&def, "LIBRARY kernel32.dll\nEXPORTS\nExitProcess@4\n").unwrap();
    let kernel32 = t.path("kernel32.lib");
    run(Command::new("llvm-dlltool").args(["-m", "i386", "-k", "-d"]).arg(&def).arg("-l").arg(&kernel32));
    let i386 = |name: &str, source: &str| {
        let path = t.path(name);
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("obj");
        run(Command::new("clang")
            .args(["--target=i686-pc-windows-msvc", "-O1", "-c"])
            .arg(&path)
            .arg("-o")
            .arg(&object));
        object
    };
    let m = i386(
        "m.c",
        "#pragma section(\".CRT$XCA\",read)\n#pragma section(\".CRT$XCZ\",read)\n\
         typedef void (*fp)(void);\n\
         __declspec(allocate(\".CRT$XCA\")) fp xc_a = 0;\n\
         __declspec(allocate(\".CRT$XCZ\")) fp xc_z = 0;\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         unsigned order;\n\
         void start(void) {\n\
           for (fp *volatile p = &xc_a + 1; p < &xc_z; ++p) if (*p) (*p)();\n\
           ExitProcess(order);\n\
         }\n",
    );
    let members: Vec<PathBuf> = [("a", 1), ("b", 2), ("c", 3), ("d", 4), ("e", 5), ("f", 6)]
        .iter()
        .map(|&(name, digit)| {
            i386(
                &format!("{name}.c"),
                &format!(
                    "extern unsigned order;\nint {name}(void) {{ return {digit}; }}\n\
                     #pragma section(\".CRT$XCU\",read)\n\
                     static void ctor_{name}(void) {{ order = order * 7 + {digit}; }}\n\
                     __declspec(allocate(\".CRT$XCU\")) void (*cp_{name})(void) = ctor_{name};\n"
                ),
            )
        })
        .collect();
    let lib = t.llvm_lib("abc.lib", &members.iter().map(PathBuf::as_path).collect::<Vec<_>>());
    let exports = t.path("e.def");
    std::fs::write(&exports, "EXPORTS\n  f\n  e\n  d\n  c\n  b\n  a\n").unwrap();
    let def_arg = PathBuf::from(format!("/def:{}", exports.display()));
    let args: [&Path; 8] = [
        &m,
        &lib,
        &kernel32,
        &def_arg,
        Path::new("/machine:x86"),
        Path::new("/entry:start"),
        Path::new("/subsystem:console"),
        Path::new("/map"),
    ];
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "exports", "exe", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
    // The `.CRT$XCU` pointers sit in member load order.
    let constructor_order = |image: &Path| {
        let map = std::fs::read_to_string(image.with_extension("map")).unwrap();
        let mut slots: Vec<(u64, char)> = map
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let name = fields.get(1)?.strip_prefix("_cp_")?;
                Some((u64::from_str_radix(fields.get(2)?, 16).ok()?, name.chars().next()?))
            })
            .collect();
        slots.sort_unstable();
        slots.into_iter().map(|(_, name)| name).collect::<String>()
    };
    assert_eq!(constructor_order(&reference), "fedcba", "the reference loads the members in export order");
    assert_eq!(constructor_order(&bald), "fedcba", "bald must load the export members in export order");
    if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
        assert_eq!(actual, expected, "constructor order");
    }
}
