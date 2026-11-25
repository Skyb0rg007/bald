//! Round-14 differential fuzzing of COFF symbol resolution: clang
//! `*-pc-windows-msvc` objects (native and LLVM bitcode), static libraries
//! and DLLs linked by the lld-link personality and by LLD 23's lld-link,
//! compared by run output under Wine and by export/import tables.
#![cfg(target_os = "linux")]

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, has, pe_command, readobj, run, tools};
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

/// Write `source` as `name` and compile it with clang for x86-64 MSVC
/// (`flags` may add `-flto`/`-flto=thin`).
fn cc(t: &P, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    let driver = if name.ends_with(".cpp") { "clang++" } else { "clang" };
    run(Command::new(driver)
        .arg(format!("--target={TARGET}"))
        .args(["-c"])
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

fn exports(image: &Path) -> Vec<String> {
    readobj(&["--coff-exports"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: ").map(str::to_owned))
        .collect()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Inspect the entry's reachable target rather than rejecting unrelated,
/// retained function bodies elsewhere in the image (LLD retains those too).
struct PeEntry {
    data: Vec<u8>,
    optional: usize,
    sections: usize,
    count: usize,
}
impl PeEntry {
    fn new(path: &Path) -> Self {
        let data = std::fs::read(path).unwrap();
        let pe = u32::from_le_bytes(data[60..64].try_into().unwrap()) as usize;
        assert_eq!(&data[pe..pe + 4], b"PE\0\0");
        let optional = pe + 24;
        assert_eq!(u16::from_le_bytes(data[optional..optional + 2].try_into().unwrap()), 0x20b);
        let sections = optional + u16::from_le_bytes(data[pe + 20..pe + 22].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes(data[pe + 6..pe + 8].try_into().unwrap()) as usize;
        Self { data, optional, sections, count }
    }
    fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.data[at..at + 4].try_into().unwrap())
    }
    fn at(&self, rva: u32) -> usize {
        for index in 0..self.count {
            let section = self.sections + index * 40;
            let address = self.u32(section + 12);
            let size = self.u32(section + 8).max(self.u32(section + 16));
            if rva >= address && rva - address < size {
                return self.u32(section + 20) as usize + (rva - address) as usize;
            }
        }
        panic!("unmapped fixture RVA {rva:#x}");
    }
    fn name(&self, rva: u32) -> Vec<u8> {
        self.data[self.at(rva)..].split(|byte| *byte == 0).next().unwrap().to_vec()
    }
    fn relative(&self, rva: u32, length: u32, displacement: usize) -> u32 {
        let delta = i32::from_le_bytes(self.data[displacement..displacement + 4].try_into().unwrap());
        u32::try_from(i64::from(rva) + i64::from(length) + i64::from(delta)).unwrap()
    }
    fn entry_return(&self) -> u32 {
        let mut rva = self.u32(self.optional + 16);
        for _ in 0..8 {
            let at = self.at(rva);
            match self.data[at] {
                0xe9 => rva = self.relative(rva, 5, at + 1),
                0xeb => rva = u32::try_from(i64::from(rva) + 2 + i64::from(self.data[at + 1] as i8)).unwrap(),
                0xb8 if self.data[at + 5] == 0xc3 => return self.u32(at + 1),
                other => panic!("unexpected entry-target opcode {other:#x} at {rva:#x}"),
            }
        }
        panic!("fixture entry jump chain did not reach its return");
    }
    fn first_call_import(&self) -> (Vec<u8>, Vec<u8>) {
        let mut rva = self.u32(self.optional + 16);
        let mut target = None;
        for _ in 0..16 {
            let at = self.at(rva);
            match self.data[at] {
                0x50..=0x57 => rva += 1,
                0x48 if self.data[at + 1..at + 3] == [0x83, 0xec] => rva += 4,
                0xe8 => {
                    target = Some(self.relative(rva, 5, at + 1));
                    break;
                }
                other => panic!("unexpected pre-call opcode {other:#x} at {rva:#x}"),
            }
        }
        let target = target.expect("fixture entry has no direct call");
        let at = self.at(target);
        assert_eq!(&self.data[at..at + 2], &[0xff, 0x25], "entry's first call must reach an IAT thunk");
        let iat = self.relative(target, 6, at + 2);
        let mut descriptor = self.u32(self.optional + 112 + 8);
        loop {
            let at = self.at(descriptor);
            let dll = self.u32(at + 12);
            assert_ne!(dll, 0, "reachable thunk's IAT slot absent from import descriptors");
            let first = self.u32(at + 16);
            let lookup = match self.u32(at) {
                0 => first,
                value => value,
            };
            let mut index = 0;
            loop {
                let slot = self.at(lookup + index * 8);
                let thunk = u64::from_le_bytes(self.data[slot..slot + 8].try_into().unwrap());
                if thunk == 0 {
                    break;
                }
                if first + index * 8 == iat {
                    let name = u32::try_from(thunk).expect("fixture expects a named import, not an ordinal");
                    return (self.name(dll), self.name(name + 2));
                }
                index += 1;
            }
            descriptor += 20;
        }
    }
}

/// Severity: rejection. Input: compiler-generated (clang `-flto` C with an
/// optional hook: one translation unit tests `if (hook)` on a
/// `__attribute__((weak))` declaration, another refers to it plainly).
/// A weak undefined reference in an LLVM bitcode module (`extern_weak`)
/// keeps the symbol from being reported undefined: lld-link 23 links
/// `a.obj b.obj` where `a.obj` declares `int hook(void)
/// __attribute__((weak))` and `b.obj` takes `hook`'s address through a
/// plain declaration, both compiled with `-flto` or `-flto=thin`, and the
/// address is null (as it is when both objects are native, which bald also
/// links). With both objects bitcode, bald fails the link: "undefined symbol
/// `hook` referenced by b.obj". (Found by the round-14 COFF resolution
/// fuzzer, seed 2047.)
#[test]
fn lto_weak_undefined_reference_covers_a_plain_reference() {
    if !have(&[]) {
        return;
    }
    let t = P::new();
    let a = cc(
        &t,
        "a.c",
        "int hook(void) __attribute__((weak));\n\
         void *hook_address(void);\n\
         int start(void) { return !hook && !hook_address() ? 42 : 1; }\n",
        &["-O1", "-flto"],
    );
    let b = cc(&t, "b.c", "int hook(void);\nvoid *hook_address(void) { return (void *)hook; }\n", &["-O1", "-flto"]);
    let args: [&Path; 5] =
        [&a, &b, Path::new("/entry:start"), Path::new("/subsystem:console"), Path::new("/nodefaultlib")];
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "weak", "exe", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald refuses the link: {}", stderr(&bald_out));
    if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
        assert_eq!(expected, 42);
        assert_eq!(actual, expected, "exit status");
    }
}

/// Severity: runtime. Input: compiler-generated (clang `-flto=thin` C: an
/// optional hook declared `__attribute__((weak))` and supplied by a static
/// library).
/// lld-link adds an undefined symbol of an LLVM bitcode module as an
/// ordinary undefined symbol even when it is weak (`extern_weak`), so it
/// loads the archive member defining it, as for any other reference:
/// `main.obj hooks.lib` with bitcode `main.obj` calling `if (hook) return
/// hook();` and `hooks.lib(hook.obj)` (native) defining `hook` returns
/// `hook()`'s 42. bald leaves the member out, as for a native COFF weak
/// external (which neither linker extracts it for), so `hook` is null and
/// the program takes its fallback path (exit 1). (Fuzzer seed 1064.)
#[test]
fn lto_weak_undefined_reference_loads_the_archive_member() {
    if !have(&["llvm-lib"]) {
        return;
    }
    let t = P::new();
    let main = cc(
        &t,
        "main.c",
        "int hook(void) __attribute__((weak));\nint start(void) { return hook ? hook() : 1; }\n",
        &["-O1", "-flto=thin"],
    );
    let hook = cc(&t, "hook.c", "int hook(void) { return 42; }\n", &["-O1"]);
    let lib = t.llvm_lib("hooks.lib", &[&hook]);
    let args: [&Path; 5] =
        [&main, &lib, Path::new("/entry:start"), Path::new("/subsystem:console"), Path::new("/nodefaultlib")];
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "hook", "exe", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
    let defines =
        |image: &Path| run(Command::new("llvm-objdump").args(["-d"]).arg(image)).contains("movl\t$0x2a, %eax");
    if has("llvm-objdump") {
        assert!(defines(&reference), "the reference links hook.obj");
        assert!(defines(&bald), "bald leaves hooks.lib(hook.obj) out");
    }
    if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
        assert_eq!(expected, 42);
        assert_eq!(actual, expected, "exit status");
    }
}

/// Severity: wrong-output. Input: compiler-generated (clang C++ DLL: an
/// explicit `template struct __declspec(dllexport) Box<int>;` instantiation
/// in a ThinLTO translation unit, the same members implicitly instantiated
/// in a native one).
/// lld-link exports a symbol whose definition carries `dllexport` in any
/// loaded input, whichever copy of the COMDAT wins: with `use.obj`
/// (native, `-O0`, implicit `Box<int>::get`) before `exp.obj` (bitcode,
/// explicit exported instantiation), LLD 23 keeps `use.obj`'s `get` and
/// still exports `?get@?$Box@H@@QEBAHXZ`, as it does when both objects are
/// native. bald drops the export when the dllexport copy is the losing
/// bitcode one, so the DLL and its import library lack `Box<int>::get`
/// and clients fail to link ("undefined symbol __imp_?get@...") or load.
/// Plain functions show it too: a bitcode `__declspec(dllexport) inline`
/// or `__declspec(dllexport) __attribute__((weak))` definition that loses
/// to an earlier native one is not exported. (Fuzzer seed 1009.)
#[test]
fn losing_bitcode_dllexport_copy_still_exports_the_winner() {
    if !have(&[]) {
        return;
    }
    let t = P::new();
    let header = "template <class T> struct Box { T v; T get() const { return v + 1; } };\n";
    let used = cc(&t, "use.cpp", &format!("{header}int use(int x) {{ Box<int> b{{x}}; return b.get(); }}\n"), &["-O0"]);
    let exported = cc(
        &t,
        "exp.cpp",
        &format!("{header}template struct __declspec(dllexport) Box<int>;\n"),
        &["-O1", "-flto=thin"],
    );
    let args: [&Path; 5] = [&used, &exported, Path::new("/dll"), Path::new("/noentry"), Path::new("/nodefaultlib")];
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "box", "dll", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
    let expected = exports(&reference);
    assert!(expected.iter().any(|name| name == "?get@?$Box@H@@QEBAHXZ"), "{expected:?}");
    assert_eq!(exports(&bald), expected, "export table");
}

/// Severity: runtime. Input: compiler-generated (two clang
/// `__attribute__((weak))` defaults of one function, which lld-link reports
/// as a duplicate, linked with `/FORCE:MULTIPLE`).
/// clang emits a weak definition as a COFF weak external whose fallback is
/// a per-object `.weak.f.default.<sym>`. lld-link 23
/// (`ObjFile::checkAndSetWeakAlias`) reports a second, different fallback
/// as a duplicate and then sets it anyway, so under `/FORCE:MULTIPLE` the
/// LAST object's fallback is the one `f` resolves to: `w1.obj w2.obj`
/// (`w1` returning 1 and calling `f`, `w2` returning 2) exits 2, and the
/// reversed order exits 1. bald keeps the first object's fallback and exits
/// 1 and 2, running the other default. (Fuzzer seed 1039; the existing
/// `duplicate_weak_definitions_follow_lld_allow_duplicate_weak` checks
/// only whether the link succeeds.)
#[test]
fn forced_duplicate_weak_definitions_take_the_last_fallback() {
    if !have(&[]) {
        return;
    }
    let t = P::new();
    let w1 =
        cc(&t, "w1.c", "__attribute__((weak)) int f(void) { return 1; }\nint start(void) { return f(); }\n", &["-O1"]);
    let w2 = cc(&t, "w2.c", "__attribute__((weak)) int f(void) { return 2; }\n", &["-O1"]);
    let tail = [
        Path::new("/force:multiple"),
        Path::new("/entry:start"),
        Path::new("/subsystem:console"),
        Path::new("/nodefaultlib"),
    ];
    for (stem, first, second) in [("ab", &w1, &w2), ("ba", &w2, &w1)] {
        let mut args: Vec<&Path> = vec![first, second];
        args.extend(tail);
        let [(reference, ref_out), (bald, bald_out)] = link_both(&t, stem, "exe", &args);
        assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
        assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
        if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
            assert_eq!(expected, if stem == "ab" { 2 } else { 1 });
            assert_eq!(actual, expected, "{stem}: which weak default f resolves to");
        }
    }
}

/// Severity: wrong-output. Input: compiler-generated (clang `-flto` C
/// calling a function of another DLL, linked with a native startup object
/// and import libraries).
/// lld-link numbers each DLL when the first import member naming it is
/// loaded (`config.dllOrder`), and an LLVM bitcode object's undefined
/// symbols take part in archive and import-library resolution as soon as
/// the object is read, like a native object's. `m.obj rt.obj dl.lib
/// kernel32.lib`, with bitcode `m.obj` calling `f2` (from `dl.lib`) and
/// native `rt.obj` calling `ExitProcess`, gives LLD 23's import directory
/// dl.dll, kernel32.dll (the order it gives with a native `m.obj` too,
/// which bald matches). With `m.obj` bitcode (`-flto` or `-flto=thin`)
/// bald lists kernel32.dll first: its references reach the import
/// libraries only after LTO. The import directory is the loader's DLL
/// load and initialisation order. For the same reason bald does not load
/// an archive member for a bitcode reference that LTO then drops (a
/// bitcode function nothing calls reading `d2`, defined by `l0.lib(d.obj)`):
/// lld-link loads the member, with its data and `.CRT$XCU` initializers,
/// bald leaves it out. (Fuzzer seeds 2011 and 5182.)
#[test]
fn bitcode_imports_keep_their_dll_load_order() {
    if !have(&["llvm-dlltool"]) {
        return;
    }
    let t = P::new();
    let dl = t.import_lib("dl", &["f2"]).unwrap();
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let m = cc(&t, "m.c", "int f2(void);\nint use_f2(void) { return f2(); }\n", &["-O1", "-flto"]);
    let rt = cc(
        &t,
        "rt.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         int use_f2(void);\n\
         void start(void) { ExitProcess(use_f2()); }\n",
        &["-O1"],
    );
    let args: [&Path; 7] = [
        &m,
        &rt,
        &dl,
        &kernel32,
        Path::new("/entry:start"),
        Path::new("/subsystem:console"),
        Path::new("/nodefaultlib"),
    ];
    let [reference, bald] = link_both(&t, "order", "exe", &args).map(|(image, output)| {
        assert!(output.status.success(), "{}", stderr(&output));
        readobj(&["--coff-imports"], &image)
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Name: ").map(str::to_owned))
            .collect::<Vec<_>>()
    });
    assert_eq!(reference, ["dl.dll", "kernel32.dll"]);
    assert_eq!(bald, reference, "import descriptor order");

    // The same rule loads archive members for references LTO later drops:
    // a bitcode function nothing calls still refers to `d2`, so lld-link
    // loads `l0.lib(d.obj)` (its data and initializers come along).
    let unused = cc(&t, "u.c", "extern int d2;\nint unused_reader(void) { return d2; }\n", &["-O1", "-flto=thin"]);
    let d = cc(&t, "d.c", "int d2 = 0x5eed1234;\n", &["-O1"]);
    let lib = t.llvm_lib("l0.lib", &[&d]);
    let start = cc(&t, "s.c", "int start(void) { return 0; }\n", &["-O1"]);
    let args: [&Path; 6] =
        [&start, &lib, &unused, Path::new("/entry:start"), Path::new("/subsystem:console"), Path::new("/nodefaultlib")];
    let [reference, bald] = link_both(&t, "member", "exe", &args).map(|(image, output)| {
        assert!(output.status.success(), "{}", stderr(&output));
        std::fs::read(&image).unwrap().windows(4).any(|word| word == 0x5eed_1234_u32.to_le_bytes())
    });
    assert!(reference, "the reference loads l0.lib(d.obj)");
    assert!(bald, "bald leaves l0.lib(d.obj) out");
}

/// Severity: runtime. Input: compiler-generated (clang `-flto` C with a
/// weak default definition, linked with a static library that also
/// defines the function).
/// A weak definition in an LLVM bitcode module is a definition: lld-link
/// 23 does not load an archive member for a name it already defines, so
/// `a.obj w.obj l.lib`, where native `a.obj` calls `f0`, bitcode `w.obj`
/// has `__attribute__((weak)) int f0(void) { return 1; }` and `l.lib(s.obj)`
/// defines a strong `f0` returning 2, leaves `s.obj` out and exits 1 (as
/// both linkers do when `w.obj` is native). bald loads `s.obj` for the
/// bitcode weak definition and runs its `f0` (exit 2), so a library's copy
/// silently replaces the program's own default. (Fuzzer seed 3119; there
/// the library member held an `inline` COMDAT copy.)
#[test]
fn bitcode_weak_definition_does_not_load_an_archive_member() {
    if !have(&["llvm-lib"]) {
        return;
    }
    let t = P::new();
    let a = cc(&t, "a.c", "int f0(void);\nint start(void) { return f0(); }\n", &["-O1"]);
    let w = cc(&t, "w.c", "__attribute__((weak)) int f0(void) { return 1; }\n", &["-O1", "-flto"]);
    let s = cc(&t, "s.c", "int f0(void) { return 2; }\nint other(void) { return 3; }\n", &["-O1"]);
    let lib = t.llvm_lib("l.lib", &[&s]);
    let args: [&Path; 6] =
        [&a, &w, &lib, Path::new("/entry:start"), Path::new("/subsystem:console"), Path::new("/nodefaultlib")];
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "weakdef", "exe", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
    if has("llvm-objdump") {
        let library_f0 =
            |image: &Path| run(Command::new("llvm-objdump").args(["-d"]).arg(image)).contains("movl\t$0x2, %eax");
        assert!(!library_f0(&reference), "the reference leaves l.lib(s.obj) out");
        assert!(!library_f0(&bald), "bald loads l.lib(s.obj) for a name the bitcode object defines");
    }
    if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
        assert_eq!(expected, 1);
        assert_eq!(actual, expected, "which f0 runs");
    }
}

/// Severity: runtime. Input: compiler-generated (clang `-flto` C++ with an
/// `inline` function, and a C `__attribute__((weak))` default of the same
/// name in another bitcode object).
/// lld-link keeps a COMDAT (`inline`) definition over a later weak one, as
/// it keeps any definition over a COFF weak external: `a.obj c.obj w.obj`
/// with `c.obj` defining `extern "C" inline int f1()` returning 2 and
/// `w.obj` a weak `f1` returning 5 exits 2 for every mix of native,
/// `-flto` and `-flto=thin` objects that LLD 23 links. bald matches it
/// unless both `c.obj` and `w.obj` are bitcode; then it makes the weak
/// copy prevail and exits 5. (Fuzzer seed 3172, where the weak copy came
/// from an archive member loaded for another symbol.)
#[test]
fn bitcode_comdat_definition_prevails_over_a_later_bitcode_weak_one() {
    if !have(&[]) {
        return;
    }
    let t = P::new();
    let a = cc(&t, "a.c", "int f1(void);\nint start(void) { return f1(); }\n", &["-O1"]);
    let c = cc(
        &t,
        "c.cpp",
        "extern \"C\" {\n__attribute__((noinline)) inline int f1(void) { return 2; }\nint (*volatile keep)(void) = f1;\n}\n",
        &["-O1", "-flto=thin"],
    );
    let w = cc(&t, "w.c", "__attribute__((weak)) int f1(void) { return 5; }\n", &["-O1", "-flto"]);
    let args: [&Path; 6] =
        [&a, &c, &w, Path::new("/entry:start"), Path::new("/subsystem:console"), Path::new("/nodefaultlib")];
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "comdat", "exe", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
    if has("llvm-objdump") {
        let weak_copy =
            |image: &Path| run(Command::new("llvm-objdump").args(["-d"]).arg(image)).contains("movl\t$0x5, %eax");
        assert!(!weak_copy(&reference), "the reference keeps the inline copy");
        assert!(!weak_copy(&bald), "bald keeps w.obj's weak copy");
    }
    if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
        assert_eq!(expected, 2);
        assert_eq!(actual, expected, "which f1 runs");
    }
}

/// GNU ld 2.44 for x86_64 MinGW, the GNU personality's reference.
const GNU_LD: &str = "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld";

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map(PathBuf::from).unwrap_or_else(|| GNU_LD.into())
}

/// The GNU-personality tools, or `None` (with a skip message).
fn mingw(extra: &[&str]) -> bool {
    for tool in ["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-ar", "llvm-readobj"].iter().chain(extra) {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    if !gnu_ld().exists() {
        eprintln!("skipping: {} missing", gnu_ld().display());
        return false;
    }
    true
}

/// Compile `source` as `name` with MinGW gcc.
fn mingw_cc(t: &P, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("x86_64-w64-mingw32-gcc").args(["-O1", "-c"]).arg(&path).arg("-o").arg(&object));
    object
}

/// Link `args` (run in the test directory) with GNU ld and with bald as
/// `x86_64-w64-mingw32-ld` into `<stem>.<who>.exe`.
fn gnu_link_both(t: &P, stem: &str, args: &[&str]) -> [PathBuf; 2] {
    let link = t.path("x86_64-w64-mingw32-ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).unwrap();
    }
    [(Command::new(gnu_ld()), "ref"), (Command::new(&link), "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.exe"));
        let output =
            command.env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).arg("-o").arg(&out).output().unwrap();
        assert!(output.status.success(), "{who}: {}", stderr(&output));
        out
    })
}

/// A kernel32 import library with `ExitProcess`, as `libk32.a`.
fn mingw_kernel32(t: &P) {
    std::fs::write(t.path("k32.def"), "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    run(Command::new("llvm-dlltool")
        .args(["-m", "i386:x86-64", "-d"])
        .arg(t.path("k32.def"))
        .arg("-l")
        .arg(t.path("libk32.a")));
}

/// Severity: runtime. Input: compiler-generated (MinGW gcc C with
/// `.CRT$XCU` initializers, as mingw-w64's `_initterm` runs them; a static
/// library named between two objects on the command line).
/// GNU ld loads an archive member when it searches the archive, at the
/// archive's command-line position, and its built-in script places input
/// sections in that load order: `m.o -ll o0.o`, with `libl.a(o3.o)`
/// extracted for `m.o`'s call to `f0`, lays out `o3.o`'s `.data`, `.text`
/// and `.CRT$XCU` before `o0.o`'s, so `o3`'s initializer runs first (`m.o`
/// records 3 then 1: exit 31). bald's default PE layout places every
/// command-line object before every archive member (the F2015 repair
/// fixed only `-T` scripts), so `o0.o` comes first and the initializers
/// run in the other order, as do C++ constructors ordered by
/// `.ctors`/`.CRT$XCU` position. The same object order decides COMDAT
/// selection and `--allow-multiple-definition`'s "first" copy: GNU keeps
/// `o3.o`'s `__attribute__((selectany)) int pick` (30; with the
/// initializers, exit 61), bald `o0.o`'s (0; exit 13). Likewise `m.o -ldl
/// o.o --allow-multiple-definition`, with `libdl.dll.a` importing `f0` and
/// `o.o` defining it, calls the DLL under GNU ld (the import member loads
/// first) and `o.o`'s `f0` under bald. (MinGW fuzzer seeds 233, 2041,
/// 2102, 198.)
#[test]
fn gnu_default_layout_places_archive_members_at_the_archive_position() {
    if !mingw(&["llvm-dlltool", "llvm-nm"]) {
        return;
    }
    let t = P::new();
    mingw_kernel32(&t);
    mingw_cc(
        &t,
        "m.c",
        "typedef void (*fp)(void);\n\
         __attribute__((section(\".CRT$XCA\"), used)) fp xc_a[1] = {0};\n\
         __attribute__((section(\".CRT$XCZ\"), used)) fp xc_z[1] = {0};\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         int f0(void); int trace; extern int pick;\n\
         void start(void) {\n\
           char *volatile a = (char *)(xc_a + 1); char *volatile z = (char *)xc_z;\n\
           for (; a < z; a += sizeof(fp)) { fp f = *(fp *)a; if (f) f(); }\n\
           ExitProcess(pick + trace + f0());\n\
         }\n",
    );
    let ctor = |n: u32| {
        format!(
            "extern int trace;\nint data_o{n} = {n}5;\n__attribute__((selectany)) int pick = {n}0;\n\
             static void c{n}(void) {{ trace = trace * 10 + {n}; }}\n\
             __attribute__((section(\".CRT$XCU\"), used)) static void (*p{n})(void) = c{n};\n"
        )
    };
    mingw_cc(&t, "o0.c", &ctor(0).replace("+ 0;", "+ 1;"));
    let o3 = mingw_cc(&t, "o3.c", &format!("{}int f0(void) {{ return 0; }}\n", ctor(3)));
    run(Command::new("x86_64-w64-mingw32-ar").arg("rcs").arg(t.path("libl.a")).arg(&o3));
    let [reference, bald] = gnu_link_both(&t, "order", &["-e", "start", "m.o", "-L.", "-ll", "o0.o", "-lk32"]);
    let data_order = |image: &Path| {
        let nm = run(Command::new("llvm-nm").arg("-n").arg(image));
        nm.lines()
            .filter_map(|line| line.split_whitespace().last())
            .filter(|name| name.starts_with("data_o"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(data_order(&reference), ["data_o3", "data_o0"]);
    assert_eq!(data_order(&bald), data_order(&reference), ".data input order");
    if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
        assert_eq!(expected, 61);
        assert_eq!(actual, expected, "selectany copy and initializer order");
    }
}

/// Severity: runtime. Input: compiler-generated (clang C: a function a
/// DLL's import library supplies, with a `__attribute__((weak))` default
/// of it in a later static library member loaded for another symbol).
/// lld-link resolves a name for good when the first input defining it is
/// loaded: `mm.obj dl.lib w.obj` (or `w.lib`), where `mm.obj` calls `f2`
/// and `g`, `dl.lib` imports `f2` from `dl.dll` (returning 9) and `w.obj`
/// defines `g` and a weak `f2` returning 2, loads `dl.lib`'s member for
/// `f2` first, so the later COFF weak external does not replace the import
/// thunk and the program calls the DLL (exit 9; with `w.obj` before
/// `dl.lib` the weak default wins in both linkers, exit 2). bald lets the
/// weak definition override the earlier import and exits 2. The same
/// happens when `mm.obj` is bitcode. (Fuzzer seed 3380.)
#[test]
fn earlier_import_thunk_beats_a_later_weak_definition() {
    if !have(&["llvm-dlltool"]) {
        return;
    }
    let t = P::new();
    let dl = cc(&t, "dl.c", "__declspec(dllexport) int f2(void) { return 9; }\n", &["-O1"]);
    run(reference_lld(Flavor::LldLink)
        .current_dir(t.dir.path())
        .args(["/dll", "/noentry", "/nodefaultlib", "/implib:dl.lib", "/out:dl.dll"])
        .arg(&dl));
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let mm = cc(
        &t,
        "mm.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         int f2(void);\nint g(void);\n\
         void start(void) { ExitProcess(f2() + g()); }\n",
        &["-O1"],
    );
    let w = cc(&t, "w.c", "__attribute__((weak)) int f2(void) { return 2; }\nint g(void) { return 0; }\n", &["-O1"]);
    let args: [&Path; 7] = [
        &mm,
        Path::new("dl.lib"),
        &w,
        &kernel32,
        Path::new("/entry:start"),
        Path::new("/subsystem:console"),
        Path::new("/nodefaultlib"),
    ];
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "thunk", "exe", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
    let expected = (b"dl.dll".to_vec(), b"f2".to_vec());
    assert_eq!(PeEntry::new(&reference).first_call_import(), expected, "the reference calls dl.dll's f2");
    assert_eq!(PeEntry::new(&bald).first_call_import(), expected, "the entry must call the earlier import");
    if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
        assert_eq!(expected, 9);
        assert_eq!(actual, expected, "which f2 runs");
    }
}

/// Severity: runtime. Input: compiler-generated (clang C++ `-flto` with an
/// `inline` function that a native object also defines out of line,
/// linked with `/FORCE:MULTIPLE` to accept the duplicate).
/// Under `/FORCE:MULTIPLE` lld-link keeps the first definition it loads
/// and warns about the rest, whether the copies are COMDAT or not and
/// whether they come from bitcode or native objects: `a.obj c.obj s.obj`
/// with bitcode `c.obj` defining `extern "C" inline int f0()` (returns 3)
/// and native `s.obj` a plain `f0` (returns 4) exits 3, and with the
/// objects swapped exits 4. bald's F1170 repair applies the first-wins
/// rule to plain IR/native duplicates only: with an IR COMDAT copy on one
/// side bald keeps the native copy in both orders (exit 4 for `c.obj
/// s.obj`). The same holds with the roles exchanged (bitcode plain, native
/// `inline`: LLD keeps the bitcode copy, bald the native). (Fuzzer seeds
/// 3124 and 3158.)
#[test]
fn forced_duplicates_keep_the_first_copy_across_ir_comdats() {
    if !have(&[]) {
        return;
    }
    let t = P::new();
    let a = cc(&t, "a.c", "int f0(void);\nint start(void) { return f0(); }\n", &["-O1"]);
    let c = cc(
        &t,
        "c.cpp",
        "extern \"C\" {\n__attribute__((noinline)) inline int f0(void) { return 3; }\nint (*volatile keep)(void) = f0;\n}\n",
        &["-O1", "-flto"],
    );
    let s = cc(&t, "s.c", "int f0(void) { return 4; }\n", &["-O1"]);
    let tail = [
        Path::new("/force:multiple"),
        Path::new("/entry:start"),
        Path::new("/subsystem:console"),
        Path::new("/nodefaultlib"),
    ];
    let mut args: Vec<&Path> = vec![&a, &c, &s];
    args.extend(tail);
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "forced", "exe", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
    assert_eq!(PeEntry::new(&reference).entry_return(), 3, "the reference keeps c.obj's first copy");
    assert_eq!(PeEntry::new(&bald).entry_return(), 3, "the entry must reach c.obj's first copy");
    if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
        assert_eq!(expected, 3);
        assert_eq!(actual, expected, "which f0 runs");
    }
}
