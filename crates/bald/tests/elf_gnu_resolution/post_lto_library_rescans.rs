//! GNU post-LTO references rescan conditional DSOs in archive order: the
//! compiler helper `__udivti3` that LTO code generation introduces, and IR
//! references to ordinary functions, compared with GNU ld 2.44 through
//! `gcc -flto`.

#![cfg(target_os = "linux")]

use crate::support::{have_gcc_lto, linker_dir, run_ok};
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_host_tools::{gnu_ld, have};
use std::path::PathBuf;
use std::process::Command;

const LINKERS: [&str; 2] = ["ref", "bald"];

/// `main` returns `(c<<70)/(c<<3) >> 60`: 128 from libgcc's `__udivti3`.
const QUOTIENT_MAIN: &str = "int main(int c,char**v){unsigned __int128 a=(unsigned __int128)c<<70,\
                             b=(unsigned __int128)c<<3;return (int)((a/b)>>60);}";

fn helper(value: u32) -> String {
    format!(
        "unsigned __int128 __udivti3(unsigned __int128 a,unsigned __int128 b){{return (unsigned __int128){value}<<60;}}"
    )
}

/// A scratch directory with `ref/ld` (GNU ld 2.44) and `bald/ld` for
/// `gcc -B`; links write `out`.
struct Links {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Links {
    fn new() -> Option<Self> {
        if !have(&["gcc", "ar", "nm", "readelf"]) || !have_gcc_lto() {
            return None;
        }
        if !gnu_ld().is_file() {
            eprintln!("skipping: GNU ld 2.44 is not available");
            return None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        linker_dir(&dir, "ref", &gnu_ld());
        linker_dir(&dir, "bald", &bald_bfd_executable());
        Some(Self { _tmp: tmp, dir })
    }

    fn source(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn rpath(&self) -> String {
        format!("-Wl,-rpath,{}", self.dir.display())
    }

    /// `gcc args`, preparing inputs with GNU ld 2.44.
    fn gcc(&self, args: &[&str]) {
        let mut command = Command::new("gcc");
        command.current_dir(&self.dir).arg(format!("-B{}", self.dir.join("ref").display())).args(args);
        run_ok(&mut command, &format!("gcc {args:?}"));
    }

    fn compile(&self, stem: &str, flags: &[&str], text: &str) {
        self.source(&format!("{stem}.c"), text);
        self.gcc(&[flags, &["-c", &format!("{stem}.c"), "-o", &format!("{stem}.o")]].concat());
    }

    fn shared(&self, stem: &str, library: &str, flags: &[&str], text: &str) {
        self.source(&format!("{stem}.c"), text);
        self.gcc(&[&["-shared", "-fPIC", &format!("{stem}.c")], flags, &["-o", library]].concat());
    }

    fn archive(&self, archive: &str, stem: &str, text: &str) {
        self.compile(stem, &[], text);
        run_ok(Command::new("ar").current_dir(&self.dir).args(["rcs", archive, &format!("{stem}.o")]), "ar");
    }

    /// `libversioned.so` (`__udivti3` and `anchor` at `HELPER_1`; its helper
    /// returns `42<<60`) and the IR `main.o` dividing with `__udivti3`.
    fn versioned_helper_inputs(&self) {
        self.source("helper.map", "HELPER_1 { global: __udivti3; anchor; local: *; };");
        self.shared(
            "helper",
            "libversioned.so",
            &["-Wl,--version-script=helper.map"],
            &format!("int anchor(void){{return 0;}} {}", helper(42)),
        );
        self.compile("main", &["-O2", "-flto"], QUOTIENT_MAIN);
    }

    fn link(&self, linker: &str, args: &[&str]) {
        let mut command = Command::new("gcc");
        command.current_dir(&self.dir).arg(format!("-B{}", self.dir.join(linker).display()));
        run_ok(command.args(args).args(["-o", "out"]), &format!("{linker} link {args:?}"));
    }

    fn tool(&self, program: &str, args: &[&str]) -> String {
        let out = run_ok(Command::new(program).current_dir(&self.dir).args(args).arg("out"), program);
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn needs(&self, library: &str) -> bool {
        self.tool("readelf", &["-dW"]).contains(library)
    }

    /// The `nm` kind letter of `symbol` (with or without a version suffix).
    fn nm_kind(&self, symbol: &str) -> Option<String> {
        self.tool("nm", &[]).lines().find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().rev().take(2).collect();
            (fields.len() == 2 && fields[0].split('@').next() == Some(symbol)).then(|| fields[1].to_owned())
        })
    }

    fn exit_code(&self) -> i32 {
        let run = Command::new(self.dir.join("out")).current_dir(&self.dir).output().unwrap();
        run.status.code().unwrap()
    }

    /// `__udivti3` is imported from `library` (`dynamic`) or linked from an
    /// archive, and the program exits with `code`.
    fn assert_helper(&self, why: &str, dynamic: bool, code: i32, library: &str) {
        let kind = self.nm_kind("__udivti3");
        if dynamic {
            assert_eq!(kind.as_deref(), Some("U"), "{why}");
            assert!(self.needs(library), "{why}: {library} not needed");
        } else {
            assert!(matches!(kind.as_deref(), Some("t" | "T")), "{why}: {kind:?}");
        }
        assert_eq!(self.exit_code(), code, "{why}");
    }
}

/// A DSO that defines the helper keeps answering it after LTO only when it
/// was read after the IR and before any archive member defining it.
#[test]
fn post_lto_helper_binds_as_needed_dsos_and_archives_in_read_order() {
    let Some(t) = Links::new() else { return };
    let rpath = t.rpath();
    let anchored_main = "int anchor(void); int main(int c,char**v){unsigned __int128 a=(unsigned __int128)c<<70,\
                         b=(unsigned __int128)c<<3; return anchor()+(int)((a/b)>>60);}";
    let anchored = format!("int anchor(void){{return 0;}} {}", helper(128));
    let after: &[&str] = &["main.o", "-Wl,--as-needed", "./libprovider.so"];
    let before: &[&str] = &["-Wl,--as-needed", "./libprovider.so", "main.o"];
    let archived: &[&str] = &["main.o", "./libarchive.a", "-Wl,--as-needed", "./libprovider.so"];
    let cases = [
        ("previously needed", anchored_main, anchored, after, true, 128),
        ("rescanned before the archive", QUOTIENT_MAIN, helper(128), after, true, 128),
        ("read before the IR", QUOTIENT_MAIN, helper(42), before, false, 128),
        ("after an archive", QUOTIENT_MAIN, helper(42), archived, false, 43),
    ];
    t.archive("libarchive.a", "archive", &helper(43));
    for (case, main, library, order, dynamic, code) in cases {
        t.shared("lib", "libprovider.so", &[], &library);
        t.compile("main", &["-flto", "-O2"], main);
        for linker in LINKERS {
            t.link(linker, &[&["-flto", "-O2"], order, &[&rpath]].concat());
            let why = format!("{case} {linker}");
            assert_eq!(t.needs("libprovider.so"), dynamic, "{why}");
            t.assert_helper(&why, dynamic, code, "libprovider.so");
        }
    }
}

/// An `--as-needed` default-version helper definition leaves code generation
/// on libgcc's archive; `--no-as-needed` imports it.
#[test]
fn default_version_helper_is_imported_only_without_as_needed() {
    let Some(t) = Links::new() else { return };
    t.versioned_helper_inputs();
    for linker in LINKERS {
        for (mode, dynamic, code) in [("as-needed", false, 128), ("no-as-needed", true, 42)] {
            t.link(linker, &["-O2", "-flto", "main.o", &format!("-Wl,--{mode}"), "./libversioned.so", &t.rpath()]);
            t.assert_helper(&format!("{mode} {linker}"), dynamic, code, "libversioned.so");
        }
    }
}

#[test]
fn default_version_helper_without_an_archive_imports_the_version() {
    let Some(t) = Links::new() else { return };
    t.versioned_helper_inputs();
    for linker in LINKERS {
        t.link(linker, &["-O2", "-flto", "main.o", "-nostdlib", "-Wl,-e,main", "-Wl,--as-needed", "./libversioned.so"]);
        assert_eq!(t.nm_kind("__udivti3").as_deref(), Some("U"), "{linker}");
        assert!(t.needs("libversioned.so"), "{linker}");
        assert!(t.tool("readelf", &["-V"]).contains("HELPER_1"), "{linker}");
    }
}

/// An IR reference to `anchor` keeps `libversioned.so` without importing
/// the helper; a native reference to it also imports the helper.
#[test]
fn ir_and_native_anchor_references_differ_for_a_default_version_helper() {
    let Some(t) = Links::new() else { return };
    t.versioned_helper_inputs();
    t.compile("anchor", &["-O2"], "int anchor(void); int native_anchor(void){return anchor();}");
    for native in [false, true] {
        let call = if native { "native_anchor" } else { "anchor" };
        t.compile(
            "main",
            &["-O2", "-flto"],
            &format!(
                "int {call}(void); int main(int c,char**v){{unsigned __int128 a=(unsigned __int128)c<<70,\
                 b=(unsigned __int128)c<<3;return {call}()+(int)((a/b)>>60);}}"
            ),
        );
        let anchor: &[&str] = if native { &["anchor.o"] } else { &[] };
        for linker in LINKERS {
            let tail = ["main.o", "-Wl,--as-needed", "./libversioned.so", &t.rpath()];
            t.link(linker, &[&["-O2", "-flto"], anchor, &tail].concat());
            let why = format!("native={native} {linker}");
            assert!(t.needs("libversioned.so"), "{why}");
            t.assert_helper(&why, native, if native { 42 } else { 128 }, "libversioned.so");
        }
    }
}

#[test]
fn ir_and_native_helper_references_differ_for_a_default_version_helper() {
    let Some(t) = Links::new() else { return };
    t.versioned_helper_inputs();
    t.compile("main", &["-O2", "-flto"], "int helper_call(int); int main(int c,char**v){return helper_call(c);}");
    for native in [false, true] {
        t.compile(
            "call",
            if native { &["-O2"] } else { &["-O2", "-flto"] },
            "extern unsigned __int128 __udivti3(unsigned __int128,unsigned __int128); int helper_call(int c)\
             {return (int)(__udivti3((unsigned __int128)c<<70,(unsigned __int128)c<<3)>>60);}",
        );
        for linker in LINKERS {
            t.link(linker, &["-O2", "-flto", "call.o", "main.o", "-Wl,--as-needed", "./libversioned.so", &t.rpath()]);
            t.assert_helper(
                &format!("native={native} {linker}"),
                native,
                if native { 42 } else { 128 },
                "libversioned.so",
            );
        }
    }
}

#[test]
fn first_of_default_version_and_plain_helper_libraries_answers() {
    let Some(t) = Links::new() else { return };
    t.versioned_helper_inputs();
    t.shared("plain", "libplain.so", &[], &helper(43));
    for version_first in [false, true] {
        let libraries =
            if version_first { ["./libversioned.so", "./libplain.so"] } else { ["./libplain.so", "./libversioned.so"] };
        let (library, code) = if version_first { ("libversioned.so", 42) } else { ("libplain.so", 43) };
        for linker in LINKERS {
            t.link(linker, &[&["-O2", "-flto", "main.o", "-Wl,--as-needed"], &libraries[..], &[&t.rpath()]].concat());
            t.assert_helper(&format!("version_first={version_first} {linker}"), true, code, library);
        }
    }
}

/// A plugin-claimed reference to a function an `--as-needed` DSO defines at
/// a default version does not keep that DSO; a later archive answers. A
/// native reference or an unversioned definition keeps the DSO.
#[test]
fn ir_reference_to_a_default_version_function_falls_through_to_an_archive() {
    let Some(t) = Links::new() else { return };
    t.source("foo.map", "FOO_1 { global: foo; local: *; };");
    t.archive("libfoo.a", "archive", "int foo(void){return 43;}");
    for versioned in [false, true] {
        let map: &[&str] = if versioned { &["-Wl,--version-script=foo.map"] } else { &[] };
        t.shared("foo", "libfoo.so", map, "int foo(void){return 42;}");
        for native in [false, true] {
            t.compile(
                "main",
                if native { &["-O2"] } else { &["-O2", "-flto"] },
                "int foo(void); int main(void){return foo();}",
            );
            for linker in LINKERS {
                t.link(linker, &["-O2", "-flto", "main.o", "-Wl,--as-needed", "./libfoo.so", "./libfoo.a", &t.rpath()]);
                let dynamic = native || !versioned;
                let why = format!("versioned={versioned} native={native} {linker}");
                assert_eq!(t.needs("libfoo.so"), dynamic, "{why}");
                assert_eq!(t.exit_code(), if dynamic { 42 } else { 43 }, "{why}");
            }
        }
    }
}

fn foo_providers(t: &Links) {
    t.source("foo.map", "FOO_1 { global: foo; local: *; };");
    t.compile("main", &["-O2", "-flto"], "int foo(void); int main(void){return foo();}");
    t.shared("versioned", "libversioned.so", &["-Wl,--version-script=foo.map"], "int foo(void){return 42;}");
    t.shared("plain", "libplain.so", &[], "int foo(void){return 44;}");
}

/// The plain definition keeps its DSO on the initial IR scan; the preceding
/// default-version alias never acquires that IR flag.
#[test]
fn ir_reference_binds_the_plain_provider_in_either_order() {
    let Some(t) = Links::new() else { return };
    foo_providers(&t);
    t.archive("libfoo.a", "archive", "int foo(void){return 43;}");
    for first in ["versioned", "plain"] {
        let other = if first == "versioned" { "plain" } else { "versioned" };
        for linker in LINKERS {
            let (first_lib, other_lib) = (format!("./lib{first}.so"), format!("./lib{other}.so"));
            t.link(
                linker,
                &["-O2", "-flto", "main.o", "-Wl,--as-needed", &first_lib, &other_lib, "./libfoo.a", &t.rpath()],
            );
            let why = format!("first={first} {linker}");
            assert!(t.needs("libplain.so"), "{why}");
            assert!(!t.needs("libversioned.so"), "{why}");
            assert_eq!(t.exit_code(), 44, "{why}");
        }
    }
}

/// A native reference read before the versioned DSO binds it; read later, the
/// IR binding to the plain DSO stands.
#[test]
fn ir_binding_preserves_native_reference_read_positions() {
    let Some(t) = Links::new() else { return };
    foo_providers(&t);
    t.compile("native", &["-O2"], "int foo(void); int native(void){return foo();}");
    for (position, at) in [("before", 0), ("between", 2), ("after", 3)] {
        let mut inputs = vec!["main.o", "./libversioned.so", "./libplain.so"];
        inputs.insert(at, "native.o");
        for linker in LINKERS {
            t.link(linker, &[&["-O2", "-flto", "-Wl,--as-needed"], &inputs[..], &[&t.rpath()]].concat());
            let why = format!("{position} {linker}");
            assert_eq!(t.needs("libversioned.so"), position == "before", "{why}");
            assert_eq!(t.needs("libplain.so"), position != "before", "{why}");
            assert_eq!(t.exit_code(), if position == "before" { 42 } else { 44 }, "{why}");
        }
    }
}

/// The initial foo binding stays unversioned; the later compiler helper
/// independently retains the versioned DSO.
#[test]
fn ir_binding_keeps_a_late_library_needed_for_another_symbol() {
    let Some(t) = Links::new() else { return };
    t.source("foo.map", "FOO_1 { global: foo; __udivti3; local: *; };");
    t.compile(
        "main",
        &["-O2", "-flto"],
        "int foo(void); int main(int c,char**v){unsigned __int128 a=(unsigned __int128)c<<70,\
         b=(unsigned __int128)c<<3;return foo()+(int)((a/b)>>60)-128;}",
    );
    t.shared(
        "versioned",
        "libversioned.so",
        &["-Wl,--version-script=foo.map"],
        &format!("int foo(void){{return 42;}} {}", helper(128)),
    );
    t.shared("plain", "libplain.so", &[], "int foo(void){return 44;}");
    for (first, other, code) in [("versioned", "plain", 42), ("plain", "versioned", 44)] {
        for linker in LINKERS {
            let (first_lib, other_lib) = (format!("./lib{first}.so"), format!("./lib{other}.so"));
            let args = ["-O2", "-flto", "main.o", "-Wl,--as-needed", &first_lib, &other_lib, "-nodefaultlibs", "-lc"];
            t.link(linker, &[&args[..], &[&t.rpath()]].concat());
            let why = format!("first={first} {linker}");
            assert!(t.needs("libplain.so"), "{why}");
            assert!(t.needs("libversioned.so"), "{why}");
            let symbols = t.tool("readelf", &["--dyn-syms", "-W"]);
            assert!(symbols.lines().any(|line| line.trim_end().ends_with("UND foo")), "{why}:\n{symbols}");
            assert!(!symbols.contains("foo@FOO_1"), "{why}:\n{symbols}");
            assert_eq!(t.exit_code(), code, "{why}");
        }
    }
}

#[test]
fn default_version_helper_with_lazy_or_multiple_ir_uses_the_archive() {
    let Some(t) = Links::new() else { return };
    t.versioned_helper_inputs();
    t.compile("main", &["-O2", "-flto"], "int quotient(int); int main(int c,char**v){return quotient(c);}");
    t.compile(
        "quotient",
        &["-O2", "-flto"],
        "int quotient(int c){unsigned __int128 a=(unsigned __int128)c<<70,b=(unsigned __int128)c<<3;\
         return (int)((a/b)>>60);}",
    );
    run_ok(Command::new("ar").current_dir(&t.dir).args(["rcs", "libir.a", "quotient.o"]), "ar");
    for lazy in [false, true] {
        for before in [false, true] {
            let mut inputs = vec!["main.o", if lazy { "./libir.a" } else { "quotient.o" }];
            inputs.insert(if before { 0 } else { inputs.len() }, "./libversioned.so");
            for linker in LINKERS {
                t.link(linker, &[&["-O2", "-flto", "-Wl,--as-needed"], &inputs[..], &[&t.rpath()]].concat());
                t.assert_helper(&format!("lazy={lazy} before={before} {linker}"), false, 128, "");
            }
        }
    }
}
