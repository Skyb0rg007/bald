#![cfg(target_os = "linux")]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have_llvm_lto() -> bool {
    available("clang")
        && available("llvm-ar")
        && available("llvm-readelf")
        && Path::new("/usr/lib/llvm-18/lib/LLVMgold.so").exists()
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), dir.join("bin/ld.lld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn run(&self, command: &mut Command, what: &str) -> Output {
        let out = command.env("BALD_CACHE", "0").current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
        out
    }

    /// `clang -O2 -fPIC <flags> -c name.c`.
    fn cc(&self, name: &str, source: &str, flags: &[&str]) {
        self.write(&format!("{name}.c"), source);
        self.run(
            Command::new("clang").args(["-O2", "-fPIC", "-c"]).args(flags).arg(format!("{name}.c")),
            &format!("clang {name}"),
        );
    }

    /// clang driving the reference LLD 23 or bald as `ld.lld`.
    fn link(&self, bald: bool, args: &[&str]) -> Output {
        let linker = if bald { self.dir.join("bin/ld.lld") } else { reference_lld_path(Flavor::LdLld) };
        let mut command = Command::new("clang");
        command.arg("-fuse-ld=lld").arg(format!("--ld-path={}", linker.display())).args(args);
        self.run(&mut command, if bald { "bald" } else { "LLD 23" })
    }

    /// Defined `.dynsym` names with their versions, sorted.
    fn exports(&self, image: &str) -> Vec<String> {
        let out = self.run(Command::new("llvm-readelf").args(["--dyn-syms", "-W", image]), "llvm-readelf");
        let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() == 8 && fields[0].ends_with(':') && fields[0] != "Num:" && fields[6] != "UND")
                    .then(|| fields[7].to_string())
            })
            .collect();
        names.sort();
        names
    }
}

/// LLD 23 localizes every definition of an excluded archive member
/// (`excludeLibs` sets `versionId = VER_NDX_LOCAL`, and
/// `Symbol::parseSymbolVersion` returns early for a localized symbol), so
/// neither a non-default `fn@V1` nor a default `fd@@V1` from the member is
/// exported, even when the script lists `fd` and the library calls it; with
/// native members bald agrees. GNU mode hides them as GNU ld does.
#[test]
fn lld_exclude_libs_hides_versioned_definitions_from_bitcode_members() {
    if !have_llvm_lto() {
        eprintln!("skipping: needs clang, llvm-ar, llvm-readelf and LLVMgold");
        return;
    }
    let t = Case::new();
    t.write("v.map", "V1 { global: callall; fd; };\n");
    let member = "int api(void) { return 1; }\n\
                  __asm__(\".symver dat_o, dat@V1\");\nint dat_o = 114;\n\
                  __asm__(\".symver fn_o, fn@V1\");\nint fn_o(void) { return 3; }\n\
                  __asm__(\".symver fd_d, fd@@V1\");\nint fd_d(void) { return 4; }\n";
    t.cc("u", "int api(void);\nint fd(void);\nint callall(void) { return api() + fd(); }\n", &[]);
    t.cc("m", member, &[]);
    t.run(Command::new("llvm-ar").args(["rcs", "libn.a", "m.o"]), "llvm-ar");
    t.cc("mb", member, &["-flto"]);
    t.run(Command::new("llvm-ar").args(["rcs", "libb.a", "mb.o"]), "llvm-ar");
    let args = |lib: &'static str, out: &'static str| {
        ["-shared", "-flto", "u.o", lib, "-Wl,--version-script=v.map", "-Wl,--exclude-libs=ALL", "-o", out]
    };
    t.link(false, &args("libn.a", "ref-native.so"));
    t.link(true, &args("libn.a", "bald-native.so"));
    let expected = vec!["callall@@V1".to_string()];
    assert_eq!(t.exports("ref-native.so"), expected, "LLD 23 hides the native member's versions");
    assert_eq!(t.exports("bald-native.so"), expected, "bald already matches with a native member");
    t.link(false, &args("libb.a", "ref.so"));
    t.link(true, &args("libb.a", "bald.so"));
    assert_eq!(t.exports("ref.so"), expected, "LLD 23 hides the bitcode member's versions");
    assert_eq!(
        t.exports("bald.so"),
        expected,
        "--exclude-libs must hide fn@V1, dat@V1 and fd@@V1 from a bitcode member"
    );
}

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

fn have_gcc_lto() -> bool {
    available("gcc") && available("llvm-readelf") && Path::new(GNU_LD).exists()
}

/// A directory per linker holding `ld` for `gcc -B`.
struct Gnu {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Gnu {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for (side, ld) in [("ref", PathBuf::from(GNU_LD)), ("bald", bald_bfd_executable())] {
            std::fs::create_dir_all(dir.join(side)).unwrap();
            bald_test_support_lld::stage_elf_linker(ld, dir.join(side).join("ld")).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    /// `gcc -B<side>/ args` from the case directory.
    fn gcc(&self, bald: bool, args: &[&str]) -> Output {
        let side = if bald { "bald" } else { "ref" };
        Command::new("gcc")
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}/", self.dir.join(side).display()))
            .args(args)
            .current_dir(&self.dir)
            .output()
            .unwrap()
    }

    fn exports(&self, image: &str) -> Vec<String> {
        let out =
            Command::new("llvm-readelf").args(["--dyn-syms", "-W", image]).current_dir(&self.dir).output().unwrap();
        let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() == 8 && fields[0].ends_with(':') && fields[0] != "Num:" && fields[6] != "UND")
                    .then(|| fields[7].to_string())
            })
            .collect();
        names.sort();
        names
    }
}

/// GNU ld 2.44 checks `--no-undefined-version` against the symbol table that
/// holds the plugin's IR definitions, so a listed name defined by claimed IR
/// counts as defined even when LTO then internalizes and deletes it (hidden,
/// excluded, or not exported from an executable); it links all three, as bald
/// does for the same objects built without `-flto`.
#[test]
fn gnu_no_undefined_version_counts_internalized_ir_definitions() {
    if !have_gcc_lto() {
        eprintln!("skipping: needs gcc with the LTO plugin, llvm-readelf and GNU ld 2.44");
        return;
    }
    let t = Gnu::new();
    t.write(
        "h.c",
        "__attribute__((visibility(\"hidden\"))) int hid(void) { return 1; }\nint other(void) { return hid() + 3; }\n",
    );
    t.write("h.map", "V1 { global: other; hid; local: *; };\n");
    t.write("e.c", "int a1(void) { return 1; }\nint main(void) { return 0; }\n");
    t.write("e.map", "V1 { global: a1; local: *; };\n");
    for flto in ["-fno-lto", "-flto"] {
        for bald in [false, true] {
            let who = if bald { "bald" } else { "GNU ld 2.44" };
            let so = format!("h{bald}{flto}.so");
            let out = t.gcc(
                bald,
                &["-O2", "-fPIC", "-shared", flto, "h.c", "-Wl,--version-script=h.map", "-Wl,--no-undefined-version"]
                    .into_iter()
                    .chain(["-o", &so])
                    .collect::<Vec<_>>(),
            );
            assert!(out.status.success(), "{who} {flto} shared: {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(t.exports(&so), ["V1@@V1", "other@@V1"], "{who} {flto}");
            let exe = format!("e{bald}{flto}");
            let out = t.gcc(
                bald,
                &["-O2", flto, "e.c", "-Wl,--version-script=e.map", "-Wl,--no-undefined-version", "-o", &exe],
            );
            assert!(out.status.success(), "{who} {flto} executable: {}", String::from_utf8_lossy(&out.stderr));
        }
    }
}

/// GNU ld 2.44 hides every definition of an excluded archive member, versioned
/// ones included, whatever the version script lists: with the member built
/// natively or with `-flto` it exports only the library's own `callall@@V1`
/// (the member's `p` stays hidden too), and bald agrees for the native member.
/// (The ld.lld path computes exclusion separately and leaks `name@VER`
/// definitions instead.)
#[test]
fn gnu_exclude_libs_hides_triple_at_versions_from_gcc_bitcode_members() {
    if !have_gcc_lto() || !available("gcc-ar") {
        eprintln!("skipping: needs gcc with the LTO plugin, gcc-ar, llvm-readelf and GNU ld 2.44");
        return;
    }
    let t = Gnu::new();
    let member = "__asm__(\".symver f, f@@@V2\");\nint f(void) { return 153; }\nint p(void) { return 2; }\n";
    t.write("m.c", member);
    t.write("u.c", "int f(void);\nint p(void);\nint callall(void) { return f() + p(); }\n");
    t.write("v.map", "V1 { global: callall; p; local: *; };\nV2 { global: f; };\n");
    let ok =
        |out: Output, what: &str| assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    ok(Command::new("gcc").args(["-O2", "-fPIC", "-c", "u.c"]).current_dir(&t.dir).output().unwrap(), "gcc u.c");
    for flto in ["-fno-lto", "-flto"] {
        let object = format!("m{flto}.o");
        let archive = format!("libm{flto}.a");
        let compile =
            Command::new("gcc").args(["-O2", "-fPIC", flto, "-c", "m.c", "-o", &object]).current_dir(&t.dir).output();
        ok(compile.unwrap(), "gcc m.c");
        ok(Command::new("gcc-ar").args(["rcs", &archive, &object]).current_dir(&t.dir).output().unwrap(), "gcc-ar");
        let mut exports = Vec::new();
        for bald in [false, true] {
            let so = format!("l{bald}{flto}.so");
            let args = [
                "-shared",
                "-flto",
                "u.o",
                &archive,
                "-Wl,--version-script=v.map",
                "-Wl,--exclude-libs=ALL",
                "-o",
                &so,
            ];
            ok(t.gcc(bald, &args), &format!("link {so}"));
            exports.push(t.exports(&so));
        }
        assert_eq!(exports[0], ["V1@@V1", "V2@@V2", "callall@@V1"], "GNU ld 2.44 {flto}");
        assert_eq!(exports[1], exports[0], "bald {flto}: --exclude-libs must hide the member's f@@V2");
    }
}
