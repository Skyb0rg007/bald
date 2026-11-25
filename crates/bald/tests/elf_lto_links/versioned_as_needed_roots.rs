#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// A scratch directory with `bald/ld` and, when installed, `ref/ld` (GNU ld
/// 2.44), for `gcc -B<dir>/`.
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for sub in ["bald", "ref"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::os::unix::fs::symlink(bald_executable(), dir.join("bald").join("ld")).unwrap();
        if gnu_ld().is_file() {
            std::os::unix::fs::symlink(gnu_ld(), dir.join("ref").join("ld")).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn write(&self, file: &str, text: &str) {
        std::fs::write(self.dir.join(file), text).unwrap();
    }

    /// Write `file` and compile it with `gcc <flags> -c`.
    fn compile(&self, flags: &[&str], file: &str, text: &str) {
        self.write(file, text);
        ok(Command::new("gcc").args(flags).args(["-c", file]).current_dir(&self.dir), "gcc");
    }

    /// `gcc -shared <args>` with the system linker.
    fn shared(&self, args: &[&str]) {
        ok(Command::new("gcc").arg("-shared").args(args).current_dir(&self.dir), "gcc -shared");
    }

    /// Link `args` with `gcc -B<linker>/ -o <out>`.
    fn link(&self, linker: &str, out: &str, args: &[&str]) {
        ok(
            Command::new("gcc")
                .arg(format!("-B{}/", self.dir.join(linker).display()))
                .args(["-o", out])
                .args(args)
                .env("BALD_CACHE", "0")
                .current_dir(&self.dir),
            &format!("{linker} link of {out}"),
        );
    }

    /// Run `program`.
    fn run(&self, program: &str) -> String {
        let out = Command::new(self.dir.join(program))
            .env("LD_LIBRARY_PATH", &self.dir)
            .current_dir(&self.dir)
            .output()
            .unwrap();
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    }

    /// The `libL*.so` entries of `out`'s `DT_NEEDED`, in order.
    fn needed(&self, out: &str) -> Vec<String> {
        let dynamic = ok(Command::new("readelf").args(["-dW", out]).current_dir(&self.dir), "readelf -d");
        String::from_utf8_lossy(&dynamic.stdout)
            .lines()
            .filter(|line| line.contains("(NEEDED)"))
            .filter_map(|line| line.split('[').nth(1)?.split(']').next().map(str::to_owned))
            .filter(|name| name.starts_with("libL"))
            .collect()
    }

    fn reference(&self) -> bool {
        gnu_ld().is_file()
    }
}

fn have_gcc_lto(dir: &Path) -> bool {
    std::fs::write(dir.join("probe.c"), "int probe(void) { return 0; }\n").unwrap();
    let ok = Command::new("gcc")
        .args(["-flto", "-c", "probe.c", "-o", "probe.o"])
        .current_dir(dir)
        .output()
        .is_ok_and(|out| out.status.success());
    if !ok {
        eprintln!("skipping: gcc -flto unavailable");
    }
    ok
}

/// GNU ld lets the IR reference to `f` bind the later needed library's plain
/// `f` here: the `-u` root does not make the earlier `--as-needed` library's
/// `f@@L1_1` needed once a needed library supplies `f`. In `gcc -flto -Wl,-u,f
/// m.o -L. -Wl,--as-needed -lL1 -Wl,--no-as-needed -lL0` (IR `m.o` calls `f`;
/// `libL1.so` defines `f@@L1_1`; `libL0.so` defines `f`), GNU ld 2.44 writes
/// only `NEEDED libL0.so` and the program prints `L0`. Without `-u`, without
/// `-flto`, or with `--as-needed` still in effect for `-lL0` both linkers
/// agree.
#[test]
fn gnu_undefined_root_beside_ir_reference_binds_a_later_needed_library() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.write("L1.map", "L1_1 { global: *; };\n");
    case.compile(&["-fPIC"], "l1.c", "const char *f(void) { return \"L1\"; }\n");
    case.compile(&["-fPIC"], "l0.c", "const char *f(void) { return \"L0\"; }\n");
    case.shared(&["l1.o", "-Wl,--version-script=L1.map", "-Wl,-soname,libL1.so", "-o", "libL1.so"]);
    case.shared(&["l0.o", "-Wl,-soname,libL0.so", "-o", "libL0.so"]);
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *f(void);\nint main(void) { puts(f()); return 0; }\n",
    );
    let args = ["-flto", "-Wl,-u,f", "m.o", "-L.", "-Wl,--as-needed", "-lL1", "-Wl,--no-as-needed", "-lL0"];
    let expected = ("L0\n".to_owned(), vec!["libL0.so".to_owned()]);
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), case.needed("ref.out")), expected, "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), case.needed("bald.out")),
        expected,
        "the needed libL0.so supplies f; the -u root does not retain libL1.so"
    );
}

/// When an IR object's reference to another name already makes the
/// `--as-needed` library needed in GNU ld's first pass, that library's
/// definition settles the command-line root too, so the later archive member is
/// not extracted. In `gcc -flto -Wl,-u,f m.o -L. -lL -lA` (IR `m.o` calls `f`
/// and `g`; `libL.so` defines both; `libA.a(a.o)` defines `f` beside a
/// constructor), GNU ld 2.44 leaves `a.o` out and the program prints `L Lg`.
/// Without the reference to `g` both linkers extract `a.o`; without `-u`,
/// without `-flto` or with `--no-as-needed` both agree on `L`.
#[test]
fn gnu_undefined_root_is_settled_by_a_library_needed_for_other_ir_demand() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(&["-fPIC"], "l.c", "const char *f(void) { return \"L\"; }\nconst char *g(void) { return \"Lg\"; }\n");
    case.shared(&["l.o", "-Wl,-soname,libL.so", "-o", "libL.so"]);
    case.compile(
        &[],
        "a.c",
        "#include <stdio.h>\nconst char *f(void) { return \"A\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor A\"); }\n",
    );
    ok(Command::new("ar").args(["rcs", "libA.a", "a.o"]).current_dir(&case.dir), "ar");
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *f(void);\nconst char *g(void);\n\
         int main(void) { puts(f()); puts(g()); return 0; }\n",
    );
    let args = ["-flto", "-Wl,-u,f", "m.o", "-L.", "-Wl,--as-needed", "-lL", "-lA", "-Wl,--no-as-needed"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "L\nLg\n", "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "L\nLg\n", "libL.so, needed for g, settles the -u root before libA.a");
}

/// Without LTO GNU ld refuses this link (the reference is read after both
/// providers). With a claimed IR file it rescans the inputs from the first
/// claimed file once the plugin has added its objects, in command-line order,
/// so the shared library, reopened first, supplies the name. In `gcc -flto m.o
/// -L. -lL -lA n.o` (IR `m.o` calls `n`; native `n.o` defines `n` calling `f`;
/// `libL.so` defines `f`; `libA.a(a.o)` defines `f` beside a constructor), GNU
/// ld 2.44 writes `NEEDED libL.so`, leaves `a.o` out and the program prints
/// `L`. With an IR `n.o` or with `--no-as-needed` both linkers print `L`.
#[test]
fn gnu_post_plugin_rescan_reopens_an_as_needed_library_before_a_later_archive() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(&["-fPIC"], "l.c", "const char *f(void) { return \"L\"; }\n");
    case.shared(&["l.o", "-Wl,-soname,libL.so", "-o", "libL.so"]);
    case.compile(
        &[],
        "a.c",
        "#include <stdio.h>\nconst char *f(void) { return \"A\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor A\"); }\n",
    );
    ok(Command::new("ar").args(["rcs", "libA.a", "a.o"]).current_dir(&case.dir), "ar");
    case.compile(&[], "n.c", "#include <stdio.h>\nconst char *f(void);\nvoid n(void) { puts(f()); }\n");
    case.compile(&["-flto"], "m.c", "void n(void);\nint main(void) { n(); return 0; }\n");
    let args = ["-flto", "m.o", "-L.", "-Wl,--as-needed", "-lL", "-lA", "n.o", "-Wl,--no-as-needed"];
    let expected = ("L\n".to_owned(), vec!["libL.so".to_owned()]);
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), case.needed("ref.out")), expected, "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), case.needed("bald.out")),
        expected,
        "the post-plugin rescan reopens libL.so before libA.a"
    );
}
