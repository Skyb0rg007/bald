#![cfg(target_os = "linux")]
//! Round-21 audit: GNU-personality library demand and symbol versioning
//! after the round-20 repairs (versioned DSO demand, versioned IR demand,
//! archive order around conditional providers), against GNU ld 2.44.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"))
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
    let output = command.env("BALD_CACHE", "0").output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

/// A scratch directory with `bald/ld` (bald's GNU personality) and `ref/ld`
/// (GNU ld 2.44, when installed), for `gcc -B`.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit21-gnudemand-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["bald", "ref"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::os::unix::fs::symlink(bald_executable(), dir.join("bald/ld")).unwrap();
    if gnu_ld().is_file() {
        std::os::unix::fs::symlink(gnu_ld(), dir.join("ref/ld")).unwrap();
    }
    dir
}

/// Write `dir/<stem>.c` and compile it with `gcc -O1 <flags> -c`.
fn cc(dir: &Path, stem: &str, flags: &[&str], source: &str) {
    std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
    ok(
        Command::new("gcc")
            .arg("-O1")
            .args(flags)
            .args(["-c", &format!("{stem}.c"), "-o", &format!("{stem}.o")])
            .current_dir(dir),
        "gcc -c",
    );
}

/// Link `args` with `gcc -B<dir>/<linker>` into `<linker>.out`.
fn gcc_link(dir: &Path, linker: &str, args: &[&str]) {
    ok(
        Command::new("gcc")
            .arg(format!("-B{}", dir.join(linker).display()))
            .args(args)
            .args(["-o", &format!("{linker}.out")])
            .current_dir(dir),
        &format!("{linker} link"),
    );
}

/// Run `<linker>.out` with `LD_LIBRARY_PATH=<dir>`; return stdout.
fn run(dir: &Path, linker: &str) -> String {
    let run = Command::new(dir.join(format!("{linker}.out"))).env("LD_LIBRARY_PATH", dir).output().unwrap();
    assert!(run.status.success(), "{linker} program failed: {}", String::from_utf8_lossy(&run.stderr));
    String::from_utf8_lossy(&run.stdout).into_owned()
}

/// The `.dynsym` names (with `@version`) of `file` whose base is `base`.
fn dynsym(dir: &Path, file: &str, base: &str) -> Vec<String> {
    let out = ok(Command::new("readelf").args(["--dyn-syms", "-W", file]).current_dir(dir), "readelf --dyn-syms");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().nth(7))
        .filter(|name| name.split('@').next() == Some(base))
        .map(str::to_owned)
        .collect()
}

/// Severity: runtime. Input: compiler-generated (a program in which one
/// translation unit pins a library function to its current default version
/// with `__asm__(".symver f,f@V1")`, as glibc "version pinning" headers do
/// for every symbol, e.g. `exp@GLIBC_2.29`, while another translation unit
/// calls the plain name; found with `exp`/`exp@GLIBC_2.29` against the
/// system libm, reduced to a private library).
///
/// GNU ld binds a plain reference and an explicit `name@VER` reference that
/// resolve to the same shared-library definition (`f@@V1`) to one dynamic
/// symbol. With `libL.so` defining `f@@V1`, `a.o` calling `f` and taking
/// its address, and `b.o` returning the address of `f@V1`, linked
/// `-no-pie` from `-fno-pic` objects: GNU ld 2.44 writes one `f@V1` import
/// with one canonical PLT address and the program prints `L same`. bald's
/// GNU personality writes two `f@V1` imports, each with its own canonical
/// PLT entry, so the two spellings of the same function compare unequal and
/// the program prints `L different` (PIE links also carry the duplicate
/// import and its extra relocations). LLD keeps the spellings apart too, so
/// bald's ld.lld personality matches LLD here; the GNU personality does
/// not. A regression of d6b994b5e "Keep versioned DSO demand distinct until
/// its provider is selected", which stopped folding an unresolved plain
/// spelling into `name@VER`; with only one spelling bald matches GNU ld.
/// Likely: crates/bald-resolve-symver/src/lib.rs (`fold_versions`: the new
/// `continue` for a plain target that is not a regular definition also
/// skips a plain `f` that the same library's default `f@@V1` answers).
#[test]
fn plain_and_pinned_default_version_references_share_one_import() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let dir = scratch("pinned-default");
    cc(&dir, "l", &["-fPIC"], "const char *f(void) { return \"L\"; }\n");
    std::fs::write(dir.join("l.map"), "V1 { global: f; };\n").unwrap();
    ok(
        Command::new("gcc")
            .args(["-shared", "l.o", "-Wl,--version-script=l.map", "-Wl,-soname,libL.so", "-o", "libL.so"])
            .current_dir(&dir),
        "libL.so",
    );
    cc(
        &dir,
        "a",
        &["-fno-pic"],
        "#include <stdio.h>\nextern const char *f(void);\nvoid *pinned(void);\nint main(void) {\n  \
         printf(\"%s %s\\n\", f(), (void *)f == pinned() ? \"same\" : \"different\");\n  return 0;\n}\n",
    );
    cc(
        &dir,
        "b",
        &["-fno-pic"],
        "extern const char *f(void);\n__asm__(\".symver f,f@V1\");\nvoid *pinned(void) { return (void *)f; }\n",
    );
    let args = ["-no-pie", "a.o", "b.o", "-L.", "-lL"];
    if gnu_ld().is_file() {
        gcc_link(&dir, "ref", &args);
        assert_eq!(run(&dir, "ref"), "L same\n", "GNU ld reference");
        assert_eq!(dynsym(&dir, "ref.out", "f"), ["f@V1"], "GNU ld reference");
    }
    gcc_link(&dir, "bald", &args);
    let imports = dynsym(&dir, "bald.out", "f");
    let output = run(&dir, "bald");
    assert_eq!(output, "L same\n", "imports: {imports:?}");
    assert_eq!(imports, ["f@V1"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: wrong-output. Input: compiler-generated (a program linked with
/// `--copy-dt-needed-entries`, as legacy link lines relying on indirect
/// linking pass, naming `libxml2` but calling `lzma_version_number` from
/// its dependency liblzma (`@XZ_5.0`) and `sqrt` from libm; reduced to two
/// private libraries).
///
/// GNU ld adds the libraries a `--copy-dt-needed-entries` DSO needs to the
/// output's DT_NEEDED, but `_bfd_elf_link_find_version_dependencies` and
/// `elf_link_output_extsym` skip definitions from libraries of class
/// `DYN_DT_NEEDED`, so imports from them stay unversioned. With
/// `libB.so` (`NEEDED libC.so`), `libC.so` defining `opt@@VC1` and `m.o`
/// calling `opt` and `libB.so`'s `bf`, linked `--copy-dt-needed-entries
/// -lB`: GNU ld 2.44 writes `NEEDED libB.so, libC.so`, imports plain `opt`
/// and has no version requirement on `libC.so`. bald's GNU personality
/// imports `opt@VC1` and adds a `.gnu.version_r` entry for `libC.so`, so
/// the program aborts at start-up (or binds the old body) when libC later
/// moves or drops `VC1`, where GNU ld's binds whatever `opt` libC
/// exports. F2070's repair (`indirect_providers_do_not_impose_version_
/// requirements`) covers indirectly loaded libraries without the option;
/// the backlog entry names this copied-library form too, and it still
/// fails (also with `--as-needed`).
/// Likely: the GNU verneed collection for imports (version requirements
/// from libraries that `--copy-dt-needed-entries` copied into DT_NEEDED).
#[test]
fn copy_dt_needed_library_imports_stay_unversioned() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let dir = scratch("copy-dt-needed");
    cc(&dir, "c", &["-fPIC"], "int opt(void) { return 7; }\n");
    std::fs::write(dir.join("c.map"), "VC1 { global: *; };\n").unwrap();
    ok(
        Command::new("gcc")
            .args(["-shared", "c.o", "-Wl,--version-script=c.map", "-Wl,-soname,libC.so", "-o", "libC.so"])
            .current_dir(&dir),
        "libC.so",
    );
    cc(&dir, "b", &["-fPIC"], "int bf(void) { return 1; }\n");
    ok(
        Command::new("gcc")
            .args(["-shared", "b.o", "-Wl,-soname,libB.so", "-L.", "-Wl,--no-as-needed", "-lC", "-o", "libB.so"])
            .current_dir(&dir),
        "libB.so",
    );
    cc(
        &dir,
        "m",
        &["-fPIC"],
        "#include <stdio.h>\nint opt(void);\nint bf(void);\nint main(void) { printf(\"%d %d\\n\", opt(), bf()); \
         return 0; }\n",
    );
    let args = ["m.o", "-L.", "-Wl,-rpath-link=.", "-Wl,--copy-dt-needed-entries", "-lB"];
    let verneed = |linker: &str| {
        let out = ok(Command::new("readelf").args(["-VW", &format!("{linker}.out")]).current_dir(&dir), "readelf -V");
        String::from_utf8_lossy(&out.stdout).contains("File: libC.so")
    };
    if gnu_ld().is_file() {
        gcc_link(&dir, "ref", &args);
        assert_eq!(run(&dir, "ref"), "7 1\n", "GNU ld reference");
        assert_eq!(dynsym(&dir, "ref.out", "opt"), ["opt"], "GNU ld reference");
        assert!(!verneed("ref"), "GNU ld reference");
    }
    gcc_link(&dir, "bald", &args);
    assert_eq!(run(&dir, "bald"), "7 1\n");
    assert_eq!(dynsym(&dir, "bald.out", "opt"), ["opt"]);
    assert!(!verneed("bald"), "bald requires a libC.so version");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// calling a function that both an `--as-needed` shared library (at a
/// default version, as glibc/libstdc++ symbols are) and a later static
/// library provide, round-21 demand fuzzer seed 30034 on x86-64, reduced;
/// also a `gcc -flto` program with an unused external function calling
/// `cbrt`, linked `-lm` under Ubuntu's default `--as-needed`).
///
/// GNU ld keeps an `--as-needed` library for an IR object's non-weak
/// reference only through the symbol's own `ref_ir_nonweak` flag, which
/// the indirect alias a default-version definition (`f@@V1`) creates never
/// acquires; only the post-LTO rescan of real code can make the library
/// needed. With the IR `g.o` calling `f`, `libLv.so` defining `f@@V1` and
/// `libA.a(ar.o)` defining `f`, `gcc -flto g.o --as-needed -lLv -lA`: GNU
/// ld 2.44 extracts `ar.o`, drops `libLv.so` and the program prints `A`.
/// bald's GNU personality keeps `libLv.so` (`NEEDED libLv.so`) and the
/// program prints `L`. With an unused `maybe()` as the only caller of `f`
/// and no archive, GNU ld writes no `NEEDED libLv.so` (no `libm.so.6` for
/// the `cbrt` program) while bald keeps it. With an unversioned `libLu.so`
/// GNU ld keeps the library and prints `L`, and bald agrees; without
/// `-flto` both keep `libLv.so`. A regression of f85d79cb0 "Retain
/// versioned IR demand and the first kept DSO listing", which removed the
/// rule (added in 8c836cba8) that a plain IR reference to a
/// default-version definition does not count as first-pass IR demand.
/// Likely: crates/bald-resolve-demand-state/src/lib.rs (`FirstSeen::
/// reference`) and src/candidates.rs (`plugin_reference` now counts for
/// default-version definitions whatever the reference's spelling).
#[test]
fn ir_reference_to_a_default_version_is_not_first_pass_as_needed_demand() {
    if !have(&["gcc", "readelf", "ar"]) {
        return;
    }
    let dir = scratch("ir-default-version");
    cc(&dir, "l", &["-fPIC"], "const char *f(void) { return \"L\"; }\n");
    std::fs::write(dir.join("l.map"), "V1 { global: f; };\n").unwrap();
    for (lib, script) in [("Lv", Some("-Wl,--version-script=l.map")), ("Lu", None)] {
        ok(
            Command::new("gcc")
                .args(["-shared", "l.o", &format!("-Wl,-soname,lib{lib}.so"), "-o", &format!("lib{lib}.so")])
                .args(script)
                .current_dir(&dir),
            "shared library",
        );
    }
    cc(&dir, "ar", &[], "const char *f(void) { return \"A\"; }\n");
    ok(Command::new("ar").args(["rcs", "libA.a", "ar.o"]).current_dir(&dir), "ar");
    let sources = [
        ("g", "#include <stdio.h>\nconst char *f(void);\nint main(void) { puts(f()); return 0; }\n"),
        (
            "m",
            "#include <stdio.h>\nconst char *f(void);\nvoid maybe(void) { puts(f()); }\n\
             int main(void) { puts(\"main\"); return 0; }\n",
        ),
    ];
    for (stem, source) in sources {
        std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
        let status =
            Command::new("gcc").args(["-O1", "-flto", "-c", &format!("{stem}.c")]).current_dir(&dir).status().unwrap();
        if !status.success() {
            eprintln!("skipping: gcc -flto unavailable");
            return;
        }
    }
    let needed = |linker: &str| {
        let out = ok(Command::new("readelf").args(["-dW", &format!("{linker}.out")]).current_dir(&dir), "readelf -d");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        ["libLv.so", "libLu.so"].into_iter().filter(|lib| text.contains(lib)).collect::<Vec<_>>()
    };
    let cases: [(&[&str], &str, &[&str]); 3] = [
        (&["g.o", "-lLv", "-lA"], "A\n", &[]),
        (&["g.o", "-lLu", "-lA"], "L\n", &["libLu.so"]),
        (&["m.o", "-lLv"], "main\n", &[]),
    ];
    for (inputs, output, want) in cases {
        let mut args = vec!["-flto", "-L.", "-Wl,--as-needed"];
        args.splice(1..1, inputs.iter().copied().take(1));
        args.extend(inputs.iter().copied().skip(1));
        if gnu_ld().is_file() {
            gcc_link(&dir, "ref", &args);
            assert_eq!((run(&dir, "ref").as_str(), needed("ref")), (output, want.to_vec()), "GNU ld: {inputs:?}");
        }
        gcc_link(&dir, "bald", &args);
        assert_eq!((run(&dir, "bald").as_str(), needed("bald")), (output, want.to_vec()), "{inputs:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
