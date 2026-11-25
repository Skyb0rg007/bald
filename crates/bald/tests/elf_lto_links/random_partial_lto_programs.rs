#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.bfd"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn gcc(&self, args: &[&str]) -> std::process::Output {
        self.driver("gcc", args)
    }

    fn driver(&self, driver: &str, args: &[&str]) -> std::process::Output {
        Command::new(driver)
            .arg(format!("-B{}/", self.dir.display()))
            .args(args)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap()
    }
}

/// GNU ld 2.44 and LLD 23 link a non-PIE executable with an
/// undefined weak reference under `-s`/`--strip-all` (an everyday
/// `gcc -no-pie -s` release link, here with `-flto` as well) and the
/// program prints `-1` (the weak reference is null).
#[test]
fn gnu_strip_all_non_pie_with_an_undefined_weak_reference_links_and_runs() {
    if !have("gcc") {
        eprintln!("skipping: gcc not found");
        return;
    }
    let case = Case::new();
    std::fs::write(
        case.dir.join("a.c"),
        "#include <stdio.h>\n\
         extern int maybe(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d\\n\", maybe ? maybe() : -1); return 0; }\n",
    )
    .unwrap();
    for lto in [None, Some("-flto")] {
        let mut compile = vec!["-O2", "-fno-pie", "-c", "a.c", "-o", "a.o"];
        compile.extend(lto);
        let out = case.gcc(&compile);
        assert!(out.status.success(), "gcc -c: {}", String::from_utf8_lossy(&out.stderr));
        let mut link = vec!["-no-pie", "-s", "a.o", "-o", "prog"];
        link.extend(lto);
        let out = case.gcc(&link);
        assert!(
            out.status.success(),
            "bald failed the {lto:?} -no-pie -s link: {}",
            String::from_utf8_lossy(&out.stderr).lines().take(6).collect::<Vec<_>>().join("\n")
        );
        let run = Command::new(case.dir.join("prog")).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&run.stdout), "-1\n", "{lto:?}");
    }
}

/// GNU ld 2.44 checks that TLS and non-TLS uses of a symbol
/// agree (`_bfd_elf_merge_symbol`), but skips the check while the symbol's
/// definition still belongs to a plugin-claimed IR file. LLVMgold 18 with
/// `-plugin-opt=lto-partitions=3` emits the TLS definition of `tl` in the
/// last partition object and leaves an untyped (`STT_NOTYPE`) undefined
/// `tl` with no relocations in the first one; GNU ld reads the first object
/// while the IR definition is still in place, so it links, and the program
/// prints `363 363`. (LLD 23/18 also link it.)
#[test]
fn gnu_lto_partitions_untyped_reference_to_a_tls_variable_links() {
    // Ask the configured compiler for its plugin so relocated LLVM installs
    // exercise the same regression as the conventional system prefix.
    let llvm_gold = std::env::var_os("BALD_TEST_LLVM_GOLD").map(PathBuf::from).or_else(|| {
        let out = Command::new("clang").arg("-print-file-name=LLVMgold.so").output().ok()?;
        out.status.success().then(|| PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
    });
    if !have("clang") || !llvm_gold.is_some_and(|path| path.is_file()) {
        eprintln!("skipping: clang or LLVMgold 18 not found");
        return;
    }
    let case = Case::new();
    std::fs::write(
        case.dir.join("a.c"),
        "#include <stdio.h>\n\
         __thread int tl = 362;\n\
         int bump(void);\n\
         int main(void) { printf(\"%d %d\\n\", bump(), tl); return 0; }\n",
    )
    .unwrap();
    std::fs::write(case.dir.join("b.c"), "extern __thread int tl; int bump(void) { return ++tl; }\n").unwrap();
    let out = case.driver("clang", &["-O2", "-flto", "-c", "a.c", "b.c"]);
    assert!(out.status.success(), "clang -c: {}", String::from_utf8_lossy(&out.stderr));
    let out = case
        .driver("clang", &["-flto", "-fuse-ld=bfd", "-Wl,-plugin-opt,lto-partitions=3", "a.o", "b.o", "-o", "prog"]);
    assert!(out.status.success(), "bald refused the link: {}", String::from_utf8_lossy(&out.stderr));
    let run = Command::new(case.dir.join("prog")).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&run.stdout), "363 363\n");
}
