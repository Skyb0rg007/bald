#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

struct Work {
    dir: tempfile::TempDir,
}

#[derive(Clone, Copy, Debug)]
enum Linker {
    Reference,
    Bald,
}

impl Work {
    fn new(tools: &[&str], flavor: Flavor) -> Option<Work> {
        for tool in tools {
            if !have(tool) {
                eprintln!("skipping: {tool} not found");
                return None;
            }
        }
        if !reference_lld_path(flavor).is_file() {
            eprintln!("skipping: no reference {}", flavor.name());
            return None;
        }
        Some(Work { dir: tempfile::tempdir().expect("create temp dir") })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).expect("write input");
    }

    fn run(&self, program: &Path, args: &[&str]) -> Output {
        Command::new(program)
            .args(args)
            .current_dir(self.dir.path())
            .env("BALD_CACHE", "0")
            .output()
            .unwrap_or_else(|err| panic!("run {}: {err}", program.display()))
    }

    fn ok(&self, program: &str, args: &[&str]) -> Output {
        let out = self.run(Path::new(program), args);
        assert!(out.status.success(), "{program} {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        out
    }

    fn linker(&self, linker: Linker, flavor: Flavor) -> PathBuf {
        match linker {
            Linker::Reference => reference_lld_path(flavor),
            Linker::Bald => {
                let dir = self.path("bald-bin");
                let program = dir.join(flavor.name());
                if !program.exists() {
                    std::fs::create_dir_all(&dir).expect("create bald dir");
                    std::os::unix::fs::symlink(bald_executable(), &program).expect("symlink bald");
                }
                program
            }
        }
    }

    fn link(&self, linker: Linker, flavor: Flavor, args: &[&str]) {
        let program = self.linker(linker, flavor);
        let out = self.run(&program, args);
        assert!(
            out.status.success(),
            "{linker:?} {} {args:?} failed:\n{}",
            flavor.name(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Names of the listed functions in address order, from `llvm-nm -n`.
    fn order(&self, image: &str, functions: &[&str]) -> Vec<String> {
        let out = self.ok("llvm-nm", &["-n", image]);
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| line.split_whitespace().last())
            .filter(|name| functions.contains(name))
            .map(str::to_owned)
            .collect()
    }
}

/// lld-link 23 names a ThinLTO module from an archive member `<archive><member
/// basename><offset>` and, under `/thinlto-index-only`, applies
/// `/thinlto-object-suffix-replace:OLD;NEW` to the member path first:
/// `member.obj` of `libm.lib` becomes `libm.libmember.native.obj84`. That name
/// is what the index-only list, the `.imports` lists and the per-module
/// `<module>.thinlto.bc` files carry, and what the distributed build's backend
/// step derives its outputs from.
#[test]
fn lld_link_thinlto_index_only_names_archive_members_like_lld_link() {
    let Some(w) = Work::new(&["clang", "llvm-ar"], Flavor::LldLink) else {
        return;
    };
    w.write("main.c", "int member(int);\nint main(int c, char **v) { (void)v; return member(c); }\n");
    w.write("member.c", "int member(int x) { return x - 1; }\n");
    for name in ["main", "member"] {
        let source = format!("{name}.c");
        let object = format!("{name}.obj");
        w.ok("clang", &["--target=x86_64-pc-windows-msvc", "-O2", "-flto=thin", "-c", &source, "-o", &object]);
    }
    w.ok("llvm-ar", &["rcs", "libm.lib", "member.obj"]);
    let side_files = |w: &Work| -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(w.dir.path())
            .expect("list scratch dir")
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| name.ends_with(".thinlto.bc") || name.ends_with(".imports"))
            .collect();
        names.sort();
        names
    };
    let mut results = Vec::new();
    for linker in [Linker::Reference, Linker::Bald] {
        for name in side_files(&w) {
            std::fs::remove_file(w.path(&name)).expect("remove previous index");
        }
        w.link(
            linker,
            Flavor::LldLink,
            &[
                "/entry:main",
                "/subsystem:console",
                "/nodefaultlib",
                "/thinlto-index-only:list.txt",
                "/thinlto-emit-imports-files",
                "/thinlto-object-suffix-replace:.obj;.native.obj",
                "main.obj",
                "libm.lib",
                "/out:out.exe",
            ],
        );
        let list = std::fs::read_to_string(w.path("list.txt")).expect("read index-only list");
        let imports = std::fs::read_to_string(w.path("main.native.obj.imports")).unwrap_or_default();
        results.push((list, imports, side_files(&w)));
    }
    let (reference, bald) = (&results[0], &results[1]);
    assert!(
        reference.0.contains("libm.libmember.native.obj"),
        "reference lld-link changed its naming: {}",
        reference.0
    );
    assert_eq!(bald.0, reference.0, "index-only object list differs from lld-link 23");
    assert_eq!(bald.1, reference.1, "main.native.obj.imports differs from lld-link 23");
    assert_eq!(bald.2, reference.2, "per-module index/imports file names differ from lld-link 23");
}

#[test]
fn lld_link_call_graph_ordering_file_replaces_object_profiles() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-nm"], Flavor::LldLink) else {
        return;
    };
    let functions = ["main", "f1", "f2", "f3", "f4"];
    let mut source = String::new();
    for name in functions {
        source.push_str(&format!(".section .text,\"xr\",one_only,{name}\n.globl {name}\n{name}:\n  nop\n  ret\n"));
    }
    source.push_str(
        ".cg_profile f3, f1, 100000\n.cg_profile f4, f2, 100000\n\
         .cg_profile f4, f3, 100000\n.cg_profile main, f4, 50001\n",
    );
    w.write("cg.s", &source);
    w.ok("llvm-mc", &["-triple=x86_64-pc-windows-msvc", "-filetype=obj", "cg.s", "-o", "cg.obj"]);
    w.write("edges.txt", "f3 f1 100\nf4 f2 100\nmain f4 30\n");
    let mut orders = Vec::new();
    for (linker, image) in [(Linker::Reference, "ref.exe"), (Linker::Bald, "bald.exe")] {
        let out = format!("/out:{image}");
        w.link(
            linker,
            Flavor::LldLink,
            &[
                "/entry:main",
                "/subsystem:console",
                "/nodefaultlib",
                "/debug:symtab",
                "/call-graph-ordering-file:edges.txt",
                "cg.obj",
                &out,
            ],
        );
        orders.push(w.order(image, &functions));
    }
    assert_eq!(orders[0], ["f3", "f1", "main", "f4", "f2"], "reference lld-link changed its order");
    assert_eq!(orders[1], orders[0], "the ordering file's edges must replace the objects' profiles");
}

/// ld64.lld 23 sorts sections by the call-graph profile by default
/// (`--call-graph-profile-sort`, C³ clustering in `SectionPriorities`), so a
/// PGO build lays out `_main _hot_mid _hot_leaf` together ahead of the cold
/// functions, as ld.lld and lld-link do. The ELF and COFF personalities
/// implement the sort; docs/compatibility.md says nothing of Mach-O lacking it.
#[test]
fn ld64_lld_sorts_sections_by_call_graph_profile() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-nm"], Flavor::Ld64Lld) else {
        return;
    };
    std::fs::create_dir_all(w.path("sdk/usr/lib")).expect("create sdk");
    w.write(
        "sdk/usr/lib/libSystem.tbd",
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
         install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1319\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _puts, dyld_stub_binder ]\n...\n",
    );
    let functions = ["_cold1", "_hot_leaf", "_cold2", "_hot_mid", "_cold3", "_main"];
    let mut source = String::from(".section __TEXT,__text,regular,pure_instructions\n");
    for name in functions {
        source.push_str(&format!(".globl {name}\n.p2align 2\n{name}:\n  nop\n  nop\n  ret\n"));
    }
    source.push_str(
        ".subsections_via_symbols\n\
         .cg_profile _hot_mid, _hot_leaf, 9999901\n.cg_profile _main, _hot_mid, 50001\n",
    );
    w.write("p.s", &source);
    w.ok("llvm-mc", &["-triple=arm64-apple-macos13", "-filetype=obj", "p.s", "-o", "p.o"]);
    let mut orders = Vec::new();
    for (linker, image) in [(Linker::Reference, "ref"), (Linker::Bald, "bald")] {
        w.link(
            linker,
            Flavor::Ld64Lld,
            &[
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "13",
                "13",
                "-syslibroot",
                "sdk",
                "-lSystem",
                "p.o",
                "-o",
                image,
            ],
        );
        orders.push(w.order(image, &functions));
    }
    assert_eq!(
        orders[0],
        ["_main", "_hot_mid", "_hot_leaf", "_cold1", "_cold2", "_cold3"],
        "reference ld64.lld changed its order"
    );
    assert_eq!(orders[1], orders[0], "ld64.lld must order sections by the call-graph profile");
    let mut unsorted = Vec::new();
    for (linker, image) in [(Linker::Reference, "ref-unsorted"), (Linker::Bald, "bald-unsorted")] {
        w.link(
            linker,
            Flavor::Ld64Lld,
            &[
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "13",
                "13",
                "-syslibroot",
                "sdk",
                "-lSystem",
                "--no-call-graph-profile-sort",
                "p.o",
                "-o",
                image,
            ],
        );
        unsorted.push(w.order(image, &functions));
    }
    assert_eq!(unsorted[0], functions, "disabled profile sort preserves input order");
    assert_eq!(unsorted[1], unsorted[0], "ld64.lld must respect --no-call-graph-profile-sort");
}

/// An explicit empty graph overrides embedded profiles just as a populated one does.
#[test]
fn lld_link_empty_call_graph_file_suppresses_object_profiles() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-nm"], Flavor::LldLink) else {
        return;
    };
    let functions = ["main", "f1", "f2"];
    let mut source = String::new();
    for name in functions {
        source.push_str(&format!(".section .text,\"xr\",one_only,{name}\n.globl {name}\n{name}:\n nop\n ret\n"));
    }
    source.push_str(".cg_profile main, f2, 1000\n");
    w.write("empty-cg.s", &source);
    w.write("empty.txt", "");
    w.ok("llvm-mc", &["-triple=x86_64-pc-windows-msvc", "-filetype=obj", "empty-cg.s", "-o", "empty-cg.obj"]);
    let mut orders = Vec::new();
    for (linker, image) in [(Linker::Reference, "empty-ref.exe"), (Linker::Bald, "empty-bald.exe")] {
        w.link(
            linker,
            Flavor::LldLink,
            &[
                "/entry:main",
                "/subsystem:console",
                "/nodefaultlib",
                "/debug:symtab",
                "/call-graph-ordering-file:empty.txt",
                "empty-cg.obj",
                &format!("/out:{image}"),
            ],
        );
        orders.push(w.order(image, &functions));
    }
    assert_eq!(orders[0], functions, "an empty ordering file preserves input order");
    assert_eq!(orders[1], orders[0], "empty file must suppress embedded profiles");
}
