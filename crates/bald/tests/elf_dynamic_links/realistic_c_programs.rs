#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Which linker performs a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Linker {
    Reference,
    Bald,
}

const BOTH: [Linker; 2] = [Linker::Reference, Linker::Bald];

struct Work {
    dir: tempfile::TempDir,
    bald_lld: PathBuf,
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

impl Work {
    fn new(tools: &[&str]) -> Option<Work> {
        if !cfg!(target_arch = "x86_64") {
            eprintln!("skipping: needs an x86-64 host");
            return None;
        }
        for tool in tools {
            if !have(tool) {
                eprintln!("skipping: {tool} not found");
                return None;
            }
        }
        if !reference_lld_path(Flavor::LdLld).is_file() {
            eprintln!("skipping: no reference ld.lld");
            return None;
        }
        let dir = tempfile::tempdir().expect("create temp dir");
        let bald_dir = dir.path().join("bald-bin");
        std::fs::create_dir(&bald_dir).expect("create bald dir");
        let bald_lld = bald_dir.join("ld.lld");
        std::os::unix::fs::symlink(bald_executable(), &bald_lld).expect("symlink bald as ld.lld");
        Some(Work { dir, bald_lld })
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

    fn ok(&self, program: &str, args: &[&str]) -> String {
        let out = self.run(Path::new(program), args);
        assert!(out.status.success(), "{program} {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Link through clang with `-fuse-ld=lld --ld-path=<linker>`.
    fn clang_link(&self, linker: Linker, args: &[&str]) {
        let ld = match linker {
            Linker::Reference => reference_lld_path(Flavor::LdLld),
            Linker::Bald => self.bald_lld.clone(),
        };
        let ld_path = format!("--ld-path={}", ld.display());
        let mut all = vec!["-fuse-ld=lld", ld_path.as_str()];
        all.extend_from_slice(args);
        self.ok("clang", &all);
    }

    fn readelf(&self, args: &[&str], file: &str) -> String {
        let mut all = vec!["-W"];
        all.extend_from_slice(args);
        all.push(file);
        self.ok("llvm-readelf", &all)
    }

    fn dynsym_type(&self, file: &str, name: &str) -> Option<String> {
        self.readelf(&["--dyn-syms"], file).lines().find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[7] == name && fields[6] != "UND").then(|| fields[3].to_string())
        })
    }

    fn run_program(&self, name: &str) -> String {
        self.ok(&self.path(name).display().to_string(), &[])
    }
}

/// LLD 23 (`handleNonPreemptibleIfunc`) makes a non-preemptible IFUNC's
/// `.iplt` entry canonical only when a relocation references it directly; a
/// PLT call does not, so `.dynsym` exports `f` as `STT_GNU_IFUNC` at its
/// resolver and a plugin binding to `f` gets the resolved implementation.
/// (A PIE gets LLD's answer.)
#[test]
fn lld_non_pie_exported_call_only_ifunc_stays_ifunc_export() {
    let Some(w) = Work::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    w.write(
        "dispatch.c",
        "static int impl_generic(void) { return 7; }\n\
         static int impl_avx2(void) { return 7; }\n\
         static void *resolve_f(void) {\n\
         \x20 __builtin_cpu_init();\n\
         \x20 return __builtin_cpu_supports(\"avx2\") ? (void *)impl_avx2 : (void *)impl_generic;\n\
         }\n\
         int f(void) __attribute__((ifunc(\"resolve_f\")));\n",
    );
    w.write("main.c", "#include <stdio.h>\nint f(void);\nint main(void) { printf(\"%d\\n\", f()); return 0; }\n");
    w.ok("clang", &["-O1", "-fno-pic", "-c", "dispatch.c", "-o", "dispatch.o"]);
    w.ok("clang", &["-O1", "-fno-pic", "-c", "main.c", "-o", "main.o"]);
    for linker in BOTH {
        let exe = format!("host-{linker:?}");
        w.clang_link(linker, &["-no-pie", "-rdynamic", "dispatch.o", "main.o", "-o", &exe]);
        assert_eq!(w.run_program(&exe), "7\n", "{linker:?}: program output");
        assert_eq!(
            w.dynsym_type(&exe, "f").as_deref(),
            Some("IFUNC"),
            "{linker:?}: exported `f` should stay an IFUNC at its resolver:\n{}",
            w.readelf(&["--dyn-syms", "-r"], &exe)
        );
    }
}

/// LLD 23 adds the `GLIBC_ABI_DT_RELR` version requirement on libc.so.6
/// whenever `-z pack-relative-relocs` is in effect and the output needs a
/// GLIBC_2.* version, position-dependent executables included (even though
/// such an executable ends up without a `.relr.dyn`).
#[test]
fn lld_non_pie_pack_relative_relocs_requires_glibc_abi_dt_relr() {
    let Some(w) = Work::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    w.write("tool.c", "#include <stdio.h>\nint main(void) { puts(\"ok\"); return 0; }\n");
    w.ok("clang", &["-O1", "-fno-pic", "-c", "tool.c", "-o", "tool.o"]);
    for linker in BOTH {
        let exe = format!("tool-{linker:?}");
        w.clang_link(linker, &["-no-pie", "-Wl,-z,pack-relative-relocs", "tool.o", "-o", &exe]);
        assert_eq!(w.run_program(&exe), "ok\n", "{linker:?}: program output");
        let versions = w.readelf(&["-V"], &exe);
        assert!(
            versions.contains("GLIBC_ABI_DT_RELR"),
            "{linker:?}: libc.so.6 requirement should include GLIBC_ABI_DT_RELR:\n{versions}"
        );
    }
}
